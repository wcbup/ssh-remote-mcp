import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { connect as netConnect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, posix, win32 } from "node:path";
import ssh2, { type Connection } from "ssh2";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditLogger } from "../src/audit/logger.js";
import { PolicyStore } from "../src/config/hosts-policy.js";
import { downloadFromRemote, uploadToRemote } from "../src/ops/transfer.js";
import { createSshMcpServer, type SshMcpServerContext } from "../src/server.js";

const { Server: SshServer, utils } = ssh2;
const { STATUS_CODE, OPEN_MODE } = utils.sftp;

const IS_WIN = process.platform === "win32";
const EXPECTED_PLATFORM = IS_WIN ? "windows" : "unix";

function echoCmd(text: string): string {
  return IS_WIN ? `Write-Output '${text}'` : `printf '%s\\n' '${text}'`;
}

function sleepCmd(seconds: number): string {
  return IS_WIN ? `Start-Sleep -Seconds ${seconds}` : `sleep ${seconds}`;
}

function fromSftpPath(p: string): string {
  if (!IS_WIN) return posix.normalize(p);
  // Convert SFTP `/C:/foo/bar` back to Windows `C:\foo\bar`
  if (/^\/[A-Za-z]:\//.test(p)) {
    return win32.normalize(p.slice(1));
  }
  return win32.normalize(p);
}

interface SftpFaultControl {
  delayWriteMs: number;
  delayReadMs: number;
  stallWrites: boolean;
  stallReads: boolean;
}

interface TestSshServerHandle {
  port: number;
  hostPubKeyLine: string;
  activeConnections: Set<Connection>;
  sftpControl: SftpFaultControl;
  /** Drop the next incoming SSH session request BEFORE opening the channel (simulates half-open NAT timeout). */
  dropNextSessionPreFlight: () => void;
  close: () => Promise<void>;
}

function attachRealSftp(acceptSftp: () => ssh2.SFTPWrapper, control: SftpFaultControl): void {
  const sftp = acceptSftp();
  let closed = false;
  let nextHandleId = 1;
  const openFiles = new Map<string, { fd: number; path: string }>();
  const openDirs = new Map<string, { path: string; entries: string[]; done: boolean }>();
  const pendingTimers = new Set<ReturnType<typeof setTimeout>>();

  const closeAllHandles = () => {
    if (closed) return;
    closed = true;
    for (const t of pendingTimers) clearTimeout(t);
    pendingTimers.clear();
    for (const f of openFiles.values()) {
      try {
        closeSync(f.fd);
      } catch {}
    }
    openFiles.clear();
    openDirs.clear();
  };
  sftp.on("close", closeAllHandles);
  sftp.on("end", closeAllHandles);
  sftp.on("error", closeAllHandles);

  const schedule = (ms: number, fn: () => void) => {
    const t = setTimeout(() => {
      pendingTimers.delete(t);
      if (!closed) fn();
    }, ms);
    t.unref?.();
    pendingTimers.add(t);
  };

  const makeHandle = () => {
    const buf = Buffer.alloc(4);
    buf.writeUInt32BE(nextHandleId++, 0);
    return buf;
  };
  const keyOf = (handle: Buffer) => handle.toString("hex");
  const attrsFromStat = (st: ReturnType<typeof statSync>) => ({
    mode: st.mode,
    uid: st.uid || 0,
    gid: st.gid || 0,
    size: st.size,
    atime: Math.floor(st.atimeMs / 1000),
    mtime: Math.floor(st.mtimeMs / 1000),
  });

  sftp.on("STAT", (reqid, path) => {
    try {
      const st = statSync(fromSftpPath(path));
      sftp.attrs(reqid, attrsFromStat(st));
    } catch {
      sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
    }
  });
  sftp.on("LSTAT", (reqid, path) => {
    try {
      const st = lstatSync(fromSftpPath(path));
      sftp.attrs(reqid, attrsFromStat(st));
    } catch {
      sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
    }
  });
  sftp.on("REALPATH", (reqid, path) => {
    try {
      const real = realpathSync(fromSftpPath(path));
      const sftpFormatted = IS_WIN ? `/${real.replace(/\\/g, "/")}` : real;
      sftp.name(reqid, [{ filename: sftpFormatted, longname: sftpFormatted, attrs: {} as never }]);
    } catch {
      sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
    }
  });
  sftp.on("FSTAT", (reqid, handle) => {
    const entry = openFiles.get(keyOf(handle));
    if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
    try {
      sftp.attrs(reqid, attrsFromStat(fstatSync(entry.fd)));
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("MKDIR", (reqid, path) => {
    try {
      mkdirSync(fromSftpPath(path), { recursive: true });
      sftp.status(reqid, STATUS_CODE.OK);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("REMOVE", (reqid, path) => {
    try {
      unlinkSync(fromSftpPath(path));
      sftp.status(reqid, STATUS_CODE.OK);
    } catch {
      sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
    }
  });
  sftp.on("RENAME", (reqid, oldPath, newPath) => {
    try {
      renameSync(fromSftpPath(oldPath), fromSftpPath(newPath));
      sftp.status(reqid, STATUS_CODE.OK);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("OPEN", (reqid, filename, flags) => {
    try {
      const native = fromSftpPath(filename);
      let nodeFlags = "r";
      const write = (flags & OPEN_MODE.WRITE) !== 0;
      const read = (flags & OPEN_MODE.READ) !== 0;
      const trunc = (flags & OPEN_MODE.TRUNC) !== 0;
      const creat = (flags & OPEN_MODE.CREAT) !== 0;
      const excl = (flags & OPEN_MODE.EXCL) !== 0;
      if (write && read) nodeFlags = trunc ? "w+" : creat ? (excl ? "wx+" : "a+") : "r+";
      else if (write) nodeFlags = creat && excl ? "wx" : trunc || creat ? "w" : "r+";
      const fd = openSync(native, nodeFlags);
      const handle = makeHandle();
      openFiles.set(keyOf(handle), { fd, path: native });
      sftp.handle(reqid, handle);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("SETSTAT", (reqid, path, attrs) => {
    try {
      if (attrs && typeof attrs.mode === "number") {
        chmodSync(fromSftpPath(path), attrs.mode & 0o7777);
      }
      sftp.status(reqid, STATUS_CODE.OK);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("FSETSTAT", (reqid) => {
    sftp.status(reqid, STATUS_CODE.OK);
  });
  sftp.on("READ", (reqid, handle, offset, length) => {
    if (control.stallReads) return;
    const execute = () => {
      const entry = openFiles.get(keyOf(handle));
      if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
      try {
        const buf = Buffer.alloc(length);
        const n = readSync(entry.fd, buf, 0, length, offset);
        if (n === 0) sftp.status(reqid, STATUS_CODE.EOF);
        else sftp.data(reqid, buf.subarray(0, n));
      } catch {
        sftp.status(reqid, STATUS_CODE.FAILURE);
      }
    };
    if (control.delayReadMs > 0) schedule(control.delayReadMs, execute);
    else execute();
  });
  sftp.on("WRITE", (reqid, handle, offset, data) => {
    if (control.stallWrites) return;
    const execute = () => {
      const entry = openFiles.get(keyOf(handle));
      if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
      try {
        writeSync(entry.fd, data, 0, data.length, offset);
        sftp.status(reqid, STATUS_CODE.OK);
      } catch {
        sftp.status(reqid, STATUS_CODE.FAILURE);
      }
    };
    if (control.delayWriteMs > 0) schedule(control.delayWriteMs, execute);
    else execute();
  });
  sftp.on("OPENDIR", (reqid, path) => {
    try {
      const native = fromSftpPath(path);
      const entries = readdirSync(native);
      const handle = makeHandle();
      openDirs.set(keyOf(handle), { path: native, entries, done: false });
      sftp.handle(reqid, handle);
    } catch {
      sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
    }
  });
  sftp.on("READDIR", (reqid, handle) => {
    const entry = openDirs.get(keyOf(handle));
    if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
    if (entry.done) return sftp.status(reqid, STATUS_CODE.EOF);
    entry.done = true;
    const list = entry.entries.map((name) => {
      const st = statSync(join(entry.path, name));
      return {
        filename: name,
        longname: name,
        attrs: attrsFromStat(st),
      };
    });
    sftp.name(reqid, list);
  });
  sftp.on("CLOSE", (reqid, handle) => {
    const k = keyOf(handle);
    const f = openFiles.get(k);
    if (f) {
      try {
        closeSync(f.fd);
      } catch {}
      openFiles.delete(k);
    }
    openDirs.delete(k);
    sftp.status(reqid, STATUS_CODE.OK);
  });
}

function generateValidEd25519KeyPair() {
  // Work around upstream ssh2 keygen.js bug where leading 0x00 in Ed25519 pubkey (~1/256) yields a 31-byte key
  for (;;) {
    const kp = utils.generateKeyPairSync("ed25519");
    if (!(utils.parseKey(kp.private) instanceof Error) && !(utils.parseKey(kp.public) instanceof Error)) {
      return kp;
    }
  }
}

async function startTestSshServer(options: {
  username: string;
  password?: string;
  authorizedPubKey?: Buffer;
  enableSftp?: boolean;
  enableTcpForward?: boolean;
}): Promise<TestSshServerHandle> {
  const keyPair = generateValidEd25519KeyPair();
  const activeConnections = new Set<Connection>();
  const sftpControl: SftpFaultControl = {
    delayWriteMs: 0,
    delayReadMs: 0,
    stallWrites: false,
    stallReads: false,
  };
  let failNextSessionPreFlight = false;

  const server = new SshServer(
    { hostKeys: [keyPair.private] },
    (client) => {
      activeConnections.add(client);
      client.on("error", () => {});
      client.on("close", () => activeConnections.delete(client));

      client.on("authentication", (ctx) => {
        if (ctx.username !== options.username) {
          return ctx.reject(["publickey", "password"]);
        }
        if (
          ctx.method === "publickey"
          && options.authorizedPubKey
          && ctx.key.data.equals(options.authorizedPubKey)
        ) {
          if (ctx.signature) {
            const parsed = utils.parseKey(options.authorizedPubKey);
            if (!(parsed instanceof Error) && !Array.isArray(parsed)) {
              if (parsed.verify(ctx.blob!, ctx.signature, ctx.hashAlgo) === true) {
                return ctx.accept();
              }
            }
            return ctx.reject();
          }
          return ctx.accept();
        }
        if (ctx.method === "password" && options.password && ctx.password === options.password) {
          return ctx.accept();
        }
        return ctx.reject(["publickey", "password"]);
      });

      client.on("ready", () => {
        if (options.enableTcpForward) {
          client.on("tcpip", (accept, reject, info) => {
            const sock = netConnect(info.destPort, info.destIP, () => {
              const channel = accept();
              channel.on("error", () => {});
              sock.pipe(channel);
              channel.pipe(sock);
              channel.on("close", () => sock.destroy());
              sock.on("close", () => channel.close());
            });
            sock.on("error", () => reject());
          });
        }

        client.on("session", (accept, reject) => {
          if (failNextSessionPreFlight) {
            failNextSessionPreFlight = false;
            reject();
            client.end();
            return;
          }
          const session = accept();
          session.on("sftp", (acceptSftp, rejectSftp) => {
            if (options.enableSftp === false) {
              rejectSftp();
              return;
            }
            attachRealSftp(acceptSftp, sftpControl);
          });

          session.on("exec", (acceptExec, _rejectExec, info) => {
            const stream = acceptExec();
            const cmd = info.command;

            let child;
            if (IS_WIN) {
              // Simulate Windows OpenSSH default cmd.exe launcher (where `sh -c ...` fails
              // cleanly with non-zero exit + empty stdout so auto-detect picks PowerShell!)
              if (cmd.startsWith("sh -c ")) {
                stream.exit(1);
                stream.end();
                return;
              }

              // Parse powershell.exe / pwsh.exe invocations cleanly without shell quoting issues
              const psMatch = /^(pwsh\.exe|powershell\.exe)\s+(.*)$/i.exec(cmd.trim());
              child = psMatch
                ? spawn(psMatch[1]!, psMatch[2]!.split(/\s+/), {
                    stdio: ["pipe", "pipe", "pipe"],
                    windowsHide: true,
                  })
                : spawn("cmd.exe", ["/d", "/s", "/c", cmd], {
                    stdio: ["pipe", "pipe", "pipe"],
                    windowsHide: true,
                  });
            } else {
              child = spawn("/bin/sh", ["-c", cmd], {
                stdio: ["pipe", "pipe", "pipe"],
                detached: true,
              });
            }

            stream.on("error", () => {});
            stream.stderr.on("error", () => {});
            child.stdin!.on("error", () => {});
            child.stdout!.on("error", () => {});
            child.stderr!.on("error", () => {});

            stream.pipe(child.stdin!);
            child.stdout!.pipe(stream, { end: false });
            child.stderr!.pipe(stream.stderr, { end: false });
            let exited = false;
            child.on("error", (err) => {
              if (exited) return;
              exited = true;
              stream.stderr.write(`${err.message}\n`);
              stream.exit(127);
              stream.end();
            });
            child.on("close", (code) => {
              if (exited) return;
              exited = true;
              stream.exit(code ?? 1);
              stream.end();
            });
            stream.on("close", () => {
              if (!exited) {
                try {
                  if (!IS_WIN && child.pid) {
                    process.kill(-child.pid, "SIGKILL");
                  } else {
                    child.kill();
                  }
                } catch {
                  try {
                    child.kill();
                  } catch {}
                }
                child.stdout?.destroy();
                child.stderr?.destroy();
                child.unref?.();
              }
            });
          });
        });
      });
    },
  );

  await new Promise<void>((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => resolvePromise());
  });
  const port = (server.address() as AddressInfo).port;
  const pubParts = keyPair.public.trim().split(/\s+/);
  const hostPubKeyLine = `[127.0.0.1]:${port} ${pubParts[0]} ${pubParts[1]}`;

  return {
    port,
    hostPubKeyLine,
    activeConnections,
    sftpControl,
    dropNextSessionPreFlight: () => {
      failNextSessionPreFlight = true;
    },
    close: async () => {
      for (const conn of activeConnections) {
        try {
          conn.end();
        } catch {}
      }
      await new Promise<void>((res) => server.close(() => res()));
    },
  };
}

function getText(result: { content: Array<{ type: string; text?: string }> }): string {
  return result.content.map((c) => c.text ?? "").join("\n");
}

describe("Live SSH2 + SFTP + ProxyJump + MCP End-to-End", () => {
  let rootTmp: string;
  let remoteSandbox: string;
  let localSandbox: string;
  let sshConfigPath: string;
  let knownHostsPath: string;
  let auditPath: string;

  let mainServer: TestSshServerHandle;
  let noSftpServer: TestSshServerHandle;
  let jumpServer: TestSshServerHandle;
  let untrustedServer: TestSshServerHandle;

  let mcpCtx: SshMcpServerContext;
  let mcpClient: McpClient;

  const secretPassword = "ProdTestPassword!9876";

  beforeAll(async () => {
    rootTmp = mkdtempSync(join(tmpdir(), "ssh-mcp-e2e-"));
    remoteSandbox = join(rootTmp, "remote");
    localSandbox = join(rootTmp, "local");
    mkdirSync(remoteSandbox, { recursive: true });
    mkdirSync(localSandbox, { recursive: true });

    // Generate real Ed25519 client keypair
    const clientKeyPair = generateValidEd25519KeyPair();
    const clientKeyPath = join(rootTmp, "id_ed25519");
    writeFileSync(clientKeyPath, clientKeyPair.private, { mode: 0o600 });
    const parsedPub = utils.parseKey(clientKeyPair.public);
    if (parsedPub instanceof Error || Array.isArray(parsedPub)) {
      throw new Error("Failed to parse generated client public key");
    }
    const clientPubBlob = parsedPub.getPublicSSH();

    // Start 4 real in-process SSH2 servers:
    // 1. mainServer (key auth + SFTP + real PowerShell)
    // 2. noSftpServer (password auth + SFTP disabled -> tests pipe fallback & password auth!)
    // 3. jumpServer (bastion for multi-hop ProxyJump -> forwards to mainServer!)
    // 4. untrustedServer (NOT in known_hosts -> verifies fail-closed host key verification!)
    mainServer = await startTestSshServer({
      username: "testops",
      authorizedPubKey: clientPubBlob,
      enableSftp: true,
    });
    noSftpServer = await startTestSshServer({
      username: "pwuser",
      password: secretPassword,
      enableSftp: false,
    });
    jumpServer = await startTestSshServer({
      username: "bastion",
      authorizedPubKey: clientPubBlob,
      enableTcpForward: true,
    });
    untrustedServer = await startTestSshServer({
      username: "testops",
      authorizedPubKey: clientPubBlob,
    });

    knownHostsPath = join(rootTmp, "known_hosts");
    writeFileSync(
      knownHostsPath,
      [
        mainServer.hostPubKeyLine,
        noSftpServer.hostPubKeyLine,
        jumpServer.hostPubKeyLine,
        // intentionally omit untrustedServer!
      ].join("\n") + "\n",
    );

    const norm = (p: string) => p.replace(/\\/g, "/");
    const proxyBridgePath = join(rootTmp, "proxy-bridge.mjs");
    writeFileSync(
      proxyBridgePath,
      [
        'import { connect } from "node:net";',
        "const host = process.argv[2];",
        "const port = Number(process.argv[3]);",
        "const sock = connect(port, host, () => { process.stderr.write('INF Established tunnel to ' + host + '\\n'); });",
        "process.stdin.on('error', () => {});",
        "process.stdout.on('error', () => {});",
        "sock.on('error', (err) => { process.stderr.write(String(err.message) + '\\n'); process.exit(1); });",
        "process.stdin.pipe(sock);",
        "sock.pipe(process.stdout);",
        "sock.on('close', () => process.exit(0));",
        "process.stdin.on('end', () => sock.end());",
      ].join("\n"),
    );
    sshConfigPath = join(rootTmp, "ssh_config");
    writeFileSync(
      sshConfigPath,
      [
        "Host main-box main-ro",
        "  HostName 127.0.0.1",
        `  Port ${mainServer.port}`,
        "  User testops",
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host nosftp-pw",
        "  HostName 127.0.0.1",
        `  Port ${noSftpServer.port}`,
        "  User pwuser",
        "  PubkeyAuthentication no",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host jump-host",
        "  HostName 127.0.0.1",
        `  Port ${jumpServer.port}`,
        "  User bastion",
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host via-jump",
        "  HostName 127.0.0.1",
        `  Port ${mainServer.port}`,
        "  User testops",
        "  ProxyJump jump-host",
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host via-proxycmd",
        "  HostName 127.0.0.1",
        `  Port ${mainServer.port}`,
        "  User testops",
        `  ProxyCommand "${norm(process.execPath)}" "${norm(proxyBridgePath)}" %h %p`,
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host via-proxycmd-badauth",
        "  HostName 127.0.0.1",
        `  Port ${mainServer.port}`,
        "  User wronguser",
        `  ProxyCommand "${norm(process.execPath)}" "${norm(proxyBridgePath)}" %h %p`,
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
        "",
        "Host untrusted-box",
        "  HostName 127.0.0.1",
        `  Port ${untrustedServer.port}`,
        "  User testops",
        `  IdentityFile ${norm(clientKeyPath)}`,
        "  IdentitiesOnly yes",
        `  UserKnownHostsFile ${norm(knownHostsPath)}`,
        "  GlobalKnownHostsFile none",
      ].join("\n"),
    );

    auditPath = join(rootTmp, "audit.jsonl");
    const policyStore = new PolicyStore({
      config: {
        defaultSshConfig: sshConfigPath,
        auditLogPath: auditPath,
        hosts: {
          "main-box": { description: "Primary test box", transport: "ssh2" },
          "main-ro": { description: "Production read-only replica", readOnly: true, transport: "ssh2" },
          "nosftp-pw": {
            description: "Password-only host without SFTP",
            password: "env:E2E_TEST_SSH_PASS",
            transport: "ssh2",
          },
          "via-jump": { description: "Host behind bastion", transport: "ssh2" },
          "via-proxycmd": { description: "Host over native ssh2 ProxyCommand", transport: "auto" },
          "via-proxycmd-badauth": { description: "Bad auth over healthy ProxyCommand", transport: "auto" },
          "untrusted-box": { transport: "ssh2" },
        },
      },
      secrets: {},
      env: { ...process.env, E2E_TEST_SSH_PASS: secretPassword },
    });

    mcpCtx = createSshMcpServer({
      poolOptions: { policyStore },
      auditLogger: new AuditLogger(auditPath, (t) => policyStore.redact(t)),
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await mcpCtx.server.connect(serverTransport);
    mcpClient = new McpClient({ name: "e2e-test-client", version: "1.0.0" });
    await mcpClient.connect(clientTransport);
  }, 30_000);

  afterAll(async () => {
    await mcpClient?.close().catch(() => {});
    await mcpCtx?.dispose().catch(() => {});
    await Promise.all([
      mainServer?.close(),
      noSftpServer?.close(),
      jumpServer?.close(),
      untrustedServer?.close(),
    ]);
    if (rootTmp) rmSync(rootTmp, { recursive: true, force: true });
  });

  it("registers all 15 MCP tools with accurate annotations", async () => {
    const listed = await mcpClient.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "ssh_bg_kill",
      "ssh_bg_start",
      "ssh_bg_status",
      "ssh_connect",
      "ssh_disconnect",
      "ssh_download",
      "ssh_edit",
      "ssh_exec",
      "ssh_find",
      "ssh_grep",
      "ssh_hosts",
      "ssh_ls",
      "ssh_read",
      "ssh_upload",
      "ssh_write",
    ]);
    const readTool = listed.tools.find((t) => t.name === "ssh_read")!;
    expect(readTool.annotations?.readOnlyHint).toBe(true);
    const execTool = listed.tools.find((t) => t.name === "ssh_exec")!;
    expect(execTool.annotations?.destructiveHint).toBe(true);
  });

  it("connects via ssh_connect, detects remote shell, and fails closed on unknown host keys", async () => {
    const res = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "main-box" },
    });
    expect(res.isError, getText(res as never)).not.toBe(true);
    const data = JSON.parse(getText(res as never));
    expect(data.connected).toBe(true);
    expect(data.platform).toBe(EXPECTED_PLATFORM);
    expect(IS_WIN ? ["pwsh", "powershell"] : ["bash", "zsh", "sh"]).toContain(data.shell);
    expect(data.transport).toBe("ssh2");
    expect(data.reusesConnection).toBe(true);

    const untrusted = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "untrusted-box" },
    });
    expect(untrusted.isError).toBe(true);
    expect(getText(untrusted as never)).toMatch(/known_hosts/);

    // Verify ssh_connect with explicit ssh_config/transport override is reused by subsequent calls
    const explicitConn = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "main-box", ssh_config: sshConfigPath, transport: "ssh2" },
    });
    expect(explicitConn.isError, getText(explicitConn as never)).not.toBe(true);
    const listRes = await mcpClient.callTool({
      name: "ssh_hosts",
      arguments: {},
    });
    const listData = JSON.parse(getText(listRes as never));
    const mainConns = listData.activeConnections.filter(
      (c: { target: string }) => c.target === "main-box",
    );
    expect(mainConns).toHaveLength(1);
  });

  it("performs atomic ssh_write (overwrite=false default), ssh_read, and optimistic-locked ssh_edit with dry_run", async () => {
    const filePath = join(remoteSandbox, "app.conf");

    // Initial write succeeds
    const w1 = await mcpClient.callTool({
      name: "ssh_write",
      arguments: {
        target: "main-box",
        path: filePath,
        content: "host=127.0.0.1\r\nport=8080\r\nmode=prod\r\n",
      },
    });
    expect(w1.isError).not.toBe(true);
    const w1Data = JSON.parse(getText(w1 as never));
    expect(w1Data.created).toBe(true);

    // Second write without overwrite=true MUST fail closed!
    const w2 = await mcpClient.callTool({
      name: "ssh_write",
      arguments: {
        target: "main-box",
        path: filePath,
        content: "clobbered",
      },
    });
    expect(w2.isError).toBe(true);
    expect(getText(w2 as never)).toMatch(/already exists/i);

    // Read file and capture SHA-256
    const r1 = await mcpClient.callTool({
      name: "ssh_read",
      arguments: { target: "main-box", path: filePath },
    });
    expect(r1.isError).not.toBe(true);
    const r1Text = getText(r1 as never);
    expect(r1Text).toContain("EOL: crlf");
    expect(r1Text).toContain(`SHA256: ${w1Data.sha256}`);
    expect(r1Text).toContain("2: port=8080");

    // Dry-run edit previews diff without modifying file on disk
    const dry = await mcpClient.callTool({
      name: "ssh_edit",
      arguments: {
        target: "main-box",
        path: filePath,
        edits: [{ old_text: "port=8080", new_text: "port=9090" }],
        expected_sha256: w1Data.sha256,
        dry_run: true,
      },
    });
    expect(dry.isError).not.toBe(true);
    expect(getText(dry as never)).toContain("DryRun: true");
    expect(getText(dry as never)).toContain("-port=8080");
    expect(getText(dry as never)).toContain("+port=9090");
    expect(readFileSync(filePath, "utf8")).toContain("port=8080");

    // Wrong expected_sha256 MUST abort with CONFLICT
    const conflict = await mcpClient.callTool({
      name: "ssh_edit",
      arguments: {
        target: "main-box",
        path: filePath,
        edits: [{ old_text: "port=8080", new_text: "port=9090" }],
        expected_sha256: "0".repeat(64),
      },
    });
    expect(conflict.isError).toBe(true);
    expect(getText(conflict as never)).toContain("CONFLICT");

    // Real edit with matching sha256 commits atomically and preserves CRLF
    const applied = await mcpClient.callTool({
      name: "ssh_edit",
      arguments: {
        target: "main-box",
        path: filePath,
        edits: [{ old_text: "port=8080", new_text: "port=9090" }],
        expected_sha256: w1Data.sha256,
      },
    });
    expect(applied.isError, getText(applied as never)).not.toBe(true);
    expect(readFileSync(filePath, "utf8")).toBe("host=127.0.0.1\r\nport=9090\r\nmode=prod\r\n");
  });

  it("lists, finds, greps, and runs ssh_exec with mandatory cwd (fail-closed on missing cwd)", async () => {
    const subDir = join(remoteSandbox, "src");
    mkdirSync(subDir, { recursive: true });
    writeFileSync(join(subDir, "service.ts"), "export const SERVICE_PORT = 9090;\n// prod marker\n");

    const ls = await mcpClient.callTool({
      name: "ssh_ls",
      arguments: { target: "main-box", path: remoteSandbox },
    });
    expect(ls.isError).not.toBe(true);
    const lsData = JSON.parse(getText(ls as never));
    expect(lsData.entries.some((e: { name: string }) => e.name === "src")).toBe(true);

    const found = await mcpClient.callTool({
      name: "ssh_find",
      arguments: { target: "main-box", path: remoteSandbox, pattern: "*.ts" },
    });
    expect(found.isError).not.toBe(true);
    const findData = JSON.parse(getText(found as never));
    expect(findData.entries.map((e: { path: string }) => e.path)).toContain("src/service.ts");

    const grepped = await mcpClient.callTool({
      name: "ssh_grep",
      arguments: { target: "main-box", path: remoteSandbox, pattern: "SERVICE_PORT" },
    });
    expect(grepped.isError).not.toBe(true);
    const grepData = JSON.parse(getText(grepped as never));
    expect(grepData.count).toBe(1);
    expect(grepData.matches[0].lineNumber).toBe(1);

    // ssh_exec fails closed if cwd does not exist
    const badCwd = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: join(remoteSandbox, "does-not-exist-dir"),
        command: echoCmd("SHOULD_NOT_RUN"),
      },
    });
    expect(badCwd.isError).not.toBe(true);
    expect(getText(badCwd as never)).toContain(IS_WIN ? "ExitCode: 1" : "ExitCode: 66");
    expect(getText(badCwd as never)).not.toContain("SHOULD_NOT_RUN");

    // ssh_exec works with explicit cwd and "~"
    const okExec = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: subDir,
        command: IS_WIN ? "(Get-Location).Path" : "pwd -P",
      },
    });
    expect(okExec.isError).not.toBe(true);
    expect(getText(okExec as never)).toContain("ExitCode: 0");
    expect(getText(okExec as never).toLowerCase()).toContain(realpathSync(subDir).toLowerCase());
  });

  it("streams single files and recursive directories via SFTP and falls back to pipe when SFTP is unavailable", async () => {
    // 1. SFTP binary upload + SHA-256 verification + progress notifications + overwrite=false guard
    const binData = randomBytes(512 * 1024);
    const expectedHash = createHash("sha256").update(binData).digest("hex");
    const localBin = join(localSandbox, "artifact.bin");
    const remoteBin = join(remoteSandbox, "uploads", "artifact.bin");
    writeFileSync(localBin, binData);

    const uploadProgressEvents: Array<{ progress: number; total?: number }> = [];
    const up = await mcpClient.callTool(
      {
        name: "ssh_upload",
        arguments: {
          target: "main-box",
          local_path: localBin,
          remote_path: remoteBin,
        },
      },
      undefined,
      {
        onprogress: (p) => uploadProgressEvents.push(p),
      },
    );
    expect(up.isError).not.toBe(true);
    const upData = JSON.parse(getText(up as never));
    expect(upData.transport).toBe("sftp");
    expect(upData.bytesTransferred).toBe(binData.length);
    expect(upData.sha256).toBe(expectedHash);
    expect(upData.checksumVerified).toBe(true);
    expect(uploadProgressEvents.length).toBeGreaterThan(0);
    expect(uploadProgressEvents.at(-1)?.progress).toBe(binData.length);

    // 0-byte empty file upload + download via SFTP
    const localEmpty = join(localSandbox, "empty.txt");
    const remoteEmpty = join(remoteSandbox, "uploads", "empty.txt");
    const downloadedEmpty = join(localSandbox, "empty-dl.txt");
    writeFileSync(localEmpty, "");
    const upEmpty = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: localEmpty,
        remote_path: remoteEmpty,
      },
    });
    expect(upEmpty.isError, getText(upEmpty as never)).not.toBe(true);
    expect(JSON.parse(getText(upEmpty as never)).bytesTransferred).toBe(0);
    const dlEmpty = await mcpClient.callTool({
      name: "ssh_download",
      arguments: {
        target: "main-box",
        remote_path: remoteEmpty,
        local_path: downloadedEmpty,
      },
    });
    expect(dlEmpty.isError, getText(dlEmpty as never)).not.toBe(true);
    expect(readFileSync(downloadedEmpty).length).toBe(0);

    // Overwrite default false blocks second upload
    const upAgain = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: localBin,
        remote_path: remoteBin,
      },
    });
    expect(upAgain.isError).toBe(true);
    expect(getText(upAgain as never)).toMatch(/already exists/i);

    // Overwrite=true replaces existing remote file atomically
    const upOverwrite = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: localBin,
        remote_path: remoteBin,
        overwrite: true,
      },
    });
    expect(upOverwrite.isError, getText(upOverwrite as never)).not.toBe(true);
    expect(JSON.parse(getText(upOverwrite as never)).checksumVerified).toBe(true);

    // SFTP download back to local + progress notifications + SHA-256 verification
    const downloadedBin = join(localSandbox, "downloaded.bin");
    const downloadProgressEvents: Array<{ progress: number; total?: number }> = [];
    const dl = await mcpClient.callTool(
      {
        name: "ssh_download",
        arguments: {
          target: "main-box",
          remote_path: remoteBin,
          local_path: downloadedBin,
        },
      },
      undefined,
      {
        onprogress: (p) => downloadProgressEvents.push(p),
      },
    );
    expect(dl.isError).not.toBe(true);
    const dlData = JSON.parse(getText(dl as never));
    expect(dlData.transport).toBe("sftp");
    expect(dlData.sha256).toBe(expectedHash);
    expect(dlData.checksumVerified).toBe(true);
    expect(readFileSync(downloadedBin).equals(binData)).toBe(true);
    expect(downloadProgressEvents.length).toBeGreaterThan(0);
    expect(downloadProgressEvents.at(-1)?.progress).toBe(binData.length);

    // 2. Recursive directory upload + download with exclude
    const localBundle = join(localSandbox, "bundle");
    mkdirSync(join(localBundle, "nested"), { recursive: true });
    mkdirSync(join(localBundle, ".git"), { recursive: true });
    writeFileSync(join(localBundle, "a.txt"), "alpha");
    writeFileSync(join(localBundle, "nested", "b.txt"), "beta");
    writeFileSync(join(localBundle, ".git", "HEAD"), "ignored");
    writeFileSync(join(localBundle, "debug.log"), "ignored-log");

    const remoteBundle = join(remoteSandbox, "remote-bundle");
    const dirProgress: number[] = [];
    const upDir = await mcpClient.callTool(
      {
        name: "ssh_upload",
        arguments: {
          target: "main-box",
          local_path: localBundle,
          remote_path: remoteBundle,
          recursive: true,
          exclude: [".git", "*.log"],
        },
      },
      undefined,
      {
        onprogress: (p) => dirProgress.push(p.progress),
      },
    );
    expect(upDir.isError).not.toBe(true);
    // Verify strictly monotonic progress values (no duplicate progress notifications)
    for (let i = 1; i < dirProgress.length; i++) {
      expect(dirProgress[i]!).toBeGreaterThan(dirProgress[i - 1]!);
    }
    const upDirData = JSON.parse(getText(upDir as never));
    expect(upDirData.transport).toBe("sftp");
    expect(upDirData.filesTransferred).toBe(2);
    expect(existsSync(join(remoteBundle, "nested", "b.txt"))).toBe(true);
    expect(existsSync(join(remoteBundle, ".git"))).toBe(false);
    expect(existsSync(join(remoteBundle, "debug.log"))).toBe(false);

    const localBundleCopy = join(localSandbox, "bundle-downloaded");
    const dlDir = await mcpClient.callTool({
      name: "ssh_download",
      arguments: {
        target: "main-box",
        remote_path: remoteBundle,
        local_path: localBundleCopy,
        recursive: true,
      },
    });
    expect(dlDir.isError).not.toBe(true);
    const dlDirData = JSON.parse(getText(dlDir as never));
    expect(dlDirData.filesTransferred).toBe(2);
    expect(readFileSync(join(localBundleCopy, "nested", "b.txt"), "utf8")).toBe("beta");

    // 3. Password-auth host WITH SFTP DISABLED -> automatic pipe fallback!
    const remotePipeFile = join(remoteSandbox, "pipe-upload.bin");
    const pipeUp = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "nosftp-pw",
        local_path: localBin,
        remote_path: remotePipeFile,
      },
    });
    expect(pipeUp.isError).not.toBe(true);
    const pipeUpData = JSON.parse(getText(pipeUp as never));
    expect(pipeUpData.transport).toBe("pipe");
    expect(pipeUpData.sha256).toBe(expectedHash);
    expect(pipeUpData.checksumVerified).toBe(true);

    const localPipeDl = join(localSandbox, "pipe-download.bin");
    const pipeDl = await mcpClient.callTool({
      name: "ssh_download",
      arguments: {
        target: "nosftp-pw",
        remote_path: remotePipeFile,
        local_path: localPipeDl,
      },
    });
    expect(pipeDl.isError).not.toBe(true);
    const pipeDlData = JSON.parse(getText(pipeDl as never));
    expect(pipeDlData.transport).toBe("pipe");
    expect(pipeDlData.checksumVerified).toBe(true);
    expect(readFileSync(localPipeDl).equals(binData)).toBe(true);
  });

  it("supports multi-hop ProxyJump through a real bastion SSH2 server (including concurrent SFTP ssh_read and no-SFTP fallback)", async () => {
    const res = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "via-jump",
        cwd: remoteSandbox,
        command: echoCmd("THROUGH_BASTION_OK"),
      },
    });
    expect(res.isError).not.toBe(true);
    expect(getText(res as never)).toContain("THROUGH_BASTION_OK");

    // 8 concurrent ssh_read calls over ProxyJump (regression for multi-read over ProxyJump)
    const jumpReadA = join(remoteSandbox, "proxyjump-readme.md");
    const jumpReadB = join(remoteSandbox, "proxyjump-ws.log");
    const bodyA = Array.from({ length: 325 }, (_, i) => `readme-line-${i + 1}-${"x".repeat(16)}`).join("\n") + "\n";
    const bodyB = Array.from({ length: 35 }, (_, i) => `ws-log-line-${i + 1}-${"y".repeat(100)}`).join("\n") + "\n";
    writeFileSync(jumpReadA, bodyA, "utf8");
    writeFileSync(jumpReadB, bodyB, "utf8");

    const parallelReads = await Promise.all([
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadA } }),
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadB } }),
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadA } }),
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadB } }),
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadA } }),
      mcpClient.callTool({ name: "ssh_read", arguments: { target: "via-jump", path: jumpReadB } }),
    ]);
    for (let idx = 0; idx < parallelReads.length; idx++) {
      const r = parallelReads[idx]!;
      expect(r.isError, getText(r as never)).not.toBe(true);
      const expectedBytes = Buffer.byteLength(idx % 2 === 0 ? bodyA : bodyB, "utf8");
      const expectedLines = idx % 2 === 0 ? 325 : 35;
      expect(getText(r as never)).toContain(`Lines: 1-${expectedLines} of ${expectedLines} | Size: ${expectedBytes} bytes`);
    }

    // Host with SFTP disabled (nosftp-pw) transparently falls back to framed shell adapter for ssh_write/ssh_read/ssh_edit
    const noSftpTextPath = join(remoteSandbox, "nosftp-fallback.conf");
    const nsWrite = await mcpClient.callTool({
      name: "ssh_write",
      arguments: {
        target: "nosftp-pw",
        path: noSftpTextPath,
        content: "alpha=1\nkey=before\nomega=9\n",
      },
    });
    expect(nsWrite.isError, getText(nsWrite as never)).not.toBe(true);
    const nsRead = await mcpClient.callTool({
      name: "ssh_read",
      arguments: { target: "nosftp-pw", path: noSftpTextPath },
    });
    expect(nsRead.isError, getText(nsRead as never)).not.toBe(true);
    expect(getText(nsRead as never)).toContain("2: key=before");
    const nsEdit = await mcpClient.callTool({
      name: "ssh_edit",
      arguments: {
        target: "nosftp-pw",
        path: noSftpTextPath,
        edits: [{ old_text: "key=before", new_text: "key=after" }],
      },
    });
    expect(nsEdit.isError, getText(nsEdit as never)).not.toBe(true);
    expect(readFileSync(noSftpTextPath, "utf8")).toBe("alpha=1\nkey=after\nomega=9\n");
  }, 25_000);

  it("runs ProxyCommand natively over persistent ssh2 with parallel calls and SFTP", async () => {
    const connRes = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "via-proxycmd" },
    });
    expect(connRes.isError, getText(connRes as never)).not.toBe(true);
    const connData = JSON.parse(getText(connRes as never));
    expect(connData.connected).toBe(true);
    expect(connData.transport).toBe("ssh2");
    expect(connData.reusesConnection).toBe(true);

    // Parallel calls must reuse the single persistent ProxyCommand tunnel cleanly
    const [r1, r2, r3] = await Promise.all([
      mcpClient.callTool({
        name: "ssh_exec",
        arguments: { target: "via-proxycmd", cwd: remoteSandbox, command: echoCmd("PROXY_PAR_1") },
      }),
      mcpClient.callTool({
        name: "ssh_exec",
        arguments: { target: "via-proxycmd", cwd: remoteSandbox, command: echoCmd("PROXY_PAR_2") },
      }),
      mcpClient.callTool({
        name: "ssh_ls",
        arguments: { target: "via-proxycmd", path: remoteSandbox },
      }),
    ]);
    expect(r1.isError, getText(r1 as never)).not.toBe(true);
    expect(r2.isError, getText(r2 as never)).not.toBe(true);
    expect(r3.isError, getText(r3 as never)).not.toBe(true);
    expect(getText(r1 as never)).toContain("PROXY_PAR_1");
    expect(getText(r2 as never)).toContain("PROXY_PAR_2");

    // Native SFTP works directly over the persistent ProxyCommand tunnel
    const proxyLocal = join(localSandbox, "proxy-upload.bin");
    const proxyRemote = join(remoteSandbox, "proxy-upload.bin");
    writeFileSync(proxyLocal, randomBytes(64 * 1024));
    const upRes = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: { target: "via-proxycmd", local_path: proxyLocal, remote_path: proxyRemote },
    });
    expect(upRes.isError, getText(upRes as never)).not.toBe(true);
    const upData = JSON.parse(getText(upRes as never));
    expect(upData.transport).toBe("sftp");
    expect(upData.checksumVerified).toBe(true);

    const disc = await mcpClient.callTool({
      name: "ssh_disconnect",
      arguments: { target: "via-proxycmd" },
    });
    expect(disc.isError).not.toBe(true);

    // Healthy proxy stderr ('INF Established tunnel') must NOT clobber real SSH auth errors
    const badAuth = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "via-proxycmd-badauth" },
    });
    expect(badAuth.isError).toBe(true);
    expect(getText(badAuth as never)).toContain("[AUTH_OR_HOSTKEY_ERROR]");
    expect(getText(badAuth as never)).toMatch(/authentication methods failed/i);
  }, 25_000);

  it("enforces readOnly=true host policy while permitting read and download", async () => {
    const existingFile = join(remoteSandbox, "app.conf");
    const readRes = await mcpClient.callTool({
      name: "ssh_read",
      arguments: { target: "main-ro", path: existingFile },
    });
    expect(readRes.isError).not.toBe(true);

    const roDlPath = join(localSandbox, "ro-download.conf");
    const dlRes = await mcpClient.callTool({
      name: "ssh_download",
      arguments: { target: "main-ro", remote_path: existingFile, local_path: roDlPath },
    });
    expect(dlRes.isError).not.toBe(true);

    for (const call of [
      { name: "ssh_write", arguments: { target: "main-ro", path: join(remoteSandbox, "x.txt"), content: "no" } },
      { name: "ssh_edit", arguments: { target: "main-ro", path: existingFile, edits: [{ old_text: "mode=prod", new_text: "mode=dev" }] } },
      { name: "ssh_exec", arguments: { target: "main-ro", cwd: remoteSandbox, command: echoCmd("hi") } },
      { name: "ssh_upload", arguments: { target: "main-ro", local_path: roDlPath, remote_path: join(remoteSandbox, "up-ro.conf") } },
      { name: "ssh_bg_start", arguments: { target: "main-ro", cwd: remoteSandbox, command: sleepCmd(5) } },
    ]) {
      const blocked = await mcpClient.callTool(call);
      expect(blocked.isError).toBe(true);
      expect(getText(blocked as never)).toMatch(/readOnly=true/);
    }
  });

  it("runs detached background jobs (including >4KB commands) that survive ssh_disconnect and can be tailed and killed", async () => {
    const fillerStatements = Array.from({ length: 420 }, (_, i) =>
      IS_WIN
        ? `$bg_var_${i} = 'bg_segment_${i}_${(i * 4099).toString(36)}_${(i * 104729).toString(16)}'`
        : `bg_var_${i}='bg_segment_${i}_${(i * 4099).toString(36)}_${(i * 104729).toString(16)}'`,
    ).join("; ");
    const largeBgCommand = `${fillerStatements}; ${echoCmd("BG_STARTED_LARGE")}; ${sleepCmd(20)}; ${echoCmd("BG_DONE")}`;
    expect(largeBgCommand.length).toBeGreaterThan(16_000);

    const startRes = await mcpClient.callTool({
      name: "ssh_bg_start",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        label: "bg-ticker",
        command: largeBgCommand,
      },
    });
    expect(startRes.isError, getText(startRes as never)).not.toBe(true);
    const job = JSON.parse(getText(startRes as never));
    expect(job.jobId).toMatch(/^bg-/);
    expect(job.pid).toBeGreaterThan(0);

    // Also verify large >18KB synchronous ssh_exec command over live SSH2+SFTP transport (req-f96e2a & Win32-OpenSSH zero-stdin regression)
    const execFiller = Array.from({ length: 420 }, (_, i) =>
      IS_WIN
        ? `$exec_v_${i} = '排查段_${i}_${(i * 8191).toString(36)}_${(i * 104729).toString(16)}'`
        : `exec_v_${i}='排查段_${i}_${(i * 8191).toString(36)}_${(i * 104729).toString(16)}'`,
    ).join("\n");
    const largeExecRes = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: `${execFiller}\n${echoCmd("LARGE_SSH_EXEC_E2E_OK")}`,
        ...(IS_WIN ? { shell: "powershell" } : {}),
      },
    });
    expect(largeExecRes.isError, getText(largeExecRes as never)).not.toBe(true);
    expect(getText(largeExecRes as never)).toContain("LARGE_SSH_EXEC_E2E_OK");
    expect(getText(largeExecRes as never)).not.toContain("--- STDERR");

    // Also verify >18KB ssh_exec on SFTP-disabled host (`nosftp-pw`) falls back to zero-stdin chunked staging cleanly
    const largeNoSftpRes = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "nosftp-pw",
        cwd: remoteSandbox,
        command: `${execFiller}\n${echoCmd("LARGE_NOSFTP_EXEC_OK")}`,
        ...(IS_WIN ? { shell: "powershell" } : {}),
      },
    });
    expect(largeNoSftpRes.isError, getText(largeNoSftpRes as never)).not.toBe(true);
    expect(getText(largeNoSftpRes as never)).toContain("LARGE_NOSFTP_EXEC_OK");

    // Verify timeout/cancellation of one ssh_exec channel NEVER tears down sibling concurrent calls on the shared ssh2 connection!
    const siblingHealthy = mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: `${sleepCmd(4)}; ${echoCmd("SIBLING_SURVIVED_TIMEOUT")}`,
        timeout_seconds: 20,
      },
    });
    const doomedTimeout = mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: sleepCmd(15),
        timeout_seconds: 1,
      },
    });
    const [doomedRes, siblingRes] = await Promise.all([doomedTimeout, siblingHealthy]);
    expect(doomedRes.isError).toBe(true);
    expect(getText(doomedRes as never)).toContain("timed out");
    expect(siblingRes.isError, getText(siblingRes as never)).not.toBe(true);
    expect(getText(siblingRes as never)).toContain("SIBLING_SURVIVED_TIMEOUT");

    // Disconnect the SSH pool connection completely!
    await mcpClient.callTool({
      name: "ssh_disconnect",
      arguments: { target: "main-box" },
    });

    // Wait briefly for process to write first line, then check status (auto-reconnects!)
    await new Promise((r) => setTimeout(r, 1200));
    const statusRes = await mcpClient.callTool({
      name: "ssh_bg_status",
      arguments: { job_id: job.jobId, byte_offset: 0 },
    });
    expect(statusRes.isError).not.toBe(true);
    const st = JSON.parse(getText(statusRes as never));
    expect(st.running).toBe(true);
    expect(st.output).toContain("BG_STARTED_LARGE");

    // Kill and clean up remote process tree
    const killRes = await mcpClient.callTool({
      name: "ssh_bg_kill",
      arguments: { job_id: job.jobId, signal: "TERM", cleanup: true },
    });
    expect(killRes.isError).not.toBe(true);
    const killed = JSON.parse(getText(killRes as never));
    expect(killed.delivered || killed.alreadyExited).toBe(true);
    expect(killed.cleanedUp).toBe(true);

    // Also verify fast-exiting background job persists non-zero exitCode (exit 17) and clean UTF-8 output without NUL bytes
    const exitBgRes = await mcpClient.callTool({
      name: "ssh_bg_start",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        label: "bg-exit-code",
        command: `${echoCmd("BG_UTF8_奇安信_EXIT_17")}; exit 17`,
        ...(IS_WIN ? { shell: "powershell" } : {}),
      },
    });
    expect(exitBgRes.isError, getText(exitBgRes as never)).not.toBe(true);
    const exitJob = JSON.parse(getText(exitBgRes as never));
    let exitSt: { running: boolean; exitCode: number | null; output: string } | undefined;
    for (let poll = 0; poll < 25; poll++) {
      await new Promise((r) => setTimeout(r, 200));
      const pollRes = await mcpClient.callTool({
        name: "ssh_bg_status",
        arguments: { job_id: exitJob.jobId },
      });
      expect(pollRes.isError, getText(pollRes as never)).not.toBe(true);
      exitSt = JSON.parse(getText(pollRes as never));
      if (!exitSt!.running) break;
    }
    expect(exitSt?.running).toBe(false);
    expect(exitSt?.exitCode).toBe(17);
    expect(exitSt?.output.includes("\0")).toBe(false);
    expect(exitSt?.output).toContain("BG_UTF8_奇安信_EXIT_17");
    await mcpClient.callTool({
      name: "ssh_bg_kill",
      arguments: { job_id: exitJob.jobId, cleanup: true },
    });

    // Verify ssh_bg_start, ssh_bg_status, and ssh_bg_kill all recorded target, platform, and transport in audit.jsonl
    await mcpCtx.audit.flush();
    const bgAuditEntries = readFileSync(auditPath, "utf8")
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l))
      .filter((r) => r.tool === "ssh_bg_start" || r.tool === "ssh_bg_status" || r.tool === "ssh_bg_kill");
    for (const toolName of ["ssh_bg_start", "ssh_bg_status", "ssh_bg_kill"]) {
      const entry = [...bgAuditEntries].reverse().find((r) => r.tool === toolName && r.ok === true);
      expect(entry, `missing ok audit entry for ${toolName}`).toBeDefined();
      expect(entry.target).toBe("main-box");
      expect(entry.platform).toBe(EXPECTED_PLATFORM);
      expect(entry.transport).toBe("ssh2");
    }
  }, 30_000);

  it("aborts SFTP fastPut/fastGet on AbortSignal and stall watchdog, cleans up temp files, and keeps pool healthy", async () => {
    const cancelRemoteDir = join(remoteSandbox, "cancel-test");
    const cancelLocalDir = join(localSandbox, "cancel-test");
    mkdirSync(cancelRemoteDir, { recursive: true });
    mkdirSync(cancelLocalDir, { recursive: true });

    const payload = randomBytes(1536 * 1024); // 1.5 MiB across 48 x 32KB chunks
    const localSrc = join(cancelLocalDir, "big.bin");
    writeFileSync(localSrc, payload);

    // 1. Mid-transfer AbortSignal cancellation on upload
    const conn = await mcpCtx.pool.acquire({ target: "main-box" });
    const abortedRemoteDst = join(cancelRemoteDir, "aborted-up.bin");
    mainServer.sftpControl.delayWriteMs = 150;
    try {
      const ac = new AbortController();
      const abortTimer = setTimeout(() => ac.abort(), 80);
      await expect(
        uploadToRemote(
          mcpCtx.pool,
          conn,
          { localPath: localSrc, remotePath: abortedRemoteDst },
          ac.signal,
        ),
      ).rejects.toThrow(/aborted/i);
      clearTimeout(abortTimer);
    } finally {
      mainServer.sftpControl.delayWriteMs = 0;
    }
    expect(existsSync(abortedRemoteDst)).toBe(false);
    expect(readdirSync(cancelRemoteDir).filter((n) => n.includes(".ssh-mcp-up."))).toEqual([]);

    // 2. Stall watchdog timeout on upload (server stops acknowledging WRITE)
    const stalledRemoteDst = join(cancelRemoteDir, "stalled-up.bin");
    mainServer.sftpControl.stallWrites = true;
    try {
      await expect(
        uploadToRemote(mcpCtx.pool, conn, {
          localPath: localSrc,
          remotePath: stalledRemoteDst,
          stallTimeoutMs: 250,
        }),
      ).rejects.toThrow(/Transfer stalled/i);
    } finally {
      mainServer.sftpControl.stallWrites = false;
    }
    expect(existsSync(stalledRemoteDst)).toBe(false);
    expect(readdirSync(cancelRemoteDir).filter((n) => n.includes(".ssh-mcp-up."))).toEqual([]);

    // 3. Mid-transfer AbortSignal cancellation & stall watchdog on download
    const remoteSrc = join(cancelRemoteDir, "remote-big.bin");
    writeFileSync(remoteSrc, payload);

    const abortedLocalDst = join(cancelLocalDir, "aborted-dl.bin");
    mainServer.sftpControl.delayReadMs = 150;
    try {
      const ac = new AbortController();
      const abortTimer = setTimeout(() => ac.abort(), 80);
      await expect(
        downloadFromRemote(
          conn,
          { remotePath: remoteSrc, localPath: abortedLocalDst },
          ac.signal,
        ),
      ).rejects.toThrow(/aborted/i);
      clearTimeout(abortTimer);
    } finally {
      mainServer.sftpControl.delayReadMs = 0;
    }
    expect(existsSync(abortedLocalDst)).toBe(false);
    expect(readdirSync(cancelLocalDir).filter((n) => n.includes(".ssh-mcp-dl."))).toEqual([]);

    const stalledLocalDst = join(cancelLocalDir, "stalled-dl.bin");
    mainServer.sftpControl.stallReads = true;
    try {
      await expect(
        downloadFromRemote(conn, {
          remotePath: remoteSrc,
          localPath: stalledLocalDst,
          stallTimeoutMs: 250,
        }),
      ).rejects.toThrow(/Transfer stalled/i);
    } finally {
      mainServer.sftpControl.stallReads = false;
    }
    expect(existsSync(stalledLocalDst)).toBe(false);
    expect(readdirSync(cancelLocalDir).filter((n) => n.includes(".ssh-mcp-dl."))).toEqual([]);

    // 4. MCP-level notifications/cancelled flow (Client AbortSignal -> server extra.signal)
    const mcpCancelDst = join(cancelRemoteDir, "mcp-cancelled-up.bin");
    mainServer.sftpControl.delayWriteMs = 150;
    try {
      const ac = new AbortController();
      const abortTimer = setTimeout(() => ac.abort(), 100);
      await expect(
        mcpClient.callTool(
          {
            name: "ssh_upload",
            arguments: {
              target: "main-box",
              local_path: localSrc,
              remote_path: mcpCancelDst,
            },
          },
          undefined,
          { signal: ac.signal },
        ),
      ).rejects.toThrow();
      clearTimeout(abortTimer);
      // Allow server-side abort handler + remote temp cleanup to settle
      await new Promise((r) => setTimeout(r, 500));
    } finally {
      mainServer.sftpControl.delayWriteMs = 0;
    }
    expect(existsSync(mcpCancelDst)).toBe(false);
    expect(readdirSync(cancelRemoteDir).filter((n) => n.includes(".ssh-mcp-up."))).toEqual([]);

    // 5. Source file truncated mid-upload must abort immediately instead of infinite 0-byte loop
    const shrinkSrc = join(cancelLocalDir, "shrinking.bin");
    const shrinkDst = join(cancelRemoteDir, "shrinking-out.bin");
    writeFileSync(shrinkSrc, randomBytes(1536 * 1024));
    mainServer.sftpControl.delayWriteMs = 120;
    try {
      const truncateTimer = setTimeout(() => {
        try {
          truncateSync(shrinkSrc, 64 * 1024);
        } catch {}
      }, 60);
      await expect(
        uploadToRemote(mcpCtx.pool, conn, {
          localPath: shrinkSrc,
          remotePath: shrinkDst,
          stallTimeoutMs: 5_000,
        }),
      ).rejects.toThrow(/source file shrank/i);
      clearTimeout(truncateTimer);
    } finally {
      mainServer.sftpControl.delayWriteMs = 0;
    }
    expect(existsSync(shrinkDst)).toBe(false);
    expect(readdirSync(cancelRemoteDir).filter((n) => n.includes(".ssh-mcp-up."))).toEqual([]);
    // Verify local srcHandle was cleanly closed (no lingering fastXfer spin/fd leak on Windows)
    unlinkSync(shrinkSrc);
    expect(existsSync(shrinkSrc)).toBe(false);

    // 6. Mid-transfer TCP disconnect classifies as TRANSPORT_LOST_IN_FLIGHT and never resurrects evicted client
    const dropDst = join(cancelRemoteDir, "dropped-up.bin");
    mainServer.sftpControl.delayWriteMs = 150;
    try {
      const uploadPromise = mcpClient.callTool({
        name: "ssh_upload",
        arguments: {
          target: "main-box",
          local_path: localSrc,
          remote_path: dropDst,
        },
      });
      await new Promise((r) => setTimeout(r, 120));
      for (const serverConn of mainServer.activeConnections) {
        serverConn.end();
      }
      const dropRes = await uploadPromise;
      expect(dropRes.isError).toBe(true);
      expect(getText(dropRes as never)).toContain("[TRANSPORT_LOST_IN_FLIGHT]");
    } finally {
      mainServer.sftpControl.delayWriteMs = 0;
    }
    await new Promise((r) => setTimeout(r, 150));
    // Verify cleanupRemoteTempFallback did NOT resurrect a zombie SSH connection on the evicted client!
    expect(mainServer.activeConnections.size).toBe(0);
    expect(existsSync(dropDst)).toBe(false);

    // 7. Pooled SSH connection cleanly reconnects and remains healthy for subsequent calls
    const check = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: cancelRemoteDir,
        command: echoCmd("POOL_HEALTHY_AFTER_CANCEL"),
      },
    });
    expect(check.isError, getText(check as never)).not.toBe(true);
    expect(getText(check as never)).toContain("POOL_HEALTHY_AFTER_CANCEL");
  }, 30_000);

  it("auto-reconnects once transparently on pre-flight stale socket drop for both exec and SFTP", async () => {
    // Ensure main-box has an active pooled connection first
    const warm = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: { target: "main-box", cwd: remoteSandbox, command: echoCmd("WARM_OK") },
    });
    expect(warm.isError, getText(warm as never)).not.toBe(true);

    // 1. Pre-flight stale drop before ssh_exec
    mainServer.dropNextSessionPreFlight();

    const recovered = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: { target: "main-box", cwd: remoteSandbox, command: echoCmd("PREFLIGHT_RECOVERED") },
    });
    expect(recovered.isError, getText(recovered as never)).not.toBe(true);
    expect(getText(recovered as never)).toContain("PREFLIGHT_RECOVERED");

    // 2. Pre-flight stale drop before ssh_upload must auto-reconnect and keep SFTP (NOT degrade to pipe!)
    mainServer.dropNextSessionPreFlight();
    const sftpRetryLocal = join(localSandbox, "preflight-sftp.txt");
    const sftpRetryRemote = join(remoteSandbox, "preflight-sftp.txt");
    writeFileSync(sftpRetryLocal, "sftp-preflight-recovery-ok\n");
    const recoveredUpload = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: sftpRetryLocal,
        remote_path: sftpRetryRemote,
      },
    });
    expect(recoveredUpload.isError, getText(recoveredUpload as never)).not.toBe(true);
    const recoveredUploadData = JSON.parse(getText(recoveredUpload as never));
    expect(recoveredUploadData.transport).toBe("sftp");
    expect(recoveredUploadData.checksumVerified).toBe(true);

    // Verify pool kept the refreshed connection (no orphaned duplicate) and audit logged degraded=true
    await mcpCtx.audit.flush();
    const lines = readFileSync(auditPath, "utf8").trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const preflightEntry = [...lines].reverse().find(
      (r) => r.tool === "ssh_exec" && r.degraded === true && Array.isArray(r.warnings),
    );
    expect(preflightEntry).toBeDefined();
    expect(preflightEntry.warnings.some((w: string) => /Auto-reconnected/i.test(w))).toBe(true);
    const sftpPreflightEntry = [...lines].reverse().find(
      (r) => r.tool === "ssh_upload" && r.degraded === true && Array.isArray(r.warnings),
    );
    expect(sftpPreflightEntry).toBeDefined();
    expect(sftpPreflightEntry.warnings.some((w: string) => /Auto-reconnected/i.test(w))).toBe(true);
  }, 25_000);

  it("reports TRANSPORT_LOST_IN_FLIGHT if connection drops mid-command and writes redacted structured audit logs", async () => {
    // Start a long command and sever server TCP socket while in flight
    const inflightPromise = mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: sleepCmd(15),
        timeout_seconds: 20,
      },
    });

    await new Promise((r) => setTimeout(r, 600));
    for (const conn of mainServer.activeConnections) {
      conn.end();
    }

    const res = await inflightPromise;
    expect(res.isError).toBe(true);
    expect(getText(res as never)).toContain("[TRANSPORT_LOST_IN_FLIGHT]");
    expect(getText(res as never)).toMatch(/ref: req-[a-f0-9]{6}/);

    // Next call cleanly re-establishes a new pooled connection
    const recover = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: echoCmd("RECOVERED_OK"),
      },
    });
    expect(recover.isError).not.toBe(true);
    expect(getText(recover as never)).toContain("RECOVERED_OK");

    // Verify audit log recorded structured metadata and NEVER leaked the password
    await mcpCtx.audit.flush();
    const auditContent = readFileSync(auditPath, "utf8");
    expect(auditContent).not.toContain(secretPassword);
    const records = auditContent.trim().split(/\r?\n/).map((l) => JSON.parse(l));
    expect(records.every((r) => typeof r.reqId === "string" && r.reqId.startsWith("req-"))).toBe(true);
    expect(records.some((r) => r.errorCategory === "TRANSPORT_LOST_IN_FLIGHT")).toBe(true);
    expect(records.some((r) => r.errorCategory === "POLICY_BLOCKED")).toBe(true);
    expect(records.some((r) => r.errorCategory === "CONFLICT")).toBe(true);
    expect(
      records.some(
        (r) =>
          r.tool === "ssh_upload"
          && r.errorCategory === "CANCELLED"
          && r.error === "Request cancelled by MCP client (AbortSignal triggered)",
      ),
    ).toBe(true);
    expect(records.some((r) => r.tool === "ssh_upload" && r.degraded === true)).toBe(true);
  }, 25_000);
});
