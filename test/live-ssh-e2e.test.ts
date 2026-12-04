import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { connect as netConnect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import ssh2, { type Connection } from "ssh2";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditLogger } from "../src/audit/logger.js";
import { PolicyStore } from "../src/config/hosts-policy.js";
import { createSshMcpServer, type SshMcpServerContext } from "../src/server.js";

const { Server: SshServer, utils } = ssh2;
const { STATUS_CODE, OPEN_MODE } = utils.sftp;

function fromSftpPath(p: string): string {
  // Convert SFTP `/C:/foo/bar` back to Windows `C:\foo\bar`
  if (/^\/[A-Za-z]:\//.test(p)) {
    return win32.normalize(p.slice(1));
  }
  return win32.normalize(p);
}

interface TestSshServerHandle {
  port: number;
  hostPubKeyLine: string;
  activeConnections: Set<Connection>;
  /** Drop the next incoming SSH session request BEFORE opening the channel (simulates half-open NAT timeout). */
  dropNextSessionPreFlight: () => void;
  close: () => Promise<void>;
}

function attachRealSftp(acceptSftp: () => ssh2.SFTPWrapper): void {
  const sftp = acceptSftp();
  let nextHandleId = 1;
  const openFiles = new Map<string, { fd: number; path: string }>();
  const openDirs = new Map<string, { path: string; entries: string[]; done: boolean }>();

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
      const st = statSync(fromSftpPath(path));
      sftp.attrs(reqid, attrsFromStat(st));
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
      if (write && read) nodeFlags = trunc ? "w+" : creat ? "a+" : "r+";
      else if (write) nodeFlags = trunc || creat ? "w" : "r+";
      const fd = openSync(native, nodeFlags);
      const handle = makeHandle();
      openFiles.set(keyOf(handle), { fd, path: native });
      sftp.handle(reqid, handle);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
  });
  sftp.on("READ", (reqid, handle, offset, length) => {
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
  });
  sftp.on("WRITE", (reqid, handle, offset, data) => {
    const entry = openFiles.get(keyOf(handle));
    if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
    try {
      writeSync(entry.fd, data, 0, data.length, offset);
      sftp.status(reqid, STATUS_CODE.OK);
    } catch {
      sftp.status(reqid, STATUS_CODE.FAILURE);
    }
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

async function startTestSshServer(options: {
  username: string;
  password?: string;
  authorizedPubKey?: Buffer;
  enableSftp?: boolean;
  enableTcpForward?: boolean;
}): Promise<TestSshServerHandle> {
  const keyPair = utils.generateKeyPairSync("ed25519");
  const activeConnections = new Set<Connection>();
  let failNextSessionPreFlight = false;

  const server = new SshServer(
    { hostKeys: [keyPair.private] },
    (client) => {
      activeConnections.add(client);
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
            attachRealSftp(acceptSftp);
          });

          session.on("exec", (acceptExec, _rejectExec, info) => {
            const stream = acceptExec();
            const cmd = info.command;

            // Simulate Windows OpenSSH default cmd.exe launcher (where `sh -c ...` fails
            // cleanly with non-zero exit + empty stdout so auto-detect picks PowerShell!)
            if (cmd.startsWith("sh -c ")) {
              stream.exit(1);
              stream.end();
              return;
            }

            // Parse powershell.exe / pwsh.exe invocations cleanly without shell quoting issues
            const psMatch = /^(pwsh\.exe|powershell\.exe)\s+(.*)$/i.exec(cmd.trim());
            const child = psMatch
              ? spawn(psMatch[1]!, psMatch[2]!.split(/\s+/), {
                  stdio: ["pipe", "pipe", "pipe"],
                  windowsHide: true,
                })
              : spawn("cmd.exe", ["/d", "/s", "/c", cmd], {
                  stdio: ["pipe", "pipe", "pipe"],
                  windowsHide: true,
                });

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
                  child.kill();
                } catch {}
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
    const clientKeyPair = utils.generateKeyPairSync("ed25519");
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

  it("connects via ssh_connect, detects Windows PowerShell, and fails closed on unknown host keys", async () => {
    const res = await mcpClient.callTool({
      name: "ssh_connect",
      arguments: { target: "main-box" },
    });
    expect(res.isError, getText(res as never)).not.toBe(true);
    const data = JSON.parse(getText(res as never));
    expect(data.connected).toBe(true);
    expect(data.platform).toBe("windows");
    expect(["pwsh", "powershell"]).toContain(data.shell);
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
        command: "Write-Output SHOULD_NOT_RUN",
      },
    });
    expect(badCwd.isError).not.toBe(true);
    expect(getText(badCwd as never)).toContain("ExitCode: 1");
    expect(getText(badCwd as never)).not.toContain("SHOULD_NOT_RUN");

    // ssh_exec works with explicit cwd and "~"
    const okExec = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: subDir,
        command: "(Get-Location).Path",
      },
    });
    expect(okExec.isError).not.toBe(true);
    expect(getText(okExec as never)).toContain("ExitCode: 0");
    expect(getText(okExec as never).toLowerCase()).toContain(subDir.toLowerCase());
  });

  it("streams single files and recursive directories via SFTP and falls back to pipe when SFTP is unavailable", async () => {
    // 1. SFTP binary upload + SHA-256 verification + overwrite=false guard
    const binData = randomBytes(128 * 1024);
    const expectedHash = createHash("sha256").update(binData).digest("hex");
    const localBin = join(localSandbox, "artifact.bin");
    const remoteBin = join(remoteSandbox, "uploads", "artifact.bin");
    writeFileSync(localBin, binData);

    const up = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: localBin,
        remote_path: remoteBin,
      },
    });
    expect(up.isError).not.toBe(true);
    const upData = JSON.parse(getText(up as never));
    expect(upData.transport).toBe("sftp");
    expect(upData.bytesTransferred).toBe(binData.length);
    expect(upData.sha256).toBe(expectedHash);
    expect(upData.checksumVerified).toBe(true);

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

    // SFTP download back to local + SHA-256 verification
    const downloadedBin = join(localSandbox, "downloaded.bin");
    const dl = await mcpClient.callTool({
      name: "ssh_download",
      arguments: {
        target: "main-box",
        remote_path: remoteBin,
        local_path: downloadedBin,
      },
    });
    expect(dl.isError).not.toBe(true);
    const dlData = JSON.parse(getText(dl as never));
    expect(dlData.transport).toBe("sftp");
    expect(dlData.sha256).toBe(expectedHash);
    expect(dlData.checksumVerified).toBe(true);
    expect(readFileSync(downloadedBin).equals(binData)).toBe(true);

    // 2. Recursive directory upload + download with exclude
    const localBundle = join(localSandbox, "bundle");
    mkdirSync(join(localBundle, "nested"), { recursive: true });
    mkdirSync(join(localBundle, ".git"), { recursive: true });
    writeFileSync(join(localBundle, "a.txt"), "alpha");
    writeFileSync(join(localBundle, "nested", "b.txt"), "beta");
    writeFileSync(join(localBundle, ".git", "HEAD"), "ignored");
    writeFileSync(join(localBundle, "debug.log"), "ignored-log");

    const remoteBundle = join(remoteSandbox, "remote-bundle");
    const upDir = await mcpClient.callTool({
      name: "ssh_upload",
      arguments: {
        target: "main-box",
        local_path: localBundle,
        remote_path: remoteBundle,
        recursive: true,
        exclude: [".git", "*.log"],
      },
    });
    expect(upDir.isError).not.toBe(true);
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

  it("supports multi-hop ProxyJump through a real bastion SSH2 server", async () => {
    const res = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "via-jump",
        cwd: remoteSandbox,
        command: "Write-Output 'THROUGH_BASTION_OK'",
      },
    });
    expect(res.isError).not.toBe(true);
    expect(getText(res as never)).toContain("THROUGH_BASTION_OK");
  });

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
      { name: "ssh_exec", arguments: { target: "main-ro", cwd: remoteSandbox, command: "Write-Output hi" } },
      { name: "ssh_upload", arguments: { target: "main-ro", local_path: roDlPath, remote_path: join(remoteSandbox, "up-ro.conf") } },
      { name: "ssh_bg_start", arguments: { target: "main-ro", cwd: remoteSandbox, command: "Start-Sleep 5" } },
    ]) {
      const blocked = await mcpClient.callTool(call);
      expect(blocked.isError).toBe(true);
      expect(getText(blocked as never)).toMatch(/readOnly=true/);
    }
  });

  it("runs detached background jobs that survive ssh_disconnect and can be tailed and killed", async () => {
    const startRes = await mcpClient.callTool({
      name: "ssh_bg_start",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        label: "bg-ticker",
        command: "Write-Output 'BG_STARTED'; Start-Sleep -Seconds 20; Write-Output 'BG_DONE'",
      },
    });
    expect(startRes.isError).not.toBe(true);
    const job = JSON.parse(getText(startRes as never));
    expect(job.jobId).toMatch(/^bg-/);
    expect(job.pid).toBeGreaterThan(0);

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
    expect(st.output).toContain("BG_STARTED");

    // Kill and clean up remote process tree
    const killRes = await mcpClient.callTool({
      name: "ssh_bg_kill",
      arguments: { job_id: job.jobId, signal: "TERM", cleanup: true },
    });
    expect(killRes.isError).not.toBe(true);
    const killed = JSON.parse(getText(killRes as never));
    expect(killed.delivered || killed.alreadyExited).toBe(true);
    expect(killed.cleanedUp).toBe(true);
  }, 30_000);

  it("auto-reconnects once transparently on pre-flight stale socket drop and records degraded audit entry", async () => {
    // Ensure main-box has an active pooled connection first
    const warm = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: { target: "main-box", cwd: remoteSandbox, command: "Write-Output WARM_OK" },
    });
    expect(warm.isError, getText(warm as never)).not.toBe(true);

    // Simulate half-open NAT timeout: next session open is rejected + socket closed before channel starts
    mainServer.dropNextSessionPreFlight();

    const recovered = await mcpClient.callTool({
      name: "ssh_exec",
      arguments: { target: "main-box", cwd: remoteSandbox, command: "Write-Output PREFLIGHT_RECOVERED" },
    });
    expect(recovered.isError, getText(recovered as never)).not.toBe(true);
    expect(getText(recovered as never)).toContain("PREFLIGHT_RECOVERED");

    // Verify pool kept the refreshed connection (no orphaned duplicate) and audit logged degraded=true
    await mcpCtx.audit.flush();
    const lines = readFileSync(auditPath, "utf8").trim().split(/\r?\n/).map((l) => JSON.parse(l));
    const preflightEntry = [...lines].reverse().find(
      (r) => r.tool === "ssh_exec" && r.degraded === true && Array.isArray(r.warnings),
    );
    expect(preflightEntry).toBeDefined();
    expect(preflightEntry.warnings.some((w: string) => /Auto-reconnected/i.test(w))).toBe(true);
  }, 25_000);

  it("reports TRANSPORT_LOST_IN_FLIGHT if connection drops mid-command and writes redacted structured audit logs", async () => {
    // Start a long command and sever server TCP socket while in flight
    const inflightPromise = mcpClient.callTool({
      name: "ssh_exec",
      arguments: {
        target: "main-box",
        cwd: remoteSandbox,
        command: "Start-Sleep -Seconds 15",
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
        command: "Write-Output RECOVERED_OK",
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
    expect(records.some((r) => r.tool === "ssh_upload" && r.degraded === true)).toBe(true);
  }, 25_000);
});
