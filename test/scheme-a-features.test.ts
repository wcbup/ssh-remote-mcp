import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { createServer, connect as netConnect, type AddressInfo, type Server as NetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ssh2 from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { PolicyStore } from "../src/config/hosts-policy.js";
import { tokenizeKnownHostsPaths } from "../src/config/ssh-config.js";
import { parseSshTarget } from "../src/config/target.js";
import { classifyError } from "../src/errors.js";
import { createSshTransport } from "../src/transport/factory.js";
import { ConnectionPool } from "../src/transport/pool.js";
import {
  connectSocks5,
  ipv6ToBytes,
  parseSocks5ProxySpec,
  tryParseSocks5ProxyCommand,
} from "../src/transport/socks5.js";

const { Server: SshServer, utils } = ssh2;

const tempDirs: string[] = [];
function makeTmpDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-scheme-a-"));
  tempDirs.push(dir);
  return dir;
}

const closers: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (closers.length > 0) {
    const fn = closers.pop()!;
    await fn().catch(() => {});
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function generateValidEd25519KeyPair() {
  for (;;) {
    const kp = utils.generateKeyPairSync("ed25519");
    if (!(utils.parseKey(kp.private) instanceof Error) && !(utils.parseKey(kp.public) instanceof Error)) {
      return kp;
    }
  }
}

async function startMiniSshServer(options: {
  id: string;
  username: string;
  password: string;
  enableForward?: boolean;
  hostPrivateKeyPem?: string;
}): Promise<{
  port: number;
  privateKeyPem: string;
  connectCount: () => number;
  close: () => Promise<void>;
}> {
  const privateKeyPem = options.hostPrivateKeyPem ?? generateValidEd25519KeyPair().private;
  let connects = 0;

  const server = new SshServer({ hostKeys: [privateKeyPem] }, (client) => {
    connects++;
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      if (ctx.username === options.username && ctx.method === "password" && ctx.password === options.password) {
        return ctx.accept();
      }
      return ctx.reject(["password"]);
    });
    client.on("ready", () => {
      if (options.enableForward) {
        client.on("tcpip", (accept, reject, info) => {
          const upstream = netConnect(info.destPort, info.destIP, () => {
            const ch = accept();
            ch.on("error", () => {});
            upstream.pipe(ch);
            ch.pipe(upstream);
            ch.on("close", () => upstream.destroy());
            upstream.on("close", () => ch.close());
          });
          upstream.on("error", () => reject());
        });
      }
      client.on("session", (accept) => {
        const session = accept();
        session.on("exec", (acceptExec, _rejectExec, info) => {
          const stream = acceptExec();
          const cmd = info.command;
          if (cmd.includes('printf "unix:%s"')) {
            stream.write("unix:bash");
            stream.exit(0);
            stream.end();
            return;
          }
          if (cmd.includes("SSH_MCP_UNIX_ENV")) {
            stream.write("\u001eSSH_MCP_UNIX_ENV\u001f/root\u001e");
            stream.exit(0);
            stream.end();
            return;
          }
          if (cmd.includes("WHOAMI_NODE")) {
            // Handle completion framing markers if wrapped by UnixAdapter
            const markerMatch = /printf '%s0%s' '([^']+)' '([^']+)'/.exec(cmd);
            stream.write(`${options.id}\n`);
            if (markerMatch) {
              stream.write(`${markerMatch[1]}0${markerMatch[2]}`);
            }
            stream.exit(0);
            stream.end();
            return;
          }
          stream.write(`OK:${options.id}\n`);
          stream.exit(0);
          stream.end();
        });
      });
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  const close = () =>
    new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  closers.push(close);
  return { port, privateKeyPem, connectCount: () => connects, close };
}

async function startMiniSocks5Server(options: {
  username?: string;
  password?: string;
  coalesceBanner?: Buffer;
} = {}): Promise<{
  port: number;
  dialedTargets: string[];
  close: () => Promise<void>;
}> {
  const dialedTargets: string[] = [];
  const sockets = new Set<import("node:net").Socket>();

  const readBytes = (sock: import("node:net").Socket): ((n: number) => Promise<Buffer>) => {
    let buf: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    let waiter: ((b: Buffer) => void) | undefined;
    let needed = 0;
    sock.on("data", (chunk: Buffer | string) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      buf = Buffer.concat([buf, data]);
      if (waiter && buf.length >= needed) {
        const w = waiter;
        waiter = undefined;
        const out = buf.subarray(0, needed);
        buf = buf.subarray(needed);
        w(out);
      }
    });
    return (n: number) => {
      if (buf.length >= n) {
        const out = buf.subarray(0, n);
        buf = buf.subarray(n);
        return Promise.resolve(out);
      }
      return new Promise<Buffer>((resolve) => {
        needed = n;
        waiter = resolve;
      });
    };
  };

  const server: NetServer = createServer((client) => {
    sockets.add(client);
    client.on("close", () => sockets.delete(client));
    client.on("error", () => {});

    void (async () => {
      const readExact = readBytes(client);
      const head = await readExact(2);
      if (head[0] !== 0x05) {
        client.destroy();
        return;
      }
      const methods = await readExact(head[1]!);
      const requireAuth = Boolean(options.username || options.password);
      if (requireAuth) {
        if (!methods.includes(0x02)) {
          client.write(Buffer.from([0x05, 0xff]));
          client.end();
          return;
        }
        client.write(Buffer.from([0x05, 0x02]));
        const ver = await readExact(2);
        const u = (await readExact(ver[1]!)).toString("utf8");
        const pLen = (await readExact(1))[0]!;
        const p = (await readExact(pLen)).toString("utf8");
        if (u !== (options.username ?? "") || p !== (options.password ?? "")) {
          client.write(Buffer.from([0x01, 0x01]));
          client.end();
          return;
        }
        client.write(Buffer.from([0x01, 0x00]));
      } else {
        client.write(Buffer.from([0x05, 0x00]));
      }

      const reqHead = await readExact(4);
      if (reqHead[0] !== 0x05 || reqHead[1] !== 0x01) {
        client.destroy();
        return;
      }
      let dstHost: string;
      const atyp = reqHead[3]!;
      if (atyp === 0x01) {
        const ip = await readExact(4);
        dstHost = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
      } else if (atyp === 0x03) {
        const len = (await readExact(1))[0]!;
        dstHost = (await readExact(len)).toString("utf8");
      } else {
        client.destroy();
        return;
      }
      const dstPort = (await readExact(2)).readUInt16BE(0);
      dialedTargets.push(`${dstHost}:${dstPort}`);

      if (options.coalesceBanner) {
        const reply = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
        client.write(Buffer.concat([reply, options.coalesceBanner]));
        client.end();
        return;
      }

      const upstream = netConnect(dstPort, dstHost, () => {
        client.removeAllListeners("data");
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        upstream.pipe(client);
        client.pipe(upstream);
      });
      upstream.on("error", () => {
        client.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        client.end();
      });
      client.on("close", () => upstream.destroy());
      upstream.on("close", () => client.destroy());
    })().catch(() => client.destroy());
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as AddressInfo).port;
  const close = () =>
    new Promise<void>((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(() => resolve());
    });
  closers.push(close);
  return { port, dialedTargets, close };
}

describe("PolicyStore zero-restart hot-reload & wildcard host policies", () => {
  it("hot-reloads created/updated hosts.json & secrets.json, enforces wildcard specificity, and fails closed on invalid JSON", () => {
    const dir = makeTmpDir();
    const hostsPath = join(dir, "hosts.json");
    const secretsPath = join(dir, "secrets.json");

    // Start before either file exists on disk
    const store = new PolicyStore({ configPath: hostsPath, secretsPath, env: {} });
    expect(store.listConfiguredHosts()).toEqual([]);

    // 1. Create files after startup with wildcard rules
    writeFileSync(
      hostsPath,
      JSON.stringify({
        hosts: {
          "10.144.*": { readOnly: true, connectTimeoutSeconds: 20 },
          "10.144.144.*": { readOnly: true, connectTimeoutSeconds: 35, socks5: "127.0.0.1:10808" },
          "10.144.144.2": { readOnly: false, connectTimeoutSeconds: 12 },
        },
      }),
      { mode: 0o600 },
    );
    writeFileSync(
      secretsPath,
      JSON.stringify(
        {
          hosts: {
            "10.144.144.*": { password: "wildcard-lab-pass-123" },
            "10.144.144.2": { password: "exact-jumpbox-pass-456" },
          },
        },
      ),
      { mode: 0o600 },
    );
    const bumpTime = new Date(Date.now() + 2_000);
    utimesSync(hostsPath, bumpTime, bumpTime);
    utimesSync(secretsPath, bumpTime, bumpTime);

    // Exact match wins over wildcard
    const exactPol = store.getHostPolicy({ username: "root", host: "10.144.144.2", port: 22 });
    expect(exactPol.readOnly).toBe(false);
    expect(exactPol.connectTimeoutSeconds).toBe(12);
    expect(store.getCredentials({ username: "root", host: "10.144.144.2", port: 22 }).password).toBe(
      "exact-jumpbox-pass-456",
    );

    // More specific wildcard ("10.144.144.*") wins over broader wildcard ("10.144.*")
    const wildPol = store.getHostPolicy({ username: "root", host: "10.144.144.99", port: 22 });
    expect(wildPol.readOnly).toBe(true);
    expect(wildPol.connectTimeoutSeconds).toBe(35);
    expect(wildPol.socks5).toBe("127.0.0.1:10808");
    expect(store.getCredentials({ username: "root", host: "10.144.144.99", port: 22 }).password).toBe(
      "wildcard-lab-pass-123",
    );

    // Broader wildcard still matches 10.144.200.5
    const broadPol = store.getHostPolicy({ username: "root", host: "10.144.200.5", port: 22 });
    expect(broadPol.readOnly).toBe(true);
    expect(broadPol.connectTimeoutSeconds).toBe(20);

    // 2. Fail-closed when hosts.json has a syntax error mid-save (must NOT drop readOnly policy!)
    writeFileSync(hostsPath, "{ broken json");
    const bumpTime2 = new Date(Date.now() + 4_000);
    utimesSync(hostsPath, bumpTime2, bumpTime2);
    expect(() => store.assertHostAllowed("10.144.144.99")).toThrow(/Failed to parse hosts config/);
    expect(() =>
      store.getHostPolicy({ username: "root", host: "10.144.144.99", port: 22 }),
    ).toThrow(/Failed to parse hosts config/);

    // 3. Recovers cleanly once valid JSON is saved, and redacts both old & new secrets
    writeFileSync(
      hostsPath,
      JSON.stringify({
        denyHosts: ["blocked-*"],
        hosts: {
          "socks-box": { socks5: "socks5://proxyuser:socks-secret-xyz@127.0.0.1:10808" },
        },
      }),
      { mode: 0o600 },
    );
    const bumpTime3 = new Date(Date.now() + 6_000);
    utimesSync(hostsPath, bumpTime3, bumpTime3);
    expect(() => store.assertHostAllowed("blocked-node")).toThrow(/denyHosts/);
    expect(
      store.redact("leaked wildcard-lab-pass-123 and socks-secret-xyz"),
    ).toBe("leaked [REDACTED] and [REDACTED]");
    // listConfiguredHosts redacts inline SOCKS5 password
    const listed = store.listConfiguredHosts().find((h) => h.name === "socks-box");
    expect(listed?.socks5).toBe("socks5://proxyuser:[REDACTED]@127.0.0.1:10808");
  });
});

describe("Native SOCKS5 parser & RFC 1928/1929 handshake", () => {
  it("parses SOCKS5 specs, detects standard connect.exe/nc/ncat ProxyCommands, and preserves coalesced banner bytes", async () => {
    expect(parseSocks5ProxySpec("127.0.0.1:10808")).toMatchObject({ host: "127.0.0.1", port: 10808, resolveLocalDns: false });
    expect(parseSocks5ProxySpec("[::1]:10808")).toMatchObject({ host: "::1", port: 10808, resolveLocalDns: false });
    expect(parseSocks5ProxySpec("socks5://alice:s3cr3t@127.0.0.1:1080")).toMatchObject({
      host: "127.0.0.1",
      port: 1080,
      username: "alice",
      password: "s3cr3t",
      resolveLocalDns: true,
    });
    expect(() => parseSocks5ProxySpec("http://127.0.0.1:7897")).toThrow(/Invalid SOCKS5 proxy protocol/);
    expect(ipv6ToBytes("2001:db8::1")?.toString("hex")).toBe("20010db8000000000000000000000001");

    expect(
      tryParseSocks5ProxyCommand(
        '"C:/Program Files/Git/mingw64/bin/connect.exe" -S 127.0.0.1:10808 192.168.1.100 22',
        "192.168.1.100",
        22,
        "win32",
      ),
    ).toMatchObject({ host: "127.0.0.1", port: 10808 });

    expect(
      tryParseSocks5ProxyCommand(
        "exec nc -X 5 -x 127.0.0.1:10808 internal.lab 2222",
        "internal.lab",
        2222,
        "linux",
      ),
    ).toMatchObject({ host: "127.0.0.1", port: 10808 });

    expect(
      tryParseSocks5ProxyCommand(
        "ncat --proxy 127.0.0.1:10808 --proxy-type socks5 10.0.0.5 22",
        "10.0.0.5",
        22,
        "linux",
      ),
    ).toMatchObject({ host: "127.0.0.1", port: 10808 });

    // Must NOT hijack HTTP CONNECT (`-X connect`) or cloudflared
    expect(
      tryParseSocks5ProxyCommand(
        "nc -X connect -x 127.0.0.1:7897 10.0.0.5 22",
        "10.0.0.5",
        22,
        "linux",
      ),
    ).toBeNull();
    expect(
      tryParseSocks5ProxyCommand(
        "cloudflared access ssh --hostname ssh.example.com",
        "ssh.example.com",
        22,
        "win32",
      ),
    ).toBeNull();

    // Verify RFC 1929 auth + coalesced SSH banner preservation (`socket.unshift`)
    const banner = Buffer.from("SSH-2.0-CoalescedTestBanner\r\n", "ascii");
    const socks = await startMiniSocks5Server({
      username: "u1",
      password: "p1",
      coalesceBanner: banner,
    });
    const sock = await connectSocks5({
      proxy: { host: "127.0.0.1", port: socks.port, username: "u1", password: "p1" },
      dstHost: "internal.target",
      dstPort: 22,
    });
    const received = await new Promise<Buffer>((resolve) => {
      const chunks: Buffer[] = [];
      sock.on("data", (c: Buffer | string) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      sock.on("end", () => resolve(Buffer.concat(chunks)));
      sock.resume();
    });
    expect(received.equals(banner)).toBe(true);
    expect(socks.dialedTargets).toEqual(["internal.target:22"]);
  });
});

describe("Chained 3-hop ProxyJump + Native SOCKS5 + StrictHostKeyChecking=accept-new + Live Pool Hot-Reload", () => {
  it("unrolls hierarchical C->B->A ProxyJump over native SOCKS5, enrolls accept-new host keys (rejecting MITM key changes), and hot-reloads pool config", async () => {
    const dir = makeTmpDir();
    const hostsPath = join(dir, "hosts.json");
    const secretsPath = join(dir, "secrets.json");
    const sshConfigPath = join(dir, "ssh_config");
    const knownHostsPath = join(dir, "known_hosts");

    const socks = await startMiniSocks5Server();
    const jumpA = await startMiniSshServer({
      id: "NODE_JUMP_A",
      username: "usera",
      password: "pwA",
      enableForward: true,
    });
    const jumpB = await startMiniSshServer({
      id: "NODE_JUMP_B",
      username: "userb",
      password: "pwB",
      enableForward: true,
    });
    const targetC = await startMiniSshServer({
      id: "NODE_TARGET_C",
      username: "userc",
      password: "pwC",
    });
    const targetCReplacement = await startMiniSshServer({
      id: "NODE_TARGET_C_V2",
      username: "userc",
      password: "pwC",
      // Same host key so valid port switch succeeds without MITM alarm
      hostPrivateKeyPem: targetC.privateKeyPem,
    });
    const rogueMitm = await startMiniSshServer({
      id: "NODE_ROGUE_MITM",
      username: "userc",
      password: "pwC",
      // Different random ed25519 host key!
    });

    // Note: connect.exe path points to a NON-EXISTENT binary, proving native SOCKS5 promotion
    // bypassed spawning any external subprocess!
    writeFileSync(
      sshConfigPath,
      [
        "Host jump-a",
        "  HostName 127.0.0.1",
        `  Port ${jumpA.port}`,
        "  User usera",
        `  ProxyCommand "C:/__nonexistent_dir__/connect.exe" -S 127.0.0.1:${socks.port} %h %p`,
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "",
        "Host jump-b",
        "  HostName 127.0.0.1",
        `  Port ${jumpB.port}`,
        "  User userb",
        "  ProxyJump jump-a",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "",
        "Host target-c",
        "  HostName 127.0.0.1",
        `  Port ${targetC.port}`,
        "  User userc",
        "  HostKeyAlias pinned-target-c",
        "  ProxyJump jump-b",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "",
        "Host cycle-1",
        "  HostName 127.0.0.1",
        "  User root",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "  ProxyJump cycle-2",
        "Host cycle-2",
        "  HostName 127.0.0.1",
        "  User root",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "  ProxyJump cycle-1",
      ].join("\n"),
    );

    writeFileSync(
      hostsPath,
      JSON.stringify({
        defaultSshConfig: sshConfigPath,
        hosts: {
          "target-*": { readOnly: false },
        },
      }),
      { mode: 0o600 },
    );
    writeFileSync(
      secretsPath,
      JSON.stringify({
        hosts: {
          "jump-a": { password: "pwA" },
          "jump-b": { password: "pwB" },
          "target-*": { password: "pwC" },
          "cycle-*": { password: "pwC" },
        },
      }),
      { mode: 0o600 },
    );

    const policyStore = new PolicyStore({ configPath: hostsPath, secretsPath, env: {} });
    const pool = new ConnectionPool({ policyStore });
    closers.push(() => pool.dispose());

    // 1. Cycle detection check
    await expect(pool.acquire({ target: "cycle-1" })).rejects.toThrow(/ProxyJump cycle detected/);

    // 2. Connect 3-hop chained C -> B -> A over native SOCKS5 with empty known_hosts (accept-new)
    const conn1 = await pool.acquire({ target: "target-c" });
    expect(socks.dialedTargets).toEqual([`127.0.0.1:${jumpA.port}`]);
    const res1 = await conn1.client.run("WHOAMI_NODE");
    expect(res1.stdout.toString("utf8").trim()).toBe("NODE_TARGET_C");

    // Verify all 3 host keys were enrolled into known_hosts
    const enrolledText = readFileSync(knownHostsPath, "utf8");
    expect(enrolledText).toContain(`[127.0.0.1]:${jumpA.port} ssh-ed25519 `);
    expect(enrolledText).toContain(`[127.0.0.1]:${jumpB.port} ssh-ed25519 `);
    expect(enrolledText).toContain(`[pinned-target-c]:${targetC.port} ssh-ed25519 `);

    // 3. Hot-reload readOnly policy in-place WITHOUT disconnecting the live connection
    const initialClient = conn1.client;
    writeFileSync(
      hostsPath,
      JSON.stringify({
        defaultSshConfig: sshConfigPath,
        hosts: {
          "target-*": { readOnly: true },
        },
      }),
    );
    const t1 = new Date(Date.now() + 2_000);
    utimesSync(hostsPath, t1, t1);

    const conn2 = await pool.acquire({ target: "target-c" });
    expect(conn2.client).toBe(initialClient); // Connection stayed alive!
    expect(() => pool.assertWritable(conn2, "ssh_write")).toThrow(/readOnly=true/);

    // 4. Edit ssh_config to switch target-c port to targetCReplacement -> pool auto-reconnects!
    const updatedSshConfig = readFileSync(sshConfigPath, "utf8")
      .replace(`Port ${targetC.port}`, `Port ${targetCReplacement.port}`)
      .replace("HostKeyAlias pinned-target-c", "HostKeyAlias pinned-target-c-v2");
    writeFileSync(sshConfigPath, updatedSshConfig);
    const t2 = new Date(Date.now() + 4_000);
    utimesSync(sshConfigPath, t2, t2);

    const conn3 = await pool.acquire({ target: "target-c" });
    expect(conn3.client).not.toBe(initialClient);
    const res3 = await conn3.client.run("WHOAMI_NODE");
    expect(res3.stdout.toString("utf8").trim()).toBe("NODE_TARGET_C_V2");

    // 5. Point pinned-target-c-v2 (already enrolled in known_hosts!) to rogueMitm (same HostKeyAlias + same port? Wait: HostKeyAlias with non-22 port looks up [alias]:port, so let's add a port-22 style HostKeyAlias or rewrite known_hosts entry for rogueMitm.port to verify accept-new strictly rejects mismatched keys!)
    const rogueAliasLine = readFileSync(knownHostsPath, "utf8").replace(
      `[pinned-target-c-v2]:${targetCReplacement.port}`,
      `[pinned-target-c-v2]:${rogueMitm.port}`,
    );
    writeFileSync(knownHostsPath, rogueAliasLine);
    const mitmSshConfig = updatedSshConfig.replace(
      `Port ${targetCReplacement.port}`,
      `Port ${rogueMitm.port}`,
    );
    writeFileSync(sshConfigPath, mitmSshConfig);
    const t3 = new Date(Date.now() + 6_000);
    utimesSync(sshConfigPath, t3, t3);

    await expect(pool.acquire({ target: "target-c" })).rejects.toThrow(
      /does not match OpenSSH known_hosts/,
    );
  });
});

describe("Security & concurrency hardening regressions (C1/C2/H1-H5/M1-M4)", () => {
  it("blocks known_hosts wildcard injection (C1), handles spaces in UserKnownHostsFile + HashKnownHosts + UserKnownHostsFile=none (C2/M3)", async () => {
    expect(() => parseSshTarget("*")).toThrow(/wildcard or comma/);
    expect(() => parseSshTarget("victim.example,*")).toThrow(/wildcard or comma/);

    expect(
      tokenizeKnownHostsPaths(
        "C:\\Users\\John Doe/.ssh/known_hosts C:\\Users\\John Doe/.ssh/known_hosts2",
        "C:\\Users\\John Doe",
      ),
    ).toEqual([
      "C:\\Users\\John Doe/.ssh/known_hosts",
      "C:\\Users\\John Doe/.ssh/known_hosts2",
    ]);

    const dir = makeTmpDir();
    const spacedDir = join(dir, "User With Spaces", ".ssh");
    mkdirSync(spacedDir, { recursive: true });
    const spacedKnownHosts = join(spacedDir, "known_hosts");
    const sshConfigPath = join(dir, "ssh_config");
    const secretsPath = join(dir, "secrets.json");

    const srv = await startMiniSshServer({
      id: "HASHED_NODE",
      username: "ops",
      password: "pw1",
    });

    writeFileSync(
      sshConfigPath,
      [
        "Host bad-alias",
        "  HostName 127.0.0.1",
        `  Port ${srv.port}`,
        "  User ops",
        "  HostKeyAlias evil,*",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${spacedKnownHosts.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "",
        "Host hashed-host",
        "  HostName 127.0.0.1",
        `  Port ${srv.port}`,
        "  User ops",
        "  HostKeyAlias clean-hashed-host",
        "  HashKnownHosts yes",
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${spacedKnownHosts.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
        "",
        "Host ephemeral-none",
        "  HostName 127.0.0.1",
        `  Port ${srv.port}`,
        "  User ops",
        "  StrictHostKeyChecking accept-new",
        "  UserKnownHostsFile none",
        "  GlobalKnownHostsFile none",
      ].join("\n"),
    );
    writeFileSync(
      secretsPath,
      JSON.stringify({ hosts: { "*": { password: "pw1" } } }),
      { mode: 0o600 },
    );

    const store = new PolicyStore({
      config: { defaultSshConfig: sshConfigPath },
      secretsPath,
      env: {},
    });
    const pool = new ConnectionPool({ policyStore: store });
    closers.push(() => pool.dispose());

    // C1: HostKeyAlias containing `*` or `,` is strictly rejected
    await expect(pool.acquire({ target: "bad-alias" })).rejects.toThrow(
      /unsafe host key identifier/,
    );
    expect(existsSync(spacedKnownHosts)).toBe(false);

    // C2: UserKnownHostsFile=none accepts ephemerally without writing any file
    const noneConn = await pool.acquire({ target: "ephemeral-none" });
    expect(noneConn.client.isConnected()).toBe(true);
    expect(existsSync(spacedKnownHosts)).toBe(false);

    // C2 + M3: Spaced path + HashKnownHosts=yes writes `|1|salt|mac` and verifies on subsequent reconnect
    const hashedConn = await pool.acquire({ target: "hashed-host" });
    expect(hashedConn.client.isConnected()).toBe(true);
    const khContent = readFileSync(spacedKnownHosts, "utf8");
    expect(khContent).toMatch(/^\|1\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+ ssh-ed25519 /);
    expect(khContent).not.toContain("clean-hashed-host");

    const reconnected = await pool.acquire({ target: "hashed-host", forceReconnect: true });
    expect(reconnected.client.isConnected()).toBe(true);
  });

  it("redacts malformed SOCKS5 URI passwords, blocks OpenSsh socks5 bypass, fails closed on deleted hosts.json, and enforces alias/hop policies & parallel reload safety (H1-H5/M2)", async () => {
    const dir = makeTmpDir();
    const hostsPath = join(dir, "hosts.json");
    const secretsPath = join(dir, "secrets.json");
    const sshConfigPath = join(dir, "ssh_config");
    const knownHostsPath = join(dir, "known_hosts");

    // H1: Malformed SOCKS5 URI with embedded credentials must NEVER leak password
    writeFileSync(
      hostsPath,
      JSON.stringify({
        hosts: {
          "bad-socks": { socks5: "http://proxyuser:UltraSecretPass77@127.0.0.1:7897" },
        },
      }),
      { mode: 0o600 },
    );
    const badStore = new PolicyStore({ configPath: hostsPath, secretsPath, env: {} });
    const listed = JSON.stringify(badStore.listConfiguredHosts());
    expect(listed).not.toContain("UltraSecretPass77");
    expect(listed).toContain("[REDACTED]");

    let caughtSocksErr: unknown;
    try {
      badStore.getHostPolicy({ alias: "bad-socks", username: "root", host: "10.0.0.1", port: 22 });
    } catch (e) {
      caughtSocksErr = e;
    }
    expect(caughtSocksErr).toBeInstanceOf(Error);
    expect((caughtSocksErr as Error).message).not.toContain("UltraSecretPass77");
    expect(classifyError(caughtSocksErr)).toBe("VALIDATION_ERROR");
    expect(badStore.redact("err UltraSecretPass77")).toBe("err [REDACTED]");

    // H3: Explicit transport='openssh' with socks5 policy fails closed instead of bypassing proxy
    expect(() =>
      createSshTransport(
        { target: "root@10.0.0.1", socks5: "127.0.0.1:10808" },
        { preference: "openssh" },
      ),
    ).toThrow(/SOCKS5 host policy/);

    // H5: Removing hosts.json after policies were loaded fails closed
    unlinkSync(hostsPath);
    badStore.reload();
    expect(() => badStore.assertHostAllowed("any-host")).toThrow(
      /was removed after policies were loaded/,
    );
    expect(classifyError(new Error("Hosts config x was removed after policies were loaded"))).toBe(
      "AUTH_OR_HOSTKEY_ERROR",
    );

    // H2 + H4 + M2: Wildcard IP policy via alias, ProxyJump A,B under `Host *` ProxyCommand,
    // hot-reloaded denyHosts on jump hop / user@alias, and parallel acquire across ssh_config edit
    const socks = await startMiniSocks5Server();
    const jumpA = await startMiniSshServer({
      id: "JA",
      username: "ua",
      password: "pa",
      enableForward: true,
    });
    const jumpB = await startMiniSshServer({
      id: "JB",
      username: "ub",
      password: "pb",
      enableForward: true,
    });
    const app1 = await startMiniSshServer({
      id: "APP_1",
      username: "uapp",
      password: "papp",
    });
    const app2 = await startMiniSshServer({
      id: "APP_2",
      username: "uapp",
      password: "papp",
      hostPrivateKeyPem: app1.privateKeyPem,
    });

    writeFileSync(
      sshConfigPath,
      [
        "Host jump-a",
        "  HostName 127.0.0.1",
        `  Port ${jumpA.port}`,
        "  User ua",
        "",
        "Host jump-b",
        "  HostName 127.0.0.1",
        `  Port ${jumpB.port}`,
        "  User ub",
        "",
        "Host lab-app",
        "  HostName 127.0.0.1",
        `  Port ${app1.port}`,
        "  User uapp",
        "  HostKeyAlias lab-app-key",
        "  ProxyJump jump-a,jump-b",
        "",
        "Host *",
        `  ProxyCommand "C:/__nonexistent__/connect.exe" -S 127.0.0.1:${socks.port} %h %p`,
        "  StrictHostKeyChecking accept-new",
        `  UserKnownHostsFile "${knownHostsPath.replace(/\\/g, "/")}"`,
        "  GlobalKnownHostsFile none",
      ].join("\n"),
    );
    writeFileSync(
      hostsPath,
      JSON.stringify({
        defaultSshConfig: sshConfigPath,
        hosts: {
          // Wildcard matching resolved IP 127.0.0.1 (not alias "lab-app"!)
          "127.0.0.*": { readOnly: true },
        },
      }),
      { mode: 0o600 },
    );
    writeFileSync(
      secretsPath,
      JSON.stringify({
        hosts: {
          "jump-a": { password: "pa" },
          "jump-b": { password: "pb" },
          "lab-*": { password: "papp" },
        },
      }),
      { mode: 0o600 },
    );

    const store = new PolicyStore({ configPath: hostsPath, secretsPath, env: {} });
    const pool = new ConnectionPool({ policyStore: store });
    closers.push(() => pool.dispose());

    // M2 + H2.1: Connects via `ProxyJump jump-a,jump-b` despite `Host *` ProxyCommand,
    // and inherits `readOnly: true` from resolved IP wildcard `127.0.0.*`!
    const c1 = await pool.acquire({ target: "uapp@lab-app" });
    expect(c1.policy.readOnly).toBe(true);
    expect(() => pool.assertWritable(c1, "ssh_write")).toThrow(/readOnly=true/);

    // H4: Two parallel acquire() calls racing across an ssh_config port edit both get a live client!
    writeFileSync(
      sshConfigPath,
      readFileSync(sshConfigPath, "utf8").replace(`Port ${app1.port}`, `Port ${app2.port}`),
    );
    const tNext = new Date(Date.now() + 3_000);
    utimesSync(sshConfigPath, tNext, tNext);

    const [pA, pB] = await Promise.all([
      pool.acquire({ target: "uapp@lab-app" }),
      pool.acquire({ target: "uapp@lab-app" }),
    ]);
    expect(pA.client.isConnected()).toBe(true);
    expect(pB.client.isConnected()).toBe(true);
    const out = await pA.client.run("WHOAMI_NODE");
    expect(out.stdout.toString("utf8").trim()).toBe("APP_2");

    // H2.3: Adding intermediate bastion `jump-a` to denyHosts immediately evicts & blocks live connection
    writeFileSync(
      hostsPath,
      JSON.stringify({
        defaultSshConfig: sshConfigPath,
        denyHosts: ["jump-a"],
      }),
      { mode: 0o600 },
    );
    const tDeny = new Date(Date.now() + 5_000);
    utimesSync(hostsPath, tDeny, tDeny);

    await expect(pool.acquire({ target: "uapp@lab-app" })).rejects.toThrow(/denyHosts/);
    expect(pool.listConnections()).toHaveLength(0);
  });
});
