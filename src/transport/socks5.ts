import { lookup as dnsLookup } from "node:dns/promises";
import { createConnection, isIPv4, isIPv6, type Socket } from "node:net";
import { basename } from "node:path";
import { parseSimpleCommandLine } from "./proxy-command.js";

export interface Socks5ProxyEndpoint {
  host: string;
  port: number;
  username?: string;
  password?: string;
  /** True for `socks5://` (resolve hostname locally first); false for `socks5h://` or `host:port` (proxy resolves). */
  resolveLocalDns?: boolean;
}

const MAX_HANDSHAKE_BUFFER_BYTES = 65_536;

/**
 * Redact any embedded `user:password@` or `token@` userinfo from a SOCKS5 URI/spec
 * before displaying in `ssh_hosts` or embedding in error messages.
 */
export function redactSocks5Spec(spec: string): string {
  return spec
    .replace(/((?:\/\/|^)[^/@:\s]*:)([^/@\s]+)(@)/g, "$1[REDACTED]$3")
    .replace(/((?:\/\/|^))(?!\[REDACTED\]@)([^/@:\s]+)(@)/g, "$1[REDACTED]$3");
}

/**
 * Extract raw and URI-decoded passwords from any `[scheme://]user:pass@host` string
 * (even malformed ones) so `PolicyStore.redact()` can scrub them from logs/errors.
 */
export function extractInlineUriSecrets(raw: string | undefined): string[] {
  if (!raw) return [];
  const secrets: string[] = [];
  const match = /(?:\/\/|^)([^/@\s]+)@/.exec(raw.trim());
  if (!match) return secrets;
  const userinfo = match[1]!;
  const colon = userinfo.indexOf(":");
  const secretPart = colon >= 0 ? userinfo.slice(colon + 1) : userinfo;
  if (secretPart.length >= 3) {
    secrets.push(secretPart);
    try {
      const decoded = decodeURIComponent(secretPart);
      if (decoded.length >= 3 && decoded !== secretPart) {
        secrets.push(decoded);
      }
    } catch {}
  }
  return secrets;
}

function parsePortStrict(raw: string, safeContext: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid SOCKS5 proxy port in ${JSON.stringify(safeContext)}`);
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`Invalid SOCKS5 proxy port in ${JSON.stringify(safeContext)}`);
  }
  return port;
}

function parseHostPortDefault(
  raw: string,
  defaultPort: number,
  safeContext: string,
): { host: string; port: number } {
  const trimmed = raw.trim();
  if (!trimmed || /[\s\0\r\n]/.test(trimmed)) {
    throw new Error(`Invalid SOCKS5 proxy specification ${JSON.stringify(safeContext)}`);
  }
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close < 2) {
      throw new Error(`Invalid SOCKS5 IPv6 proxy specification ${JSON.stringify(safeContext)}`);
    }
    const host = trimmed.slice(1, close);
    const rest = trimmed.slice(close + 1);
    if (!rest) return { host, port: defaultPort };
    if (!rest.startsWith(":")) {
      throw new Error(`Invalid SOCKS5 proxy specification ${JSON.stringify(safeContext)}`);
    }
    return { host, port: parsePortStrict(rest.slice(1), safeContext) };
  }

  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon) {
    const host = trimmed.slice(0, firstColon);
    const port = parsePortStrict(trimmed.slice(firstColon + 1), safeContext);
    return { host, port };
  }
  if (firstColon !== lastColon) {
    throw new Error(
      `Invalid SOCKS5 proxy specification ${JSON.stringify(safeContext)} (wrap IPv6 literal in brackets: [::1]:1080)`,
    );
  }
  return { host: trimmed, port: defaultPort };
}

/**
 * Parse a SOCKS5 proxy specification such as:
 * - `127.0.0.1:10808` (remote DNS resolution via ATYP=0x03)
 * - `[::1]:10808`
 * - `socks5://127.0.0.1:10808` (local DNS resolution before CONNECT)
 * - `socks5h://user:pass@127.0.0.1:10808` (remote proxy DNS resolution via ATYP=0x03)
 */
export function parseSocks5ProxySpec(spec: string): Socks5ProxyEndpoint {
  const trimmed = spec.trim();
  const safeSpec = redactSocks5Spec(trimmed);
  if (!trimmed) {
    throw new Error("Invalid SOCKS5 proxy specification: value cannot be empty");
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new Error(`Invalid SOCKS5 proxy specification ${JSON.stringify(safeSpec)}`);
    }
    const proto = url.protocol.toLowerCase();
    if (proto !== "socks5:" && proto !== "socks5h:") {
      throw new Error(
        `Invalid SOCKS5 proxy protocol ${JSON.stringify(url.protocol)} in ${JSON.stringify(safeSpec)} (expected socks5:// or socks5h://)`,
      );
    }
    if ((url.pathname && url.pathname !== "/") || url.search || url.hash) {
      throw new Error(`Invalid SOCKS5 proxy specification ${JSON.stringify(safeSpec)}`);
    }
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (!host) {
      throw new Error(`Invalid SOCKS5 proxy host in ${JSON.stringify(safeSpec)}`);
    }
    const port = url.port ? parsePortStrict(url.port, safeSpec) : 1080;
    let username: string | undefined;
    let password: string | undefined;
    try {
      username = url.username ? decodeURIComponent(url.username) : undefined;
      password = url.password ? decodeURIComponent(url.password) : undefined;
    } catch {
      throw new Error(`Invalid percent-encoding in SOCKS5 proxy credentials ${JSON.stringify(safeSpec)}`);
    }
    if (username !== undefined && Buffer.byteLength(username, "utf8") > 255) {
      throw new Error("Invalid SOCKS5 proxy credentials: username exceeds 255 bytes");
    }
    if (password !== undefined && Buffer.byteLength(password, "utf8") > 255) {
      throw new Error("Invalid SOCKS5 proxy credentials: password exceeds 255 bytes");
    }
    return {
      host,
      port,
      ...(username !== undefined ? { username } : {}),
      ...(password !== undefined ? { password } : {}),
      resolveLocalDns: proto === "socks5:",
    };
  }

  if (trimmed.includes("@") || trimmed.includes("/")) {
    throw new Error(
      `Invalid SOCKS5 proxy specification ${JSON.stringify(safeSpec)} (use socks5://user:pass@host:port for authenticated SOCKS5)`,
    );
  }
  const { host, port } = parseHostPortDefault(trimmed, 1080, safeSpec);
  return { host, port, resolveLocalDns: false };
}

/**
 * Conservatively detect standard SOCKS5 forwarder ProxyCommands so `ssh2` can dial the
 * local/remote SOCKS5 server directly over a native `net.Socket` without spawning an
 * external child process (`connect.exe`, `nc`, `ncat`).
 */
export function tryParseSocks5ProxyCommand(
  command: string,
  expectedDstHost: string,
  expectedDstPort: number,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): Socks5ProxyEndpoint | null {
  const argv = parseSimpleCommandLine(command, platform);
  if (!argv || argv.length < 4) return null;

  const rawExe = argv[0]!;
  const exeBase = basename(rawExe.replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "");
  const rest = argv.slice(1);
  const expectedPortStr = String(expectedDstPort);

  const parseUnauthHostPort = (raw: string): Socks5ProxyEndpoint | null => {
    if (!raw || raw.includes("@") || raw.includes("/")) return null;
    try {
      const { host, port } = parseHostPortDefault(raw, 1080, redactSocks5Spec(raw));
      return { host, port, resolveLocalDns: false };
    } catch {
      return null;
    }
  };

  // 1. Git for Windows / POSIX `connect` (`connect.exe -S 127.0.0.1:10808 host port`)
  if (exeBase === "connect") {
    // Respect connect.c environment variables if set (let real connect.exe handle custom env auth/resolution)
    if (
      env.SOCKS5_USER
      || env.SOCKS5_PASSWD
      || env.SOCKS5_PASSWORD
      || env.SOCKS5_SERVER
      || env.SOCKS5_RESOLVE
    ) {
      return null;
    }
    let proxyRaw: string | undefined;
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "-S") {
        const val = rest[++i];
        if (!val) return null;
        proxyRaw = val;
      } else if (arg.startsWith("-S") && arg.length > 2) {
        proxyRaw = arg.slice(2);
      } else if (arg === "-5") {
        // Explicit SOCKS5 version flag in connect.c
      } else if (arg.startsWith("-")) {
        return null;
      } else {
        positional.push(arg);
      }
    }
    if (!proxyRaw || positional.length !== 2) return null;
    if (positional[0] !== expectedDstHost || positional[1] !== expectedPortStr) return null;
    return parseUnauthHostPort(proxyRaw);
  }

  // 2. OpenBSD `nc` / `netcat` (`nc -X 5 -x 127.0.0.1:10808 host port` or `nc -x 127.0.0.1:10808 host port`)
  if (exeBase === "nc" || exeBase === "netcat") {
    let proxyRaw: string | undefined;
    let protoVersion = "5";
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "-x") {
        const val = rest[++i];
        if (!val) return null;
        proxyRaw = val;
      } else if (arg === "-X") {
        const val = rest[++i];
        if (!val) return null;
        protoVersion = val;
      } else if (arg.startsWith("-")) {
        return null;
      } else {
        positional.push(arg);
      }
    }
    if (protoVersion !== "5" || !proxyRaw || positional.length !== 2) return null;
    if (positional[0] !== expectedDstHost || positional[1] !== expectedPortStr) return null;
    return parseUnauthHostPort(proxyRaw);
  }

  // 3. Nmap `ncat` (`ncat --proxy 127.0.0.1:10808 --proxy-type socks5 host port`)
  if (exeBase === "ncat") {
    let proxyRaw: string | undefined;
    let proxyType: string | undefined;
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--proxy") {
        const val = rest[++i];
        if (!val) return null;
        proxyRaw = val;
      } else if (arg.startsWith("--proxy=")) {
        proxyRaw = arg.slice("--proxy=".length);
      } else if (arg === "--proxy-type") {
        const val = rest[++i];
        if (!val) return null;
        proxyType = val.toLowerCase();
      } else if (arg.startsWith("--proxy-type=")) {
        proxyType = arg.slice("--proxy-type=".length).toLowerCase();
      } else if (arg.startsWith("-")) {
        return null;
      } else {
        positional.push(arg);
      }
    }
    if (proxyType !== "socks5" || !proxyRaw || positional.length !== 2) return null;
    if (positional[0] !== expectedDstHost || positional[1] !== expectedPortStr) return null;
    return parseUnauthHostPort(proxyRaw);
  }

  return null;
}

export function ipv6ToBytes(address: string): Buffer | null {
  const clean = address.replace(/^\[|\]$/g, "");
  if (!isIPv6(clean)) return null;

  let working = clean;
  const lastColon = working.lastIndexOf(":");
  if (lastColon >= 0 && working.slice(lastColon + 1).includes(".")) {
    const ipv4Part = working.slice(lastColon + 1);
    if (!isIPv4(ipv4Part)) return null;
    const octets = ipv4Part.split(".").map((n) => Number(n));
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const parts = working.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const missing = parts.length === 2 ? 8 - (head.length + tail.length) : 0;
  if (missing < 0 || (parts.length === 1 && head.length !== 8)) return null;

  const groups = [...head, ...Array<string>(missing).fill("0"), ...tail];
  if (groups.length !== 8) return null;

  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i]!, 16);
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
    out.writeUInt16BE(val, i * 2);
  }
  return out;
}

function buildSocks5ConnectRequest(dstHost: string, dstPort: number): Buffer {
  if (!Number.isInteger(dstPort) || dstPort < 1 || dstPort > 65_535) {
    throw new Error(`Invalid SOCKS5 destination port: ${dstPort}`);
  }
  const cleanHost = dstHost.replace(/^\[|\]$/g, "");
  if (!cleanHost) {
    throw new Error("Invalid SOCKS5 destination host: empty");
  }

  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(dstPort, 0);

  if (isIPv4(cleanHost)) {
    const ipBuf = Buffer.from(cleanHost.split(".").map((n) => Number(n)));
    return Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), ipBuf, portBuf]);
  }

  const v6NoZone = cleanHost.includes("%") ? cleanHost.slice(0, cleanHost.indexOf("%")) : cleanHost;
  const ipv6Buf = ipv6ToBytes(v6NoZone);
  if (ipv6Buf) {
    return Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), ipv6Buf, portBuf]);
  }

  const domainBuf = Buffer.from(cleanHost, "utf8");
  if (domainBuf.length === 0 || domainBuf.length > 255) {
    throw new Error(`Invalid SOCKS5 destination hostname length (1-255 bytes): ${JSON.stringify(cleanHost)}`);
  }
  return Buffer.concat([
    Buffer.from([0x05, 0x01, 0x00, 0x03, domainBuf.length]),
    domainBuf,
    portBuf,
  ]);
}

function socks5ReplyError(rep: number, proxyLabel: string, dstLabel: string): Error {
  const descriptions: Record<number, [string, string?]> = {
    0x01: ["general SOCKS server failure", "ECONNABORTED"],
    0x02: ["connection not allowed by SOCKS5 ruleset", "EACCES"],
    0x03: ["network unreachable via SOCKS5 proxy", "ENETUNREACH"],
    0x04: ["host unreachable via SOCKS5 proxy", "EHOSTUNREACH"],
    0x05: ["connection refused by destination host", "ECONNREFUSED"],
    0x06: ["TTL expired via SOCKS5 proxy", "ETIMEDOUT"],
    0x07: ["SOCKS5 command not supported"],
    0x08: ["SOCKS5 address type not supported"],
  };
  const [desc, code] = descriptions[rep] ?? [`SOCKS5 error code 0x${rep.toString(16)}`];
  const err = new Error(`SOCKS5 proxy ${proxyLabel} could not connect to ${dstLabel}: ${desc}`) as NodeJS.ErrnoException;
  if (code) err.code = code;
  return err;
}

export type GuardedSocksSocket = Socket & { __socksIdleErrorGuard?: () => void };

export function clearSocksIdleErrorGuard(socket: Socket): void {
  const guarded = socket as GuardedSocksSocket;
  if (guarded.__socksIdleErrorGuard) {
    socket.removeListener("error", guarded.__socksIdleErrorGuard);
    guarded.__socksIdleErrorGuard = undefined;
  }
}

/**
 * Establish a TCP tunnel through a SOCKS5 proxy (RFC 1928 + optional RFC 1929 username/password)
 * and return the connected `net.Socket` ready for `ssh2.Client.connect({ sock })`.
 */
export async function connectSocks5(options: {
  proxy: Socks5ProxyEndpoint;
  dstHost: string;
  dstPort: number;
  timeoutMs?: number;
}): Promise<Socket> {
  const { proxy, dstPort } = options;
  const totalTimeoutMs = Math.max(1_000, options.timeoutMs ?? 10_000);
  const startedAt = Date.now();
  const proxyLabel = `${proxy.host}:${proxy.port}`;
  const dstLabel = `${options.dstHost}:${dstPort}`;

  let effectiveDstHost = options.dstHost.replace(/^\[|\]$/g, "");
  if (
    proxy.resolveLocalDns === true
    && effectiveDstHost
    && !isIPv4(effectiveDstHost)
    && !isIPv6(effectiveDstHost.includes("%") ? effectiveDstHost.slice(0, effectiveDstHost.indexOf("%")) : effectiveDstHost)
  ) {
    let dnsTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      const resolved = await Promise.race([
        dnsLookup(effectiveDstHost),
        new Promise<never>((_, reject) => {
          dnsTimer = setTimeout(() => {
            const err = new Error(
              `SOCKS5 local DNS lookup for ${effectiveDstHost} timed out after ${totalTimeoutMs}ms`,
            ) as NodeJS.ErrnoException;
            err.code = "ETIMEDOUT";
            reject(err);
          }, totalTimeoutMs);
          dnsTimer.unref?.();
        }),
      ]);
      effectiveDstHost = resolved.address;
    } finally {
      if (dnsTimer) clearTimeout(dnsTimer);
    }
  }

  const remainingMs = Math.max(250, totalTimeoutMs - (Date.now() - startedAt));
  const connectPacket = buildSocks5ConnectRequest(effectiveDstHost, dstPort);

  const hasAuth = proxy.username !== undefined || proxy.password !== undefined;
  const userBuf = hasAuth ? Buffer.from(proxy.username ?? "", "utf8") : undefined;
  const passBuf = hasAuth ? Buffer.from(proxy.password ?? "", "utf8") : undefined;
  if (userBuf && userBuf.length > 255) {
    throw new Error("Invalid SOCKS5 proxy credentials: username exceeds 255 bytes");
  }
  if (passBuf && passBuf.length > 255) {
    throw new Error("Invalid SOCKS5 proxy credentials: password exceeds 255 bytes");
  }

  return new Promise<Socket>((resolvePromise, rejectPromise) => {
    const socket = createConnection({ host: proxy.host, port: proxy.port }) as GuardedSocksSocket;
    socket.setNoDelay(true);

    let buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    let settled = false;
    let waiter:
      | {
          needed: number;
          resolve: (chunk: Buffer) => void;
          reject: (err: Error) => void;
        }
      | undefined;

    const cleanupHandshakeListeners = () => {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket.removeListener("connect", onConnect);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanupHandshakeListeners();
      const pending = waiter;
      waiter = undefined;
      pending?.reject(err);
      try {
        socket.destroy();
      } catch {}
      rejectPromise(err);
    };

    const timer = setTimeout(() => {
      const err = new Error(
        `SOCKS5 connection to ${dstLabel} via ${proxyLabel} timed out after ${totalTimeoutMs}ms`,
      ) as NodeJS.ErrnoException;
      err.code = "ETIMEDOUT";
      fail(err);
    }, remainingMs);
    timer.unref?.();

    const pumpWaiter = () => {
      if (!waiter || buffer.length < waiter.needed) return;
      const current = waiter;
      waiter = undefined;
      const slice = buffer.subarray(0, current.needed);
      buffer = buffer.subarray(current.needed);
      current.resolve(slice);
    };

    const readExact = (needed: number): Promise<Buffer> => {
      if (settled) return Promise.reject(new Error("SOCKS5 handshake already closed"));
      if (buffer.length >= needed) {
        const slice = buffer.subarray(0, needed);
        buffer = buffer.subarray(needed);
        return Promise.resolve(slice);
      }
      return new Promise<Buffer>((resolve, reject) => {
        waiter = { needed, resolve, reject };
      });
    };

    const writePacket = (packet: Buffer): Promise<void> =>
      new Promise<void>((resolve, reject) => {
        if (settled || socket.destroyed) {
          reject(new Error("SOCKS5 socket closed during write"));
          return;
        }
        socket.write(packet, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });

    const onData = (chunk: Buffer | string) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (buffer.length + data.length > MAX_HANDSHAKE_BUFFER_BYTES) {
        fail(new Error(`SOCKS5 proxy ${proxyLabel} exceeded maximum handshake buffer size (64 KiB)`));
        return;
      }
      buffer = buffer.length === 0 ? data : Buffer.concat([buffer, data]);
      pumpWaiter();
    };

    const onError = (err: Error) => {
      const wrapped = new Error(
        `SOCKS5 proxy ${proxyLabel} socket error while connecting to ${dstLabel}: ${err.message}`,
        { cause: err },
      ) as NodeJS.ErrnoException;
      if ((err as NodeJS.ErrnoException).code) {
        wrapped.code = (err as NodeJS.ErrnoException).code;
      }
      fail(wrapped);
    };

    const onClose = () => {
      const err = new Error(
        `SOCKS5 proxy ${proxyLabel} closed connection unexpectedly during handshake to ${dstLabel}`,
      ) as NodeJS.ErrnoException;
      err.code = "ECONNRESET";
      fail(err);
    };

    const runHandshake = async () => {
      const greeting = hasAuth
        ? Buffer.from([0x05, 0x02, 0x00, 0x02])
        : Buffer.from([0x05, 0x01, 0x00]);
      await writePacket(greeting);

      const methodResp = await readExact(2);
      if (methodResp[0] !== 0x05) {
        throw new Error(
          `SOCKS5 proxy ${proxyLabel} returned invalid protocol version 0x${methodResp[0]!.toString(16)}`,
        );
      }
      const method = methodResp[1]!;
      if (method === 0x02) {
        if (!hasAuth || !userBuf || !passBuf) {
          throw new Error(
            `SOCKS5 proxy ${proxyLabel} requires authentication, but no username/password was configured`,
          );
        }
        const authReq = Buffer.concat([
          Buffer.from([0x01, userBuf.length]),
          userBuf,
          Buffer.from([passBuf.length]),
          passBuf,
        ]);
        await writePacket(authReq);
        const authResp = await readExact(2);
        if (authResp[0] !== 0x01 || authResp[1] !== 0x00) {
          throw new Error(`SOCKS5 proxy ${proxyLabel} rejected username/password authentication`);
        }
      } else if (method !== 0x00) {
        throw new Error(
          `SOCKS5 proxy ${proxyLabel} rejected offered authentication methods (0x${method.toString(16)})`,
        );
      }

      await writePacket(connectPacket);
      const replyHead = await readExact(4);
      if (replyHead[0] !== 0x05) {
        throw new Error(
          `SOCKS5 proxy ${proxyLabel} returned invalid reply version 0x${replyHead[0]!.toString(16)}`,
        );
      }
      const rep = replyHead[1]!;
      if (rep !== 0x00) {
        throw socks5ReplyError(rep, proxyLabel, dstLabel);
      }

      const atyp = replyHead[3]!;
      if (atyp === 0x01) {
        await readExact(4 + 2);
      } else if (atyp === 0x04) {
        await readExact(16 + 2);
      } else if (atyp === 0x03) {
        const lenBuf = await readExact(1);
        await readExact(lenBuf[0]! + 2);
      } else {
        throw new Error(`SOCKS5 proxy ${proxyLabel} returned unsupported bind ATYP 0x${atyp.toString(16)}`);
      }

      if (settled) return;
      settled = true;
      socket.pause();
      // Attach an idle error guard BEFORE removing `onError` so an RST arriving in the
      // microtask gap before `ssh2.Client.connect({ sock })` attaches its listener cannot crash Node.
      const idleErrorGuard = () => {};
      socket.__socksIdleErrorGuard = idleErrorGuard;
      socket.on("error", idleErrorGuard);
      cleanupHandshakeListeners();
      if (buffer.length > 0) {
        const leftover = buffer;
        buffer = Buffer.alloc(0);
        socket.unshift(leftover);
      }
      resolvePromise(socket);
    };

    const onConnect = () => {
      void runHandshake().catch((err) => {
        fail(err instanceof Error ? err : new Error(String(err)));
      });
    };

    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("close", onClose);
    socket.once("connect", onConnect);
  });
}
