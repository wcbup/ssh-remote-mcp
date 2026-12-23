import { spawn } from "node:child_process";
import { createHash, createHmac, getCiphers, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { access, readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import ssh2, {
  type Algorithms,
  type AnyAuthMethod,
  type CipherAlgorithm,
  type CompressionAlgorithm,
  type ConnectConfig,
  type KexAlgorithm,
  type MacAlgorithm,
  type ServerHostKeyAlgorithm,
} from "ssh2";
import {
  type EffectiveHostPolicy,
  type EndpointIdentity,
  type ResolvedCredentials,
} from "./hosts-policy.js";
import { parseSshPort } from "./target.js";
import {
  parseSocks5ProxySpec,
  tryParseSocks5ProxyCommand,
  type Socks5ProxyEndpoint,
} from "../transport/socks5.js";
import {
  Ssh2CompatibilityError,
  type SshClientOptions,
} from "../transport/types.js";

const { createAgent, utils } = ssh2;
const MAX_LOCAL_OUTPUT_BYTES = 2 * 1024 * 1024;

const SUPPORTED_KEX = new Set<KexAlgorithm>([
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
  "ecdh-sha2-nistp256",
  "ecdh-sha2-nistp384",
  "ecdh-sha2-nistp521",
  "diffie-hellman-group-exchange-sha256",
  "diffie-hellman-group14-sha256",
  "diffie-hellman-group15-sha512",
  "diffie-hellman-group16-sha512",
  "diffie-hellman-group17-sha512",
  "diffie-hellman-group18-sha512",
  "diffie-hellman-group-exchange-sha1",
  "diffie-hellman-group14-sha1",
  "diffie-hellman-group1-sha1",
]);

const chacha20Supported = getCiphers().includes("chacha20-poly1305");
const SUPPORTED_CIPHERS = new Set<CipherAlgorithm>([
  ...(chacha20Supported
    ? ["chacha20-poly1305@openssh.com" as CipherAlgorithm]
    : []),
  "aes128-gcm",
  "aes128-gcm@openssh.com",
  "aes256-gcm",
  "aes256-gcm@openssh.com",
  "aes128-ctr",
  "aes192-ctr",
  "aes256-ctr",
  "aes256-cbc",
  "aes192-cbc",
  "aes128-cbc",
  "blowfish-cbc",
  "3des-cbc",
  "arcfour256",
  "arcfour128",
  "cast128-cbc",
  "arcfour",
]);

const SUPPORTED_MACS = new Set<MacAlgorithm>([
  "hmac-sha2-256-etm@openssh.com",
  "hmac-sha2-512-etm@openssh.com",
  "hmac-sha1-etm@openssh.com",
  "hmac-sha2-256",
  "hmac-sha2-512",
  "hmac-sha1",
  "hmac-md5",
  "hmac-sha2-256-96",
  "hmac-sha2-512-96",
  "hmac-ripemd160",
  "hmac-sha1-96",
  "hmac-md5-96",
]);

const SUPPORTED_HOST_KEYS = new Set<ServerHostKeyAlgorithm>([
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "rsa-sha2-512",
  "rsa-sha2-256",
  "ssh-rsa",
  "ssh-dss",
]);

export interface LocalCommandResult {
  stdout: Buffer;
  stderr: Buffer;
  exitCode: number | null;
}

export type LocalCommandRunner = (
  executable: string,
  args: readonly string[],
  timeoutMilliseconds: number,
) => Promise<LocalCommandResult>;

export interface SshConfigAliasInfo {
  alias: string;
  hostname?: string;
  user?: string;
  port?: number;
  proxyJump?: string;
  sourceFile: string;
}

export interface Ssh2ConfigResolverOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  home?: string;
  runLocal?: LocalCommandRunner;
  /**
   * Optional policy validator & resolver invoked for every hop immediately after `ssh -G`
   * resolves its real `(username, host, port)` (and BEFORE `hardUnsupportedOptions` fallback).
   */
  policyFor?: (endpoint: EndpointIdentity) => EffectiveHostPolicy | undefined;
  credentialsFor?: (
    endpoint: EndpointIdentity,
  ) => Promise<ResolvedCredentials> | ResolvedCredentials;
}

export interface ResolvedSsh2Endpoint {
  config: ConnectConfig;
  hostLabel: string;
  username: string;
  host: string;
  port: number;
  identity: EndpointIdentity;
  resolvedPolicy?: EffectiveHostPolicy;
  proxyCommand?: string;
  socks5?: Socks5ProxyEndpoint;
  warnings: string[];
  verification: {
    rejection?: string;
    commitAcceptedHostKeySync?: () => string | undefined;
  };
  endpointFingerprint?: string;
}

export interface ResolvedSsh2Connection extends ResolvedSsh2Endpoint {
  /** Ordered outermost-to-innermost, before the final endpoint. */
  proxyJumps?: readonly ResolvedSsh2Endpoint[];
  /** Digest of effective SSH config + credentials across all hops for hot-reload change detection. */
  configFingerprint?: string;
  /** Ordered resolved identities across all hops (outermost jump -> ... -> target). */
  resolvedIdentities?: readonly EndpointIdentity[];
}

export interface ParsedProxyJump {
  host: string;
  username?: string;
  port?: number;
  source: string;
}

export type ParsedOpenSshConfig = Map<string, string[]>;

export async function runLocalCommand(
  executable: string,
  args: readonly string[],
  timeoutMilliseconds: number,
): Promise<LocalCommandResult> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(executable, [...args], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let outputBytes = 0;
    let settled = false;
    let timedOut = false;

    const finishReject = (error: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    };
    const collect = (target: Buffer[], chunk: Buffer | string) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      outputBytes += data.length;
      if (outputBytes > MAX_LOCAL_OUTPUT_BYTES) {
        try {
          child.kill("SIGKILL");
        } catch {}
        finishReject(new Error(`${executable} produced too much configuration output`));
        return;
      }
      target.push(data);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {}
    }, timeoutMilliseconds);
    timer.unref?.();

    child.stdout?.on("data", (chunk) => collect(stdout, chunk));
    child.stderr?.on("data", (chunk) => collect(stderr, chunk));
    child.once("error", finishReject);
    child.once("close", (exitCode) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (timedOut) {
        reject(new Error(`${executable} timed out while resolving SSH configuration`));
        return;
      }
      resolvePromise({
        stdout: Buffer.concat(stdout),
        stderr: Buffer.concat(stderr),
        exitCode,
      });
    });
  });
}

function expandHome(pathValue: string, home: string): string {
  if (pathValue === "~") return home;
  if (pathValue.startsWith("~/") || pathValue.startsWith("~\\")) {
    return resolve(home, pathValue.slice(2));
  }
  return pathValue;
}

function globMatchSimple(name: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`).test(name);
}

function expandIncludePaths(pattern: string, baseDir: string, home: string): string[] {
  const expanded = expandHome(pattern, home);
  const full = isAbsolute(expanded) ? expanded : resolve(baseDir, expanded);
  if (!full.includes("*") && !full.includes("?")) {
    return existsSync(full) ? [full] : [];
  }
  const dir = dirname(full);
  const filePattern = basename(full);
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir)
      .filter((entry) => globMatchSimple(entry, filePattern))
      .sort()
      .map((entry) => join(dir, entry));
  } catch {
    return [];
  }
}

function tokenizeSshDirectiveArgs(value: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}
/**
 * Parse ~/.ssh/config (and nested Include directives) to list concrete Host aliases.
 */
export function listSshConfigAliases(
  configFile?: string,
  home = homedir(),
): SshConfigAliasInfo[] {
  const rootPath = configFile ? expandHome(configFile, home) : join(home, ".ssh", "config");
  const visited = new Set<string>();
  const aliases = new Map<string, SshConfigAliasInfo>();

  const parseFile = (filePath: string, depth: number) => {
    if (depth > 5) return;
    const normalizedPath = resolve(filePath);
    if (visited.has(normalizedPath) || !existsSync(normalizedPath)) return;
    visited.add(normalizedPath);

    let text: string;
    try {
      text = readFileSync(normalizedPath, "utf8");
    } catch {
      return;
    }

    let currentAliases: string[] = [];
    const sshBaseDir = join(home, ".ssh");

    for (const rawLine of text.split(/\r?\n/)) {
      const stripped = rawLine.replace(/^\s+/, "").trim();
      if (!stripped || stripped.startsWith("#")) continue;
      // Split first keyword from argument (supports space or =)
      const match = /^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.+)$/.exec(stripped);
      if (!match) continue;
      const key = match[1]!.toLowerCase();
      const value = match[2]!.replace(/\s+#.*$/, "").trim();
      if (!value) continue;

      if (key === "include") {
        for (const clean of tokenizeSshDirectiveArgs(value)) {
          if (!clean) continue;
          const files = expandIncludePaths(clean, sshBaseDir, home);
          for (const included of files) parseFile(included, depth + 1);
        }
        continue;
      }

      if (key === "match") {
        currentAliases = [];
        continue;
      }

      if (key === "host") {
        const patterns = value.split(/\s+/).filter(Boolean);
        currentAliases = patterns.filter(
          (p) => !p.startsWith("!") && !p.includes("*") && !p.includes("?"),
        );
        for (const alias of currentAliases) {
          if (!aliases.has(alias)) {
            aliases.set(alias, { alias, sourceFile: normalizedPath });
          }
        }
        continue;
      }

      if (currentAliases.length === 0) continue;
      for (const alias of currentAliases) {
        const entry = aliases.get(alias);
        if (!entry) continue;
        if (key === "hostname" && !entry.hostname) entry.hostname = value;
        else if (key === "user" && !entry.user) entry.user = value;
        else if (key === "port" && entry.port === undefined) {
          const parsedPort = Number(value);
          if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65_535) {
            entry.port = parsedPort;
          }
        } else if (key === "proxyjump" && !entry.proxyJump && value.toLowerCase() !== "none") {
          entry.proxyJump = value;
        }
      }
    }
  };

  parseFile(rootPath, 0);
  return [...aliases.values()].sort((a, b) => a.alias.localeCompare(b.alias));
}

/**
 * Compute a deterministic digest over `(path, mtimeMs, ctimeMs, size)` across `~/.ssh/config`
 * and all nested `Include` files/glob directories so `ConnectionPool` detects edits, creations,
 * and deletions (including older-mtime files) without spawning `ssh -G` on unchanged calls.
 */
export function getSshConfigTreeStamp(
  configFile?: string,
  home = homedir(),
): string {
  const rootPath = configFile ? expandHome(configFile, home) : join(home, ".ssh", "config");
  const visited = new Set<string>();
  const sshBaseDir = join(home, ".ssh");
  const hash = createHash("sha256");

  const recordStat = (kind: "file" | "dir", p: string): boolean => {
    try {
      const st = statSync(p);
      hash.update(`${kind}:${p}:${st.mtimeMs}:${st.ctimeMs}:${st.size}\n`);
      return true;
    } catch {
      hash.update(`${kind}:${p}:MISSING\n`);
      return false;
    }
  };

  const scanFile = (filePath: string, depth: number) => {
    if (depth > 5) return;
    const normalizedPath = resolve(filePath);
    if (visited.has(normalizedPath)) return;
    visited.add(normalizedPath);

    if (!recordStat("file", normalizedPath)) return;

    let text: string;
    try {
      text = readFileSync(normalizedPath, "utf8");
    } catch {
      return;
    }

    for (const rawLine of text.split(/\r?\n/)) {
      const stripped = rawLine.trim();
      if (!stripped || stripped.startsWith("#")) continue;
      const match = /^include(?:\s*=\s*|\s+)(.+)$/i.exec(stripped);
      if (!match) continue;
      const value = match[1]!.replace(/\s+#.*$/, "").trim();
      for (const clean of tokenizeSshDirectiveArgs(value)) {
        if (!clean) continue;
        const expanded = expandHome(clean, home);
        const full = isAbsolute(expanded) ? expanded : resolve(sshBaseDir, expanded);
        if (full.includes("*") || full.includes("?")) {
          recordStat("dir", dirname(full));
        }
        const includedFiles = expandIncludePaths(clean, sshBaseDir, home);
        for (const inc of includedFiles) scanFile(inc, depth + 1);
      }
    }
  };

  scanFile(rootPath, 0);
  return hash.digest("hex");
}

export function parseOpenSshConfig(text: string): ParsedOpenSshConfig {
  const values: ParsedOpenSshConfig = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const separator = line.search(/\s/);
    if (separator < 1) continue;
    const key = line.slice(0, separator).toLowerCase();
    const value = line.slice(separator).trim();
    if (!value) continue;
    const current = values.get(key) ?? [];
    current.push(value);
    values.set(key, current);
  }
  return values;
}

function first(config: ParsedOpenSshConfig, key: string): string | undefined {
  return config.get(key)?.[0];
}

function enabled(value: string | undefined): boolean {
  return value === "yes" || value === "true";
}

function isNone(value: string | undefined): boolean {
  return value === undefined || value === "" || value.toLowerCase() === "none";
}

function parseJumpPort(value: string, source: string): number {
  if (!/^\d+$/.test(value)) {
    throw new Ssh2CompatibilityError(
      `Invalid ProxyJump port in ${JSON.stringify(source)}`,
      ["ProxyJump"],
    );
  }
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Ssh2CompatibilityError(
      `Invalid ProxyJump port in ${JSON.stringify(source)}`,
      ["ProxyJump"],
    );
  }
  return port;
}

function decodeJumpUsername(value: string, source: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new Ssh2CompatibilityError(
      `Invalid percent encoding in ProxyJump username ${JSON.stringify(source)}`,
      ["ProxyJump"],
    );
  }
}

export function parseProxyJump(value: string | undefined): ParsedProxyJump[] {
  if (isNone(value)) return [];
  const entries = value!.split(",");
  if (entries.length > 16) {
    throw new Ssh2CompatibilityError("ssh2 supports at most 16 ProxyJump hops", ["ProxyJump"]);
  }

  return entries.map((rawEntry) => {
    const source = rawEntry.trim();
    if (!source || /[\s\0\r\n]/.test(source)) {
      throw new Ssh2CompatibilityError(
        `Invalid ProxyJump destination ${JSON.stringify(rawEntry)}`,
        ["ProxyJump"],
      );
    }

    let host: string;
    let username: string | undefined;
    let port: number | undefined;
    if (/^ssh:\/\//i.test(source)) {
      let uri: URL;
      try {
        uri = new URL(source);
      } catch {
        throw new Ssh2CompatibilityError(
          `Invalid ProxyJump SSH URI ${JSON.stringify(source)}`,
          ["ProxyJump"],
        );
      }
      if (
        uri.protocol !== "ssh:"
        || uri.password
        || (uri.pathname && uri.pathname !== "/")
        || uri.search
        || uri.hash
      ) {
        throw new Ssh2CompatibilityError(
          `Unsupported ProxyJump SSH URI ${JSON.stringify(source)}`,
          ["ProxyJump"],
        );
      }
      host = uri.hostname.replace(/^\[|\]$/g, "");
      username = uri.username ? decodeJumpUsername(uri.username, source) : undefined;
      port = uri.port ? parseJumpPort(uri.port, source) : undefined;
    } else {
      let destination = source;
      const at = destination.lastIndexOf("@");
      if (at >= 0) {
        username = destination.slice(0, at);
        destination = destination.slice(at + 1);
      }
      if (destination.startsWith("[")) {
        const close = destination.indexOf("]");
        if (close < 2) {
          throw new Ssh2CompatibilityError(
            `Invalid ProxyJump IPv6 destination ${JSON.stringify(source)}`,
            ["ProxyJump"],
          );
        }
        host = destination.slice(1, close);
        const suffix = destination.slice(close + 1);
        if (suffix) {
          if (!suffix.startsWith(":")) {
            throw new Ssh2CompatibilityError(
              `Invalid ProxyJump destination ${JSON.stringify(source)}`,
              ["ProxyJump"],
            );
          }
          port = parseJumpPort(suffix.slice(1), source);
        }
      } else {
        const firstColon = destination.indexOf(":");
        const lastColon = destination.lastIndexOf(":");
        if (firstColon > 0 && firstColon === lastColon) {
          host = destination.slice(0, firstColon);
          port = parseJumpPort(destination.slice(firstColon + 1), source);
        } else {
          host = destination;
        }
      }
    }

    if (
      !host
      || host.startsWith("-")
      || /[\s\0\r\n,]/.test(host)
      || (username !== undefined && (!username || /[\s\0\r\n,]/.test(username)))
    ) {
      throw new Ssh2CompatibilityError(
        `Invalid ProxyJump destination ${JSON.stringify(source)}`,
        ["ProxyJump"],
      );
    }
    return { host, username, port, source };
  });
}

export function expandProxyCommandTokens(
  value: string,
  tokens: { host: string; originalHost: string; port: number; username: string },
): string {
  const unsafe = /[\s\x00-\x1f\x7f;|&$`"'<>()^!\\*?%]/;
  const assertSafeToken = (label: string, tokenVal: string): string => {
    if (unsafe.test(tokenVal)) {
      throw new Error(
        `Invalid SSH target: ProxyCommand token ${label} contains unsafe shell characters`,
      );
    }
    return tokenVal;
  };
  let result = "";
  for (let index = 0; index < value.length; index++) {
    const character = value[index];
    if (character !== "%") {
      result += character;
      continue;
    }
    const token = value[++index];
    if (!token) {
      throw new Ssh2CompatibilityError("ProxyCommand ends with an incomplete token", ["ProxyCommand"]);
    }
    if (token === "%") result += "%";
    else if (token === "h") result += assertSafeToken("host", tokens.host);
    else if (token === "n") result += assertSafeToken("originalHost", tokens.originalHost);
    else if (token === "p") result += String(tokens.port);
    else if (token === "r") result += assertSafeToken("username", tokens.username);
    else {
      throw new Ssh2CompatibilityError(
        `ProxyCommand uses unsupported token %${token}`,
        ["ProxyCommand"],
      );
    }
  }
  return result;
}

export function expandProxyJumpTokens(
  value: string,
  tokens: { host: string; originalHost: string; port: number; username: string },
): string {
  let result = "";
  for (let index = 0; index < value.length; index++) {
    const character = value[index];
    if (character !== "%") {
      result += character;
      continue;
    }
    const token = value[++index];
    if (!token) {
      throw new Ssh2CompatibilityError("ProxyJump ends with an incomplete token", ["ProxyJump"]);
    }
    if (token === "%") result += "%";
    else if (token === "h") result += tokens.host;
    else if (token === "n") result += tokens.originalHost;
    else if (token === "p") result += String(tokens.port);
    else if (token === "r") result += tokens.username;
    else {
      throw new Ssh2CompatibilityError(
        `ProxyJump uses unsupported token %${token}`,
        ["ProxyJump"],
      );
    }
  }
  return result;
}

function companionExecutable(
  executable: string,
  name: "ssh-keygen",
  platform: NodeJS.Platform,
): string {
  if (isAbsolute(executable) || executable.includes("/") || executable.includes("\\")) {
    return join(dirname(executable), platform === "win32" ? `${name}.exe` : name);
  }
  return platform === "win32" ? `${name}.exe` : name;
}

function extractWireSshKeyType(key: Buffer): string | undefined {
  if (key.length < 8) return undefined;
  const len = key.readUInt32BE(0);
  if (len < 1 || len > 64 || 4 + len > key.length) return undefined;
  const alg = key.subarray(4, 4 + len).toString("ascii");
  return /^[A-Za-z0-9@._-]+$/.test(alg) ? alg : undefined;
}

const UNSAFE_KNOWN_HOSTS_NAME = /[\s\0\r\n,*?!#@|\[\]]/;

/**
 * Split an OpenSSH `ssh -G` `userknownhostsfile` / `globalknownhostsfile` value into
 * individual path tokens without corrupting home directories that contain spaces
 * (e.g. `C:\Users\John Doe/.ssh/known_hosts C:\Users\John Doe/.ssh/known_hosts2`).
 */
export function tokenizeKnownHostsPaths(rawValue: string, home: string): string[] {
  const trimmed = rawValue.trim();
  if (!trimmed) return [];
  if (trimmed.includes('"') || trimmed.includes("'")) {
    return tokenizeSshDirectiveArgs(trimmed).map((t) => expandHome(t, home));
  }
  const parts = trimmed
    .split(/\s+(?=~[/\\]|[A-Za-z]:[/\\]|\/|none(?:\s|$))/i)
    .map((t) => t.trim())
    .filter(Boolean);
  return parts.map((p) => (p.toLowerCase() === "none" ? "none" : expandHome(p, home)));
}

function lineMatchesKnownHost(hostField: string, lookupHost: string): boolean {
  if (hostField.startsWith("|1|")) {
    const parts = hostField.split("|");
    if (parts.length !== 4 || !parts[2] || !parts[3]) return false;
    try {
      const salt = Buffer.from(parts[2], "base64");
      const mac = createHmac("sha1", salt).update(lookupHost).digest("base64");
      return mac === parts[3];
    } catch {
      return false;
    }
  }
  return hostField.split(",").some((entry) => entry.trim() === lookupHost);
}

function formatHashedKnownHost(lookupHost: string): string {
  const salt = randomBytes(20);
  const mac = createHmac("sha1", salt).update(lookupHost).digest("base64");
  return `|1|${salt.toString("base64")}|${mac}`;
}

function resolvePrimaryUserKnownHostsFile(
  config: ParsedOpenSshConfig,
  home: string,
  overrideKnownHostsFile?: string,
): string | undefined {
  if (overrideKnownHostsFile) {
    return overrideKnownHostsFile.toLowerCase() === "none"
      ? undefined
      : expandHome(overrideKnownHostsFile, home);
  }
  const configured = config.get("userknownhostsfile") ?? [];
  if (configured.length === 0) {
    return join(home, ".ssh", "known_hosts");
  }
  const tokens = configured.flatMap((raw) => tokenizeKnownHostsPaths(raw, home));
  const firstWritable = tokens.find((t) => t.toLowerCase() !== "none");
  return firstWritable;
}

function buildEndpointFingerprint(
  openSsh: ParsedOpenSshConfig,
  host: string,
  port: number,
  username: string,
  proxyCommand: string | undefined,
  socks5: Socks5ProxyEndpoint | undefined,
  credentials: ResolvedCredentials,
  knownHostKeys: KnownHostKeys | undefined,
  overrideKnownHostsFile?: string,
): string {
  const hash = createHash("sha256");
  const trackedKeys = [
    "hostname",
    "port",
    "user",
    "proxyjump",
    "proxycommand",
    "identityfile",
    "identitiesonly",
    "identityagent",
    "stricthostkeychecking",
    "hostkeyalias",
    "hashknownhosts",
    "userknownhostsfile",
    "globalknownhostsfile",
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "compression",
    "connecttimeout",
    "serveraliveinterval",
    "serveralivecountmax",
    "addressfamily",
    "bindaddress",
    "pubkeyauthentication",
  ];
  hash.update(
    JSON.stringify({
      host,
      port,
      username,
      proxyCommand: proxyCommand ?? null,
      socks5: socks5 ?? null,
      overrideKnownHostsFile: overrideKnownHostsFile ?? null,
      acceptedHostKeys: knownHostKeys ? [...knownHostKeys.accepted].sort() : null,
      revokedHostKeys: knownHostKeys ? [...knownHostKeys.revoked].sort() : null,
      hasPassword: Boolean(credentials.password),
      passwordHash: credentials.password
        ? createHash("sha256").update(credentials.password).digest("hex")
        : null,
      passphraseHash: credentials.passphrase
        ? createHash("sha256").update(credentials.passphrase).digest("hex")
        : null,
      directives: trackedKeys.map((k) => [k, openSsh.get(k) ?? []]),
    }),
  );
  return hash.digest("hex");
}
function parseInteger(value: string | undefined, fallback: number): number {
  if (!value || value === "none") return fallback;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : fallback;
}

function intersectAlgorithms<T extends string>(
  value: string | undefined,
  supported: ReadonlySet<T>,
  label: string,
): T[] | undefined {
  if (!value) return undefined;
  const result = value
    .split(",")
    .map((item) => item.trim())
    .filter((item): item is T => supported.has(item as T));
  if (result.length === 0) {
    throw new Ssh2CompatibilityError(
      `ssh2 has no supported ${label} in the effective OpenSSH configuration`,
      [label],
    );
  }
  return result;
}

function buildAlgorithms(config: ParsedOpenSshConfig): Algorithms {
  const algorithms: Algorithms = {};
  algorithms.kex = intersectAlgorithms(first(config, "kexalgorithms"), SUPPORTED_KEX, "KexAlgorithms");
  algorithms.cipher = intersectAlgorithms(first(config, "ciphers"), SUPPORTED_CIPHERS, "Ciphers");
  algorithms.hmac = intersectAlgorithms(first(config, "macs"), SUPPORTED_MACS, "MACs");
  algorithms.serverHostKey = intersectAlgorithms(
    first(config, "hostkeyalgorithms"),
    SUPPORTED_HOST_KEYS,
    "HostKeyAlgorithms",
  );
  const compression: CompressionAlgorithm[] = enabled(first(config, "compression"))
    ? ["zlib@openssh.com", "zlib", "none"]
    : ["none"];
  algorithms.compress = compression;
  return algorithms;
}

async function existingConfigPaths(
  values: readonly string[],
  home: string,
): Promise<string[]> {
  const paths: string[] = [];
  for (const rawValue of values) {
    for (const token of tokenizeKnownHostsPaths(rawValue, home)) {
      if (token === "none") continue;
      try {
        await access(token);
        paths.push(token);
      } catch {}
    }
  }
  return [...new Set(paths)];
}

export interface KnownHostKeys {
  accepted: Set<string>;
  revoked: Set<string>;
  hasCertificateAuthority: boolean;
}

export function parseKnownHostSearchOutput(text: string): KnownHostKeys {
  const result: KnownHostKeys = {
    accepted: new Set(),
    revoked: new Set(),
    hasCertificateAuthority: false,
  };
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const fields = line.split(/\s+/);
    let marker: string | undefined;
    if (fields[0]?.startsWith("@")) marker = fields.shift();
    if (fields.length < 3) continue;
    const encodedKey = fields[2]!;
    try {
      Buffer.from(encodedKey, "base64");
    } catch {
      continue;
    }
    if (marker === "@revoked") result.revoked.add(encodedKey);
    else if (marker === "@cert-authority") result.hasCertificateAuthority = true;
    else result.accepted.add(encodedKey);
  }
  return result;
}

async function loadKnownHostKeys(
  config: ParsedOpenSshConfig,
  executable: string,
  platform: NodeJS.Platform,
  home: string,
  lookupHost: string,
  runLocal: LocalCommandRunner,
  overrideKnownHostsFile?: string,
): Promise<KnownHostKeys> {
  const configuredPaths = overrideKnownHostsFile
    ? [overrideKnownHostsFile]
    : [
        ...(config.get("userknownhostsfile") ?? []),
        ...(config.get("globalknownhostsfile") ?? []),
      ];
  const paths = await existingConfigPaths(configuredPaths, home);
  const combined: KnownHostKeys = {
    accepted: new Set(),
    revoked: new Set(),
    hasCertificateAuthority: false,
  };
  const keygen = companionExecutable(executable, "ssh-keygen", platform);
  for (const p of paths) {
    let result: LocalCommandResult;
    try {
      result = await runLocal(keygen, ["-F", lookupHost, "-f", p], 10_000);
    } catch (error) {
      throw new Ssh2CompatibilityError(
        `Could not inspect OpenSSH known_hosts with ${keygen}: ${error instanceof Error ? error.message : String(error)}`,
        ["ssh-keygen/known_hosts verification"],
      );
    }
    if (result.exitCode !== 0 && result.exitCode !== 1) {
      const detail = result.stderr.toString("utf8").trim();
      throw new Ssh2CompatibilityError(
        `Could not inspect OpenSSH known_hosts with ${keygen}${detail ? `: ${detail}` : ""}`,
        ["UserKnownHostsFile/GlobalKnownHostsFile"],
      );
    }
    const parsed = parseKnownHostSearchOutput(result.stdout.toString("utf8"));
    for (const key of parsed.accepted) combined.accepted.add(key);
    for (const key of parsed.revoked) combined.revoked.add(key);
    combined.hasCertificateAuthority ||= parsed.hasCertificateAuthority;
  }
  return combined;
}

function hardUnsupportedOptions(
  config: ParsedOpenSshConfig,
  role: "target" | "jump",
): string[] {
  const checks: Array<[string, string]> = [
    ["knownhostscommand", "KnownHostsCommand"],
    ["pkcs11provider", "PKCS11Provider"],
  ];
  if (role === "target") checks.push(["remotecommand", "RemoteCommand"]);
  const unsupported: string[] = [];
  for (const [key, label] of checks) {
    if (!isNone(first(config, key))) unsupported.push(label);
  }
  if (enabled(first(config, "proxyusefdpass"))) {
    unsupported.push("ProxyUseFdpass");
  }
  const skProvider = first(config, "securitykeyprovider");
  if (!isNone(skProvider) && skProvider?.toLowerCase() !== "internal") {
    unsupported.push("SecurityKeyProvider");
  }
  if ((config.get("certificatefile") ?? []).some((value) => !isNone(value))) {
    unsupported.push("CertificateFile");
  }
  const authenticationMethods = first(config, "authenticationmethods");
  if (!isNone(authenticationMethods) && authenticationMethods !== "any") {
    unsupported.push("AuthenticationMethods");
  }
  if (enabled(first(config, "gssapiauthentication")) && first(config, "pubkeyauthentication") === "no") {
    unsupported.push("GSSAPIAuthentication");
  }
  return unsupported;
}

function resolveAgentPath(
  config: ParsedOpenSshConfig,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  home: string,
): string | undefined {
  const configured = first(config, "identityagent");
  if (configured?.toLowerCase() === "none") return undefined;
  if (configured) {
    const expanded = configured === "SSH_AUTH_SOCK"
      ? env.SSH_AUTH_SOCK
      : expandHome(configured, home);
    return expanded || undefined;
  }
  if (env.SSH_AUTH_SOCK) return env.SSH_AUTH_SOCK;
  return platform === "win32" ? "\\\\.\\pipe\\openssh-ssh-agent" : undefined;
}

async function buildAuthentication(
  config: ParsedOpenSshConfig,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  home: string,
  username: string,
  credentials: ResolvedCredentials,
): Promise<{ methods: AnyAuthMethod[]; warnings: string[] }> {
  const pubkeyDisabled = first(config, "pubkeyauthentication") === "false"
    || first(config, "pubkeyauthentication") === "no";
  if (pubkeyDisabled && !credentials.password) {
    throw new Ssh2CompatibilityError(
      "ssh2 mode has PubkeyAuthentication=no and no password configured in local hosts/secrets config",
      ["PubkeyAuthentication=no"],
    );
  }

  const methods: AnyAuthMethod[] = [{ type: "none", username }];
  const warnings: string[] = [];
  let encryptedKeys = 0;

  if (!pubkeyDisabled) {
    for (const configuredPath of config.get("identityfile") ?? []) {
      if (configuredPath.toLowerCase() === "none") continue;
      const keyPath = expandHome(configuredPath, home);
      let contents: Buffer;
      try {
        contents = await readFile(keyPath);
      } catch {
        continue;
      }
      const parsed = utils.parseKey(contents, credentials.passphrase);
      if (parsed instanceof Error) {
        if (/encrypted|passphrase|decrypt/i.test(parsed.message)) {
          encryptedKeys++;
        } else {
          warnings.push(`ssh2 skipped unsupported identity file: ${keyPath}`);
        }
        continue;
      }
      const keys = Array.isArray(parsed) ? parsed : [parsed];
      for (const key of keys) {
        if (!key.isPrivateKey()) continue;
        methods.push({ type: "publickey", username, key });
      }
    }

    const identitiesOnly = enabled(first(config, "identitiesonly"));
    const agentPath = resolveAgentPath(config, platform, env, home);
    if (!identitiesOnly && agentPath) {
      methods.push({ type: "agent", username, agent: createAgent(agentPath) });
    } else if (identitiesOnly && encryptedKeys > 0) {
      if (methods.length === 1 && !credentials.password) {
        throw new Ssh2CompatibilityError(
          "ssh2 cannot use encrypted IdentityFile keys with IdentitiesOnly=yes without a configured passphrase",
          ["IdentitiesOnly=yes with encrypted keys"],
        );
      }
      warnings.push(
        "encrypted IdentityFile keys were skipped because IdentitiesOnly=yes prevents unfiltered agent use",
      );
    }
  }

  if (credentials.password) {
    // Password runs after publickey/agent so SSH keys always win when available.
    methods.push({ type: "password", username, password: credentials.password });
  }

  if (methods.length === 1) {
    const reason = encryptedKeys > 0
      ? "configured private keys are encrypted and neither passphrase nor SSH agent is available"
      : "no readable private key, SSH agent, or local password credential is available";
    throw new Ssh2CompatibilityError(
      `ssh2 authentication is unavailable: ${reason}`,
      ["authentication credentials unavailable"],
    );
  }

  return { methods, warnings };
}

interface ResolverContext {
  options: SshClientOptions;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  home: string;
  runLocal: LocalCommandRunner;
  executable: string;
  connectTimeout: number;
  policyFor?: Ssh2ConfigResolverOptions["policyFor"];
  credentialsFor?: Ssh2ConfigResolverOptions["credentialsFor"];
}

interface EndpointRequest {
  target: string;
  alias?: string;
  username?: string;
  port?: number;
  disableProxyJump: boolean;
  role: "target" | "jump";
}

interface EndpointResolution {
  endpoint: ResolvedSsh2Endpoint;
  openSsh: ParsedOpenSshConfig;
}

function validateConfigTarget(target: string): void {
  if (!target || target.startsWith("-") || /[\s\0\r\n]/.test(target)) {
    throw new Error(`Invalid SSH target: ${JSON.stringify(target)}`);
  }
}

async function resolveSsh2Endpoint(
  context: ResolverContext,
  request: EndpointRequest,
): Promise<EndpointResolution> {
  validateConfigTarget(request.target);
  const args: string[] = [];
  if (context.options.configFile) args.push("-F", context.options.configFile);
  args.push(
    "-G",
    "-o",
    "BatchMode=yes",
    "-o",
    `ConnectTimeout=${context.connectTimeout}`,
  );
  if (request.disableProxyJump) {
    args.push("-o", "ProxyJump=none", "-o", "ProxyCommand=none");
  }
  if (request.username) args.push("-l", request.username);
  if (request.port !== undefined) args.push("-p", String(request.port));
  args.push(request.target);

  let generated: LocalCommandResult;
  try {
    generated = await context.runLocal(context.executable, args, 15_000);
  } catch (error) {
    throw new Ssh2CompatibilityError(
      `OpenSSH could not resolve ${request.target} for ssh2: ${error instanceof Error ? error.message : String(error)}`,
      ["OpenSSH configuration resolution"],
    );
  }
  if (generated.exitCode !== 0) {
    const detail = generated.stderr.toString("utf8").trim();
    throw new Ssh2CompatibilityError(
      `OpenSSH could not resolve ${request.target} for ssh2${detail ? `: ${detail}` : ""}`,
      ["OpenSSH configuration resolution"],
    );
  }

  const openSsh = parseOpenSshConfig(generated.stdout.toString("utf8"));
  const host = first(openSsh, "hostname");
  const username = first(openSsh, "user");
  const port = parseInteger(first(openSsh, "port"), 22);
  if (!host || !username || /[\s\0\r\n]/.test(host) || port < 1 || port > 65_535) {
    throw new Ssh2CompatibilityError("OpenSSH returned an invalid host, user, or port for ssh2");
  }

  // Enforce allowHosts / denyHosts & resolve per-endpoint host policy on the real resolved
  // `(username, host, port)` BEFORE `hardUnsupportedOptions` can trigger an OpenSSH CLI fallback!
  const identity: EndpointIdentity = {
    alias: request.alias ?? request.target,
    username,
    host,
    port,
  };
  const resolvedPolicy = context.policyFor?.(identity);

  const unsupported = hardUnsupportedOptions(openSsh, request.role);
  if (unsupported.length > 0) {
    throw new Ssh2CompatibilityError(
      `ssh2 does not support these effective OpenSSH options for ${request.target}: ${unsupported.join(", ")}.`,
      unsupported,
    );
  }

  const strictChecking = first(openSsh, "stricthostkeychecking")?.toLowerCase();
  const hashKnownHosts = enabled(first(openSsh, "hashknownhosts"));
  const hostKeyName = first(openSsh, "hostkeyalias") ?? host;
  const lookupHost = port === 22 ? hostKeyName : `[${hostKeyName}]:${port}`;
  const warnings: string[] = [];
  const verification: {
    rejection?: string;
    commitAcceptedHostKeySync?: () => string | undefined;
  } = {};

  const overrideKnownHosts = request.role === "target" ? context.options.knownHostsFile : undefined;
  let knownHostKeysForFingerprint: KnownHostKeys | undefined;
  let hostVerifier: (key: Buffer) => boolean;
  if (strictChecking === "no" || strictChecking === "off") {
    warnings.push(
      `StrictHostKeyChecking=no is configured for ${lookupHost}; host key verification is disabled for this target.`,
    );
    hostVerifier = () => true;
  } else {
    const knownHostKeys = await loadKnownHostKeys(
      openSsh,
      context.executable,
      context.platform,
      context.home,
      lookupHost,
      context.runLocal,
      overrideKnownHosts,
    );
    knownHostKeysForFingerprint = knownHostKeys;
    const isAcceptNew = strictChecking === "accept-new";
    const isBrandNewHost =
      knownHostKeys.accepted.size === 0
      && knownHostKeys.revoked.size === 0
      && !knownHostKeys.hasCertificateAuthority;

    if (isAcceptNew && isBrandNewHost) {
      if (UNSAFE_KNOWN_HOSTS_NAME.test(hostKeyName)) {
        throw new Ssh2CompatibilityError(
          `Refusing StrictHostKeyChecking=accept-new for unsafe host key identifier ${JSON.stringify(hostKeyName)}`,
          ["unknown host key"],
        );
      }
      const targetKnownHostsPath = resolvePrimaryUserKnownHostsFile(
        openSsh,
        context.home,
        overrideKnownHosts,
      );
      let sessionPinnedBase64: string | undefined;
      let sessionKeyType: string | undefined;

      hostVerifier = (key: Buffer) => {
        const keyType = extractWireSshKeyType(key);
        if (!keyType || !SUPPORTED_HOST_KEYS.has(keyType as ServerHostKeyAlgorithm)) {
          verification.rejection = `Server presented an unsupported or malformed SSH host key for ${lookupHost}`;
          return false;
        }
        const encoded = key.toString("base64");
        if (sessionPinnedBase64 && sessionPinnedBase64 !== encoded) {
          verification.rejection = `The host key presented by ${lookupHost} changed mid-session`;
          return false;
        }
        sessionPinnedBase64 = encoded;
        sessionKeyType = keyType;
        return true;
      };

      verification.commitAcceptedHostKeySync = () => {
        if (!sessionPinnedBase64 || !sessionKeyType) return undefined;
        if (!targetKnownHostsPath) {
          knownHostKeys.accepted.add(sessionPinnedBase64);
          return `Accepted ephemeral ${sessionKeyType} host key for ${lookupHost} (UserKnownHostsFile=none, StrictHostKeyChecking=accept-new).`;
        }

        mkdirSync(dirname(targetKnownHostsPath), { recursive: true, mode: 0o700 });
        let existingText = "";
        try {
          existingText = readFileSync(targetKnownHostsPath, "utf8");
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw new Error(
              `StrictHostKeyChecking=accept-new could not read ${targetKnownHostsPath}: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }

        let alreadyRecorded = false;
        for (const rawLine of existingText.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line || line.startsWith("#")) continue;
          const fields = line.split(/\s+/);
          let marker: string | undefined;
          if (fields[0]?.startsWith("@")) marker = fields.shift();
          if (fields.length < 3) continue;
          if (!lineMatchesKnownHost(fields[0]!, lookupHost)) continue;

          if (marker === "@revoked") {
            throw new Error(`The host key for ${lookupHost} is marked @revoked`);
          }
          if (fields[2] === sessionPinnedBase64) {
            alreadyRecorded = true;
          } else {
            throw new Error(
              `The host key presented by ${lookupHost} does not match OpenSSH known_hosts`,
            );
          }
        }

        if (!alreadyRecorded) {
          const hostField = hashKnownHosts ? formatHashedKnownHost(lookupHost) : lookupHost;
          const prefix =
            existingText.length > 0 && !existingText.endsWith("\n") ? "\n" : "";
          try {
            appendFileSync(
              targetKnownHostsPath,
              `${prefix}${hostField} ${sessionKeyType} ${sessionPinnedBase64}\n`,
              { encoding: "utf8", mode: 0o600 },
            );
          } catch (err) {
            throw new Error(
              `StrictHostKeyChecking=accept-new failed to persist host key for ${lookupHost} to ${targetKnownHostsPath}: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        knownHostKeys.accepted.add(sessionPinnedBase64);
        return `Enrolled new ${sessionKeyType} host key for ${lookupHost} in ${targetKnownHostsPath} (StrictHostKeyChecking=accept-new).`;
      };
    } else {
      if (knownHostKeys.accepted.size === 0) {
        const authority = knownHostKeys.hasCertificateAuthority
          ? " The host is trusted only through @cert-authority, which ssh2 mode does not support."
          : " Connect once manually with ssh to verify and enroll the host key in known_hosts (or configure StrictHostKeyChecking=accept-new).";
        throw new Ssh2CompatibilityError(
          `No directly trusted host key for ${lookupHost} was found in OpenSSH known_hosts.${authority}`,
          knownHostKeys.hasCertificateAuthority ? ["@cert-authority"] : ["unknown host key"],
        );
      }
      hostVerifier = (key: Buffer) => {
        const encoded = key.toString("base64");
        if (knownHostKeys.revoked.has(encoded)) {
          verification.rejection = `The host key for ${lookupHost} is marked @revoked`;
          return false;
        }
        if (!knownHostKeys.accepted.has(encoded)) {
          verification.rejection = `The host key presented by ${lookupHost} does not match OpenSSH known_hosts`;
          return false;
        }
        return true;
      };
    }
  }

  const credentials: ResolvedCredentials = context.credentialsFor
    ? await context.credentialsFor(identity)
    : {};

  const authentication = await buildAuthentication(
    openSsh,
    context.platform,
    context.env,
    context.home,
    username,
    credentials,
  );
  warnings.push(...authentication.warnings);

  const addressFamily = first(openSsh, "addressfamily");
  const localAddress = first(openSsh, "bindaddress");
  const keepaliveSeconds = parseInteger(first(openSsh, "serveraliveinterval"), 15);
  const config: ConnectConfig = {
    host,
    port,
    username,
    authHandler: authentication.methods,
    algorithms: buildAlgorithms(openSsh),
    readyTimeout: Math.max(
      1,
      parseInteger(first(openSsh, "connecttimeout"), context.connectTimeout),
    ) * 1_000,
    keepaliveInterval: keepaliveSeconds > 0 ? keepaliveSeconds * 1_000 : 15_000,
    keepaliveCountMax: Math.max(1, parseInteger(first(openSsh, "serveralivecountmax"), 3)),
    forceIPv4: addressFamily === "inet",
    forceIPv6: addressFamily === "inet6",
    localAddress: localAddress && localAddress !== "*" ? localAddress : undefined,
    hostVerifier,
  };

  const rawProxyCommand = first(openSsh, "proxycommand");
  const originalHostForProxy = first(openSsh, "host")
    ?? request.target.slice(request.target.lastIndexOf("@") + 1);
  const proxyCommand = isNone(rawProxyCommand)
    ? undefined
    : expandProxyCommandTokens(rawProxyCommand!, {
        host,
        originalHost: originalHostForProxy,
        port,
        username,
      });

  const endpointFingerprint = buildEndpointFingerprint(
    openSsh,
    host,
    port,
    username,
    proxyCommand,
    undefined,
    credentials,
    knownHostKeysForFingerprint,
    overrideKnownHosts,
  );

  return {
    endpoint: {
      config,
      hostLabel: `${username}@${host}:${port}`,
      username,
      host,
      port,
      identity,
      resolvedPolicy,
      proxyCommand,
      warnings,
      verification,
      endpointFingerprint,
    },
    openSsh,
  };
}

const MAX_PROXY_JUMP_HOPS = 16;

function jumpCycleKey(aliasOrHost: string, username: string | undefined, port: number | undefined): string {
  return `${username ?? ""}@${aliasOrHost.toLowerCase()}:${port ?? ""}`;
}

async function resolveJumpChain(
  context: ResolverContext,
  jumpSpecs: readonly ParsedProxyJump[],
  ancestors: ReadonlySet<string>,
  hopsUsed = 0,
): Promise<ResolvedSsh2Endpoint[]> {
  if (jumpSpecs.length === 0) return [];
  if (hopsUsed + jumpSpecs.length > MAX_PROXY_JUMP_HOPS) {
    throw new Ssh2CompatibilityError(
      `ssh2 supports at most ${MAX_PROXY_JUMP_HOPS} ProxyJump hops`,
      ["ProxyJump"],
    );
  }
  const result: ResolvedSsh2Endpoint[] = [];
  const seenInChain = new Set(ancestors);

  for (let i = 0; i < jumpSpecs.length; i++) {
    const jump = jumpSpecs[i]!;
    // In OpenSSH (`ssh -J A,B target` or `ProxyJump A,B`), only the leftmost hop `A`
    // recursively follows its own `ssh_config` ProxyJump; subsequent hops `B` already
    // have `A` explicitly specified as their jump predecessor.
    const isLeftmost = i === 0;
    const rawKey = jumpCycleKey(jump.host, jump.username, jump.port);
    if (seenInChain.has(rawKey)) {
      throw new Ssh2CompatibilityError(
        `ProxyJump cycle detected involving ${JSON.stringify(jump.source)}`,
        ["ProxyJump cycle"],
      );
    }

    const resolved = await resolveSsh2Endpoint(context, {
      target: jump.host,
      alias: jump.host,
      username: jump.username,
      port: jump.port,
      disableProxyJump: !isLeftmost,
      role: "jump",
    });

    const endpointKey = jumpCycleKey(
      resolved.endpoint.host,
      resolved.endpoint.username,
      resolved.endpoint.port,
    );
    if (seenInChain.has(endpointKey)) {
      throw new Ssh2CompatibilityError(
        `ProxyJump cycle detected involving ${resolved.endpoint.hostLabel}`,
        ["ProxyJump cycle"],
      );
    }

    if (isLeftmost) {
      const parentProxyJump = first(resolved.openSsh, "proxyjump");
      const originalJumpHost =
        first(resolved.openSsh, "host")
        ?? jump.host.slice(jump.host.lastIndexOf("@") + 1);
      const parentSpecs = parseProxyJump(
        isNone(parentProxyJump)
          ? undefined
          : expandProxyJumpTokens(parentProxyJump!, {
              host: resolved.endpoint.host,
              originalHost: originalJumpHost,
              port: resolved.endpoint.port,
              username: resolved.endpoint.username,
            }),
      );
      if (parentSpecs.length > 0) {
        const nextAncestors = new Set(seenInChain);
        nextAncestors.add(rawKey);
        nextAncestors.add(endpointKey);
        const parentEndpoints = await resolveJumpChain(
          context,
          parentSpecs,
          nextAncestors,
          hopsUsed + jumpSpecs.length,
        );
        for (const pe of parentEndpoints) {
          seenInChain.add(jumpCycleKey(pe.host, pe.username, pe.port));
        }
        result.push(...parentEndpoints);
      }
    }

    seenInChain.add(rawKey);
    seenInChain.add(endpointKey);
    result.push(resolved.endpoint);
    if (hopsUsed + result.length > MAX_PROXY_JUMP_HOPS) {
      throw new Ssh2CompatibilityError(
        `ssh2 supports at most ${MAX_PROXY_JUMP_HOPS} ProxyJump hops`,
        ["ProxyJump"],
      );
    }
  }

  return result;
}

/**
 * Lightweight `ssh -G` probe returning the resolved target identity for OpenSSH CLI mode
 * so `allowHosts`, `denyHosts`, and wildcard `readOnly` policies also apply to `transport: "openssh"`.
 */
export async function probeOpenSshTargetIdentity(
  options: SshClientOptions,
  resolverOptions: Ssh2ConfigResolverOptions = {},
): Promise<EndpointIdentity | undefined> {
  validateConfigTarget(options.target);
  const platform = resolverOptions.platform ?? process.platform;
  const executable = options.executable ?? (platform === "win32" ? "ssh.exe" : "ssh");
  const runLocal = resolverOptions.runLocal ?? runLocalCommand;
  const args: string[] = [];
  if (options.configFile) args.push("-F", options.configFile);
  args.push("-G", "-o", "BatchMode=yes");
  const explicitPort = parseSshPort(options.port);
  if (explicitPort !== undefined) args.push("-p", String(explicitPort));
  args.push(options.target);
  try {
    const generated = await runLocal(executable, args, 10_000);
    if (generated.exitCode !== 0) return undefined;
    const openSsh = parseOpenSshConfig(generated.stdout.toString("utf8"));
    const host = first(openSsh, "hostname");
    const username = first(openSsh, "user");
    const port = parseInteger(first(openSsh, "port"), 22);
    if (!host || !username) return undefined;
    return {
      alias: options.alias ?? options.target,
      username,
      host,
      port,
    };
  } catch {
    return undefined;
  }
}

export async function resolveSsh2Connection(
  options: SshClientOptions,
  resolverOptions: Ssh2ConfigResolverOptions = {},
): Promise<ResolvedSsh2Connection> {
  validateConfigTarget(options.target);
  const platform = resolverOptions.platform ?? process.platform;
  const connectTimeout = options.connectTimeoutSeconds ?? 10;
  if (!Number.isInteger(connectTimeout) || connectTimeout < 1 || connectTimeout > 600) {
    throw new Error("SSH connect timeout must be an integer from 1 to 600 seconds");
  }
  const context: ResolverContext = {
    options,
    platform,
    env: resolverOptions.env ?? process.env,
    home: resolverOptions.home ?? homedir(),
    runLocal: resolverOptions.runLocal ?? runLocalCommand,
    executable: options.executable ?? (platform === "win32" ? "ssh.exe" : "ssh"),
    connectTimeout,
    policyFor: resolverOptions.policyFor,
    credentialsFor: resolverOptions.credentialsFor,
  };

  const target = await resolveSsh2Endpoint(context, {
    target: options.target,
    alias: options.alias ?? options.target,
    port: parseSshPort(options.port),
    disableProxyJump: false,
    role: "target",
  });

  const proxyJump = first(target.openSsh, "proxyjump");
  const targetHost = target.endpoint.host;
  const targetPort = target.endpoint.port;
  const targetUsername = target.endpoint.username;
  const originalHost = first(target.openSsh, "host")
    ?? options.target.slice(options.target.lastIndexOf("@") + 1);
  const jumpSpecs = parseProxyJump(
    isNone(proxyJump)
      ? undefined
      : expandProxyJumpTokens(proxyJump!, {
          host: targetHost,
          originalHost,
          port: targetPort,
          username: targetUsername,
        }),
  );

  const initialAncestors = new Set<string>([
    jumpCycleKey(options.alias ?? options.target, undefined, options.port),
    jumpCycleKey(targetHost, targetUsername, targetPort),
  ]);
  const proxyJumps = await resolveJumpChain(context, jumpSpecs, initialAncestors);

  // ProxyCommand / SOCKS5 is supported on the outermost hop (either target directly when no ProxyJump,
  // or proxyJumps[0] when hopping through a bastion chain). Inner hops already run over forwardOut.
  if (proxyJumps.length > 0) {
    for (let i = 1; i < proxyJumps.length; i++) {
      if (proxyJumps[i]!.proxyCommand) {
        throw new Ssh2CompatibilityError(
          `ssh2 only supports ProxyCommand on the outermost hop (unsupported on jump ${proxyJumps[i]!.hostLabel})`,
          ["ProxyCommand"],
        );
      }
    }
    if (target.endpoint.proxyCommand) {
      throw new Ssh2CompatibilityError(
        `ssh2 cannot combine ProxyJump with target ProxyCommand on ${target.endpoint.hostLabel}`,
        ["ProxyCommand"],
      );
    }
  }

  // Promote standard SOCKS5 ProxyCommand (connect.exe -S / nc -x / ncat --proxy-type socks5)
  // or explicit policy `socks5` on the outermost hop to zero-subprocess native SOCKS5.
  const outermost = proxyJumps.length > 0 ? proxyJumps[0]! : target.endpoint;
  const outermostPolicySocks5 =
    outermost.resolvedPolicy?.socks5 ?? (proxyJumps.length === 0 ? options.socks5 : undefined);
  if (outermost.proxyCommand) {
    const detectedSocks = tryParseSocks5ProxyCommand(
      outermost.proxyCommand,
      outermost.host,
      outermost.port,
      platform,
      context.env,
    );
    if (detectedSocks) {
      outermost.socks5 = detectedSocks;
      outermost.proxyCommand = undefined;
    }
  } else if (outermostPolicySocks5) {
    outermost.socks5 = parseSocks5ProxySpec(outermostPolicySocks5);
  }

  if (proxyJumps.length > 0) {
    // ssh2 1.17 can corrupt a nested `sock` transport when explicit cipher
    // preferences negotiate chacha20-poly1305 across nested layers. Keep
    // ProxyJump hops on AES-GCM/CTR.
    for (const endpoint of [target.endpoint, ...proxyJumps]) {
      const algorithms = endpoint.config.algorithms;
      if (!algorithms || !Array.isArray(algorithms.cipher)) continue;
      const ciphers = algorithms.cipher.filter(
        (cipher: CipherAlgorithm) => cipher !== "chacha20-poly1305@openssh.com",
      );
      if (ciphers.length === 0) {
        throw new Ssh2CompatibilityError(
          "ssh2 ProxyJump requires an AES cipher; configure AES-GCM/CTR or select OpenSSH transport",
          ["ProxyJump with chacha20-only Ciphers"],
        );
      }
      endpoint.config.algorithms = { ...algorithms, cipher: ciphers };
    }
  }

  const allEndpoints = [...proxyJumps, target.endpoint];
  const chainHash = createHash("sha256");
  chainHash.update(
    JSON.stringify({
      outermostSocks5: outermost.socks5 ?? null,
      outermostProxyCommand: outermost.proxyCommand ?? null,
      hops: allEndpoints.map((ep) => ep.endpointFingerprint ?? ep.hostLabel),
    }),
  );

  return {
    ...target.endpoint,
    proxyJumps,
    configFingerprint: chainHash.digest("hex"),
    resolvedIdentities: allEndpoints.map((ep) => ep.identity),
  };
}
