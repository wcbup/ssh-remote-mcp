import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  extractInlineUriSecrets,
  parseSocks5ProxySpec,
  redactSocks5Spec,
} from "../transport/socks5.js";
import { expandLocalPath, parseSshTarget } from "./target.js";

export type TransportPreference = "auto" | "ssh2" | "openssh";
export type ShellPreference = "auto" | "bash" | "zsh" | "sh" | "pwsh" | "powershell";
export type BecomeMode = "su" | "sudo";

export interface HostPolicyEntry {
  description?: string;
  readOnly?: boolean;
  transport?: TransportPreference;
  shell?: ShellPreference;
  /**
   * Optional automatic privilege escalation on Unix targets ("su" or "sudo").
   * When set, all 15 MCP tools run transparently as `becomeUser` (default: "root").
   */
  become?: BecomeMode;
  /** Target Unix user for `become` (default: "root"). */
  becomeUser?: string;
  sshConfig?: string;
  connectTimeoutSeconds?: number;
  knownHostsFile?: string;
  /**
   * Optional SOCKS5 proxy for the outermost SSH connection (e.g. "127.0.0.1:10808"
   * or "socks5://user:pass@127.0.0.1:10808"). Dials directly via Node net.Socket.
   */
  socks5?: string;
  /**
   * Optional password or `env:VAR_NAME` reference.
   * Strongly prefer putting credentials in secrets.json or `env:...`.
   */
  password?: string;
  /** Optional encrypted private-key passphrase or `env:VAR_NAME` reference. */
  passphrase?: string;
  /**
   * Optional password for `become` (`root` password for `become: "su"`, or sudo password
   * for `become: "sudo"`). Strongly prefer putting credentials in secrets.json or `env:...`.
   */
  becomePassword?: string;
}

export interface SecretEntry {
  password?: string;
  passphrase?: string;
  becomePassword?: string;
  socks5?: string;
}

export interface HostsConfigFile {
  defaultSshConfig?: string;
  defaultTransport?: TransportPreference;
  idleTimeoutSeconds?: number;
  auditLogPath?: string;
  allowHosts?: string[];
  denyHosts?: string[];
  hosts?: Record<string, HostPolicyEntry>;
}

export interface SecretsFile {
  hosts?: Record<string, SecretEntry>;
}

export interface EndpointIdentity {
  alias?: string;
  username: string;
  host: string;
  port: number;
}

export interface ResolvedCredentials {
  password?: string;
  passphrase?: string;
  becomePassword?: string;
}

export interface EffectiveHostPolicy {
  description?: string;
  readOnly: boolean;
  transport: TransportPreference;
  shell: ShellPreference;
  become?: BecomeMode;
  becomeUser?: string;
  sshConfig?: string;
  connectTimeoutSeconds: number;
  knownHostsFile?: string;
  socks5?: string;
}

function defaultConfigDir(): string {
  return join(homedir(), ".config", "ssh-remote-mcp");
}

export function defaultHostsConfigPath(): string {
  const envPath = process.env.SSH_REMOTE_MCP_CONFIG?.trim();
  if (envPath) return expandLocalPath(envPath);
  return join(defaultConfigDir(), "hosts.json");
}

export function defaultSecretsPath(hostsConfigPath?: string): string {
  const envPath = process.env.SSH_REMOTE_MCP_SECRETS?.trim();
  if (envPath) return expandLocalPath(envPath);
  if (hostsConfigPath) return join(dirname(hostsConfigPath), "secrets.json");
  return join(defaultConfigDir(), "secrets.json");
}

export function defaultAuditLogPath(config?: HostsConfigFile): string | undefined {
  const envPath = process.env.SSH_REMOTE_MCP_AUDIT_LOG?.trim();
  if (envPath) {
    if (envPath.toLowerCase() === "off" || envPath.toLowerCase() === "none") {
      return undefined;
    }
    return expandLocalPath(envPath);
  }
  if (config?.auditLogPath !== undefined) {
    const trimmed = config.auditLogPath.trim();
    if (!trimmed || trimmed.toLowerCase() === "off" || trimmed.toLowerCase() === "none") {
      return undefined;
    }
    return expandLocalPath(trimmed);
  }
  return join(defaultConfigDir(), "audit.jsonl");
}

function assertStrictPermissionsIfPosix(filePath: string, label: string): void {
  if (process.platform === "win32") return;
  const st = statSync(filePath);
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `${label} at ${filePath} has overly permissive permissions (${(st.mode & 0o777).toString(8)}). `
        + `Run 'chmod 600 ${filePath}' before using password/passphrase credentials.`,
    );
  }
}

function sanitizeJsonParseError(error: unknown): string {
  const msg = error instanceof Error ? error.message : String(error);
  // Strip V8's embedded raw file excerpt (e.g. `, ..."assword": 'MySecret"...`) so syntax errors
  // near credentials in secrets.json / hosts.json never leak raw secret substrings.
  const posMatch = /\bat position \d+(?: \(line \d+ column \d+\))?/i.exec(msg);
  if (posMatch) {
    return `Invalid JSON syntax (${posMatch[0]})`;
  }
  return "Invalid JSON syntax";
}

function resolveSecretValue(
  raw: unknown,
  env: NodeJS.ProcessEnv,
  label: string,
): string | undefined {
  if (raw === undefined || raw === "") return undefined;
  if (typeof raw !== "string") {
    throw new Error(`Invalid ${label}: credential value must be a string`);
  }
  if (raw.startsWith("env:")) {
    const varName = raw.slice(4).trim();
    if (!varName) {
      throw new Error(`Invalid empty env: reference in ${label}`);
    }
    const val = env[varName];
    if (val === undefined || val === "") {
      throw new Error(
        `Environment variable ${varName} referenced by ${label} is not set or empty`,
      );
    }
    return val;
  }
  return raw;
}

function sanitizeEnvKey(name: string): string {
  return name.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

function wildcardToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

function isWildcardPattern(key: string): boolean {
  return key.includes("*") || key.includes("?");
}

function wildcardSpecificity(pattern: string): number {
  return pattern.replace(/[*?]/g, "").length;
}

function matchesAnyPattern(candidates: readonly string[], patterns: readonly string[]): boolean {
  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim();
    if (!pattern) continue;
    const regex = wildcardToRegex(pattern);
    if (candidates.some((c) => c && regex.test(c))) return true;
  }
  return false;
}

function lookupMapCandidates<T>(
  map: Record<string, T> | undefined,
  endpoint: EndpointIdentity,
): T | undefined {
  if (!map) return undefined;
  const keys = candidateKeys(endpoint);
  // 1a. Exact literal key match
  for (const key of keys) {
    if (!isWildcardPattern(key) && Object.prototype.hasOwnProperty.call(map, key)) {
      return map[key];
    }
  }
  // 1b. Trimmed case-insensitive exact match (consistent with case-insensitive wildcard rules)
  for (const key of keys) {
    if (isWildcardPattern(key)) continue;
    const lowerKey = key.toLowerCase();
    for (const [entryKey, value] of Object.entries(map)) {
      const trimmed = entryKey.trim();
      if (!trimmed || isWildcardPattern(trimmed)) continue;
      if (trimmed.toLowerCase() === lowerKey) {
        return value;
      }
    }
  }
  // 2. Fallback to wildcard patterns (e.g. "10.144.144.*", "prod-*"), preferring higher specificity
  let bestValue: T | undefined;
  let bestScore = -1;
  for (const [pattern, value] of Object.entries(map)) {
    const trimmed = pattern.trim();
    if (!trimmed || !isWildcardPattern(trimmed)) continue;
    const regex = wildcardToRegex(trimmed);
    if (keys.some((candidate) => candidate && regex.test(candidate))) {
      const score = wildcardSpecificity(trimmed);
      if (score > bestScore) {
        bestScore = score;
        bestValue = value;
      }
    }
  }
  return bestValue;
}

function expandAllowDenyCandidates(identities: ReadonlyArray<string | undefined>): string[] {
  const result: string[] = [];
  const push = (val: string | undefined) => {
    const trimmed = val?.trim();
    if (trimmed && !result.includes(trimmed)) result.push(trimmed);
  };
  for (const raw of identities) {
    if (!raw) continue;
    push(raw);
    try {
      const parsed = parseSshTarget(raw);
      push(parsed.destination);
      push(parsed.host);
      if (parsed.port !== undefined) {
        push(`${parsed.host}:${parsed.port}`);
      }
    } catch {
      // Fallback manual peel if raw isn't a strict target
      const at = raw.lastIndexOf("@");
      const hostPort = at >= 0 ? raw.slice(at + 1) : raw;
      push(hostPort);
      const colon = hostPort.lastIndexOf(":");
      if (colon > 0 && hostPort.indexOf(":") === colon) {
        push(hostPort.slice(0, colon));
      }
    }
  }
  return result;
}

export function candidateKeys(endpoint: EndpointIdentity): string[] {
  const keys: string[] = [];
  const push = (k: string | undefined) => {
    if (k && !keys.includes(k)) keys.push(k);
  };
  if (endpoint.username) {
    push(`${endpoint.username}@${endpoint.host}:${endpoint.port}`);
    if (endpoint.port === 22) push(`${endpoint.username}@${endpoint.host}`);
  }
  if (endpoint.alias) {
    push(endpoint.alias);
    const at = endpoint.alias.lastIndexOf("@");
    const aliasHostPort = at >= 0 ? endpoint.alias.slice(at + 1) : endpoint.alias;
    const colon = aliasHostPort.lastIndexOf(":");
    const aliasHost =
      colon > 0 && aliasHostPort.indexOf(":") === colon
        ? aliasHostPort.slice(0, colon)
        : aliasHostPort;
    if (endpoint.username && !endpoint.alias.includes("@")) {
      push(`${endpoint.username}@${endpoint.alias}`);
      push(`${endpoint.username}@${endpoint.alias}:${endpoint.port}`);
    }
    if (!endpoint.alias.includes(":")) {
      push(`${endpoint.alias}:${endpoint.port}`);
    }
    push(aliasHostPort);
    push(aliasHost);
    if (aliasHost && !aliasHost.includes(":")) {
      push(`${aliasHost}:${endpoint.port}`);
    }
  }
  push(`${endpoint.host}:${endpoint.port}`);
  if (endpoint.port === 22) push(endpoint.host);
  push(endpoint.host);
  return keys;
}

interface FileStamp {
  mtimeMs: number;
  ctimeMs: number;
  size: number;
}

function readFileStamp(filePath: string): FileStamp | null {
  try {
    const st = statSync(filePath);
    return { mtimeMs: st.mtimeMs, ctimeMs: st.ctimeMs, size: st.size };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

function stampsEqual(a: FileStamp | null | undefined, b: FileStamp | null): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs && a.size === b.size;
}

export class PolicyStore {
  readonly configPath: string;
  readonly secretsPath: string;
  private _config: HostsConfigFile;
  private secrets: SecretsFile;
  private readonly staticConfig: boolean;
  private readonly staticSecrets: boolean;
  private configStamp: FileStamp | null = null;
  private secretsStamp: FileStamp | null = null;
  private configEverExisted = false;
  private configReloadError?: Error;
  private secretsReloadError?: Error;
  private _generation = 1;
  private readonly env: NodeJS.ProcessEnv;
  private readonly knownSecretValues = new Set<string>();

  constructor(options: {
    configPath?: string;
    secretsPath?: string;
    config?: HostsConfigFile;
    secrets?: SecretsFile;
    env?: NodeJS.ProcessEnv;
  } = {}) {
    this.env = options.env ?? process.env;
    const explicitEnvConfig =
      options.configPath === undefined && Boolean(this.env.SSH_REMOTE_MCP_CONFIG?.trim());
    const explicitEnvSecrets =
      options.secretsPath === undefined && Boolean(this.env.SSH_REMOTE_MCP_SECRETS?.trim());
    this.configPath = options.configPath ?? defaultHostsConfigPath();
    this.secretsPath = options.secretsPath ?? defaultSecretsPath(this.configPath);
    this.staticConfig = options.config !== undefined;
    this.staticSecrets = options.secrets !== undefined;
    if (this.staticConfig) {
      this._config = options.config!;
    } else {
      this.configStamp = readFileStamp(this.configPath);
      if (!this.configStamp && explicitEnvConfig) {
        throw new Error(`Hosts config specified by SSH_REMOTE_MCP_CONFIG was not found: ${this.configPath}`);
      }
      this.configEverExisted = this.configStamp !== null;
      this._config = this.loadHostsConfig(this.configPath);
    }
    if (this.staticSecrets) {
      this.secrets = options.secrets!;
    } else {
      this.secretsStamp = readFileStamp(this.secretsPath);
      if (!this.secretsStamp && explicitEnvSecrets) {
        throw new Error(`Secrets file specified by SSH_REMOTE_MCP_SECRETS was not found: ${this.secretsPath}`);
      }
      this.secrets = this.loadSecretsFile(this.secretsPath);
    }
    this.collectKnownSecrets();
  }

  get config(): HostsConfigFile {
    this.refreshIfNeeded();
    if (this.configReloadError) throw this.configReloadError;
    return this._config;
  }

  get generation(): number {
    this.refreshIfNeeded();
    return this._generation;
  }

  /**
   * Lazily check file timestamps/sizes and reload `hosts.json` / `secrets.json` if modified,
   * created, or removed since last access. Fails closed if an edited file has invalid JSON
   * or unsafe POSIX permissions so `readOnly` / `denyHosts` policies are never silently dropped.
   */
  refreshIfNeeded(force = false): boolean {
    let changed = false;

    if (!this.staticConfig) {
      try {
        const nextStamp = readFileStamp(this.configPath);
        if (force || !stampsEqual(this.configStamp, nextStamp)) {
          this.configStamp = nextStamp;
          if (!nextStamp) {
            if (this.configEverExisted) {
              this.configReloadError = new Error(
                `Hosts config ${this.configPath} was removed after policies were loaded; refusing to drop active host policies`,
              );
            } else {
              this._config = {};
              this.configReloadError = undefined;
            }
          } else {
            this._config = this.loadHostsConfig(this.configPath);
            this.configEverExisted = true;
            this.configReloadError = undefined;
          }
          changed = true;
        }
      } catch (error) {
        this.configReloadError = error instanceof Error ? error : new Error(String(error));
        changed = true;
      }
    }

    if (!this.staticSecrets) {
      try {
        const nextStamp = readFileStamp(this.secretsPath);
        if (force || !stampsEqual(this.secretsStamp, nextStamp)) {
          this.secretsStamp = nextStamp;
          this.secrets = nextStamp ? this.loadSecretsFile(this.secretsPath) : {};
          this.secretsReloadError = undefined;
          changed = true;
        }
      } catch (error) {
        this.secretsReloadError = error instanceof Error ? error : new Error(String(error));
        changed = true;
      }
    }

    if (changed) {
      this._generation++;
      this.collectKnownSecrets();
    }
    return changed;
  }

  /** Force reloading file-backed `hosts.json` / `secrets.json` from disk immediately. */
  reload(): boolean {
    return this.refreshIfNeeded(true);
  }

  private assertConfigHealthy(): void {
    this.refreshIfNeeded();
    if (this.configReloadError) throw this.configReloadError;
  }

  private assertAllHealthy(): void {
    this.refreshIfNeeded();
    if (this.configReloadError) throw this.configReloadError;
    if (this.secretsReloadError) throw this.secretsReloadError;
  }

  private loadHostsConfig(filePath: string): HostsConfigFile {
    if (!existsSync(filePath)) return {};
    const raw = readFileSync(filePath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error(`Failed to parse hosts config ${filePath}: ${sanitizeJsonParseError(error)}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Hosts config ${filePath} must be a JSON object`);
    }
    const cfg = parsed as HostsConfigFile;
    // If hosts.json contains any inline literal password/passphrase/becomePassword or credentialed socks5 URI, enforce strict POSIX perms
    const hasInlineLiteral = Object.values(cfg.hosts ?? {}).some(
      (entry) =>
        (typeof entry?.password === "string" && entry.password && !entry.password.startsWith("env:"))
        || (typeof entry?.passphrase === "string" && entry.passphrase && !entry.passphrase.startsWith("env:"))
        || (typeof entry?.becomePassword === "string"
          && entry.becomePassword
          && !entry.becomePassword.startsWith("env:"))
        || (typeof entry?.socks5 === "string"
          && entry.socks5
          && !entry.socks5.startsWith("env:")
          && /\/\/[^/@\s]+@/.test(entry.socks5)),
    );
    if (hasInlineLiteral) {
      assertStrictPermissionsIfPosix(filePath, "Hosts config with inline credentials");
    }
    return cfg;
  }

  private loadSecretsFile(filePath: string): SecretsFile {
    if (!existsSync(filePath)) return {};
    assertStrictPermissionsIfPosix(filePath, "Secrets file");
    const raw = readFileSync(filePath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error(`Failed to parse secrets file ${filePath}: ${sanitizeJsonParseError(error)}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Secrets file ${filePath} must be a JSON object`);
    }
    // Accept either { hosts: { ... } } or flat { "alias": { password, passphrase } }
    const obj = parsed as Record<string, unknown>;
    if (obj.hosts && typeof obj.hosts === "object" && !Array.isArray(obj.hosts)) {
      return { hosts: obj.hosts as Record<string, SecretEntry> };
    }
    const flat: Record<string, SecretEntry> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (v && typeof v === "object" && !Array.isArray(v)) {
        flat[k] = v as SecretEntry;
      }
    }
    return { hosts: flat };
  }

  private collectKnownSecrets(): void {
    const addValue = (raw: unknown) => {
      if (typeof raw !== "string" || !raw) return;
      if (raw.startsWith("env:")) {
        const val = this.env[raw.slice(4).trim()];
        if (val && val.length >= 3) this.knownSecretValues.add(val);
      } else if (raw.length >= 3) {
        this.knownSecretValues.add(raw);
      }
    };
    const addSocksSecrets = (raw: unknown) => {
      if (typeof raw !== "string" || !raw) return;
      const effective = raw.startsWith("env:") ? this.env[raw.slice(4).trim()] : raw;
      for (const secret of extractInlineUriSecrets(effective)) {
        this.knownSecretValues.add(secret);
      }
    };
    for (const entry of Object.values(this._config.hosts ?? {})) {
      addValue(entry.password);
      addValue(entry.passphrase);
      addValue(entry.becomePassword);
      addSocksSecrets(entry.socks5);
    }
    for (const entry of Object.values(this.secrets.hosts ?? {})) {
      addValue(entry.password);
      addValue(entry.passphrase);
      addValue(entry.becomePassword);
      addSocksSecrets(entry.socks5);
    }
    for (const [k, v] of Object.entries(this.env)) {
      if (
        (k.startsWith("SSH_REMOTE_MCP_PASSWORD_")
          || k.startsWith("SSH_REMOTE_MCP_PASSPHRASE_")
          || k.startsWith("SSH_REMOTE_MCP_BECOME_PASSWORD_"))
        && v
        && v.length >= 3
      ) {
        this.knownSecretValues.add(v);
      }
    }
  }

  get idleTimeoutMs(): number {
    this.refreshIfNeeded();
    const secs = this._config.idleTimeoutSeconds ?? 900;
    return Math.max(30, secs) * 1_000;
  }

  get defaultSshConfig(): string | undefined {
    this.assertConfigHealthy();
    const raw = process.env.SSH_REMOTE_MCP_SSH_CONFIG?.trim() || this._config.defaultSshConfig?.trim();
    return raw ? expandLocalPath(raw) : undefined;
  }

  get auditLogPath(): string | undefined {
    this.refreshIfNeeded();
    return defaultAuditLogPath(this._config);
  }

  listConfiguredHosts(): Array<{
    name: string;
    description?: string;
    readOnly: boolean;
    transport?: TransportPreference;
    shell?: ShellPreference;
    become?: BecomeMode;
    becomeUser?: string;
    socks5?: string;
    hasPassword: boolean;
    hasBecomePassword: boolean;
  }> {
    this.assertAllHealthy();
    const names = new Set<string>([
      ...Object.keys(this._config.hosts ?? {}),
      ...Object.keys(this.secrets.hosts ?? {}),
    ]);
    const result: Array<{
      name: string;
      description?: string;
      readOnly: boolean;
      transport?: TransportPreference;
      shell?: ShellPreference;
      become?: BecomeMode;
      becomeUser?: string;
      socks5?: string;
      hasPassword: boolean;
      hasBecomePassword: boolean;
    }> = [];
    for (const name of [...names].sort()) {
      const policy = this._config.hosts?.[name];
      const secret = this.secrets.hosts?.[name];
      const rawSocks5 = secret?.socks5 ?? policy?.socks5;
      let displaySocks5: string | undefined;
      if (rawSocks5) {
        displaySocks5 = rawSocks5.startsWith("env:")
          ? rawSocks5
          : redactSocks5Spec(rawSocks5);
      }
      result.push({
        name,
        description: policy?.description,
        readOnly: policy?.readOnly === true,
        transport: policy?.transport,
        shell: policy?.shell,
        ...(policy?.become === "su" || policy?.become === "sudo"
          ? {
              become: policy.become,
              becomeUser:
                typeof policy.becomeUser === "string" && policy.becomeUser.trim()
                  ? policy.becomeUser.trim()
                  : "root",
            }
          : {}),
        ...(displaySocks5 ? { socks5: displaySocks5 } : {}),
        hasPassword: Boolean(secret?.password || policy?.password),
        hasBecomePassword: Boolean(secret?.becomePassword || policy?.becomePassword),
      });
    }
    return result;
  }

  assertHostAllowed(...identities: Array<string | undefined>): void {
    this.assertConfigHealthy();
    const label = identities.find((x) => Boolean(x)) ?? "";
    const candidates = expandAllowDenyCandidates(identities);
    const deny = this._config.denyHosts ?? [];
    if (deny.length > 0 && matchesAnyPattern(candidates, deny)) {
      throw new Error(
        `SSH target ${JSON.stringify(label)} is blocked by denyHosts policy in ${this.configPath}`,
      );
    }
    const allow = this._config.allowHosts ?? [];
    if (allow.length > 0 && !matchesAnyPattern(candidates, allow)) {
      throw new Error(
        `SSH target ${JSON.stringify(label)} is not listed in allowHosts policy in ${this.configPath}`,
      );
    }
  }

  getHostPolicy(endpoint: EndpointIdentity): EffectiveHostPolicy {
    this.assertConfigHealthy();
    const entry = lookupMapCandidates(this._config.hosts, endpoint);
    const secretEntry = this.secretsReloadError
      ? undefined
      : lookupMapCandidates(this.secrets.hosts, endpoint);
    const sshConfigRaw = entry?.sshConfig ?? this.defaultSshConfig;
    const knownHostsRaw = entry?.knownHostsFile;
    const rawSocks5Val = secretEntry?.socks5 ?? entry?.socks5;
    if (rawSocks5Val !== undefined && typeof rawSocks5Val !== "string") {
      throw new Error(`Invalid socks5 for ${endpoint.alias ?? endpoint.host}: value must be a string`);
    }
    const rawSocks5 = rawSocks5Val?.trim();
    const socks5Resolved = resolveSecretValue(
      rawSocks5,
      this.env,
      `socks5 for ${endpoint.alias ?? endpoint.host}`,
    );
    if (socks5Resolved) {
      for (const s of extractInlineUriSecrets(socks5Resolved)) {
        this.knownSecretValues.add(s);
      }
      parseSocks5ProxySpec(socks5Resolved);
    }
    if (entry?.become !== undefined && entry.become !== "su" && entry.become !== "sudo") {
      throw new Error(
        `Invalid become mode ${JSON.stringify(entry.become)} for ${endpoint.alias ?? endpoint.host} (expected "su" or "sudo")`,
      );
    }
    if (entry?.becomeUser !== undefined && typeof entry.becomeUser !== "string") {
      throw new Error(
        `Invalid becomeUser ${JSON.stringify(entry.becomeUser)} for ${endpoint.alias ?? endpoint.host}: value must be a string`,
      );
    }
    const becomeUser = entry?.become ? (entry.becomeUser?.trim() || "root") : undefined;
    if (becomeUser !== undefined && !/^[a-zA-Z_][a-zA-Z0-9._-]{0,63}\$?$/.test(becomeUser)) {
      throw new Error(
        `Invalid becomeUser ${JSON.stringify(entry?.becomeUser)} for ${endpoint.alias ?? endpoint.host}`,
      );
    }
    return {
      description: entry?.description,
      readOnly: entry?.readOnly === true,
      transport: entry?.transport ?? this._config.defaultTransport ?? "auto",
      shell: entry?.shell ?? "auto",
      ...(entry?.become ? { become: entry.become, becomeUser } : {}),
      sshConfig: sshConfigRaw ? expandLocalPath(sshConfigRaw) : undefined,
      connectTimeoutSeconds: entry?.connectTimeoutSeconds ?? 10,
      knownHostsFile: knownHostsRaw ? expandLocalPath(knownHostsRaw) : undefined,
      ...(socks5Resolved ? { socks5: socks5Resolved } : {}),
    };
  }

  getCredentials(endpoint: EndpointIdentity): ResolvedCredentials {
    this.assertAllHealthy();
    const secretEntry = lookupMapCandidates(this.secrets.hosts, endpoint);
    const hostEntry = lookupMapCandidates(this._config.hosts, endpoint);

    let password = resolveSecretValue(
      secretEntry?.password ?? hostEntry?.password,
      this.env,
      `password for ${endpoint.alias ?? endpoint.host}`,
    );
    let passphrase = resolveSecretValue(
      secretEntry?.passphrase ?? hostEntry?.passphrase,
      this.env,
      `passphrase for ${endpoint.alias ?? endpoint.host}`,
    );
    let becomePassword = resolveSecretValue(
      secretEntry?.becomePassword ?? hostEntry?.becomePassword,
      this.env,
      `becomePassword for ${endpoint.alias ?? endpoint.host}`,
    );

    // Fallback to SSH_REMOTE_MCP_PASSWORD_<ALIAS> / SSH_REMOTE_MCP_PASSPHRASE_<ALIAS> / SSH_REMOTE_MCP_BECOME_PASSWORD_<ALIAS>
    const envTargets = [endpoint.alias, endpoint.host].filter((x): x is string => Boolean(x));
    for (const candidate of envTargets) {
      const key = sanitizeEnvKey(candidate);
      if (!key) continue;
      if (!password && this.env[`SSH_REMOTE_MCP_PASSWORD_${key}`]) {
        password = this.env[`SSH_REMOTE_MCP_PASSWORD_${key}`];
      }
      if (!passphrase && this.env[`SSH_REMOTE_MCP_PASSPHRASE_${key}`]) {
        passphrase = this.env[`SSH_REMOTE_MCP_PASSPHRASE_${key}`];
      }
      if (!becomePassword && this.env[`SSH_REMOTE_MCP_BECOME_PASSWORD_${key}`]) {
        becomePassword = this.env[`SSH_REMOTE_MCP_BECOME_PASSWORD_${key}`];
      }
    }

    if (password && password.length >= 3) this.knownSecretValues.add(password);
    if (passphrase && passphrase.length >= 3) this.knownSecretValues.add(passphrase);
    if (becomePassword && becomePassword.length >= 3) this.knownSecretValues.add(becomePassword);

    return { password, passphrase, becomePassword };
  }

  redact(text: string): string {
    let result = text;
    for (const secret of this.knownSecretValues) {
      if (secret && result.includes(secret)) {
        result = result.split(secret).join("[REDACTED]");
      }
    }
    return result;
  }
}
