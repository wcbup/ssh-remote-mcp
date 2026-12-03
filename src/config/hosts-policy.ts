import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { expandLocalPath } from "./target.js";

export type TransportPreference = "auto" | "ssh2" | "openssh";
export type ShellPreference = "auto" | "bash" | "zsh" | "sh" | "pwsh" | "powershell";

export interface HostPolicyEntry {
  description?: string;
  readOnly?: boolean;
  transport?: TransportPreference;
  shell?: ShellPreference;
  sshConfig?: string;
  connectTimeoutSeconds?: number;
  knownHostsFile?: string;
  /**
   * Optional password or `env:VAR_NAME` reference.
   * Strongly prefer putting credentials in secrets.json or `env:...`.
   */
  password?: string;
  /** Optional encrypted private-key passphrase or `env:VAR_NAME` reference. */
  passphrase?: string;
}

export interface SecretEntry {
  password?: string;
  passphrase?: string;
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
}

export interface EffectiveHostPolicy {
  description?: string;
  readOnly: boolean;
  transport: TransportPreference;
  shell: ShellPreference;
  sshConfig?: string;
  connectTimeoutSeconds: number;
  knownHostsFile?: string;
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

function resolveSecretValue(
  raw: string | undefined,
  env: NodeJS.ProcessEnv,
  label: string,
): string | undefined {
  if (raw === undefined || raw === "") return undefined;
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
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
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
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(map, key)) {
      return map[key];
    }
  }
  return undefined;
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
    if (endpoint.username && !endpoint.alias.includes("@")) {
      push(`${endpoint.username}@${endpoint.alias}`);
      push(`${endpoint.username}@${endpoint.alias}:${endpoint.port}`);
    }
    if (!endpoint.alias.includes(":")) {
      push(`${endpoint.alias}:${endpoint.port}`);
    }
  }
  push(`${endpoint.host}:${endpoint.port}`);
  if (endpoint.port === 22) push(endpoint.host);
  push(endpoint.host);
  return keys;
}

export class PolicyStore {
  readonly configPath: string;
  readonly secretsPath: string;
  readonly config: HostsConfigFile;
  private readonly secrets: SecretsFile;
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
    this.configPath = options.configPath ?? defaultHostsConfigPath();
    this.secretsPath = options.secretsPath ?? defaultSecretsPath(this.configPath);
    this.config = options.config ?? this.loadHostsConfig(this.configPath);
    this.secrets = options.secrets ?? this.loadSecretsFile(this.secretsPath);
    this.collectKnownSecrets();
  }

  private loadHostsConfig(filePath: string): HostsConfigFile {
    if (!existsSync(filePath)) return {};
    const raw = readFileSync(filePath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error(
        `Failed to parse hosts config ${filePath}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Hosts config ${filePath} must be a JSON object`);
    }
    const cfg = parsed as HostsConfigFile;
    // If hosts.json contains any inline literal password/passphrase, enforce strict POSIX perms
    const hasInlineLiteral = Object.values(cfg.hosts ?? {}).some(
      (entry) =>
        (entry.password && !entry.password.startsWith("env:"))
        || (entry.passphrase && !entry.passphrase.startsWith("env:")),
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
      throw new Error(
        `Failed to parse secrets file ${filePath}: ${error instanceof Error ? error.message : String(error)}`,
      );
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
    const addValue = (raw: string | undefined) => {
      if (!raw) return;
      if (raw.startsWith("env:")) {
        const val = this.env[raw.slice(4).trim()];
        if (val && val.length >= 3) this.knownSecretValues.add(val);
      } else if (raw.length >= 3) {
        this.knownSecretValues.add(raw);
      }
    };
    for (const entry of Object.values(this.config.hosts ?? {})) {
      addValue(entry.password);
      addValue(entry.passphrase);
    }
    for (const entry of Object.values(this.secrets.hosts ?? {})) {
      addValue(entry.password);
      addValue(entry.passphrase);
    }
    for (const [k, v] of Object.entries(this.env)) {
      if (
        (k.startsWith("SSH_REMOTE_MCP_PASSWORD_") || k.startsWith("SSH_REMOTE_MCP_PASSPHRASE_"))
        && v
        && v.length >= 3
      ) {
        this.knownSecretValues.add(v);
      }
    }
  }

  get idleTimeoutMs(): number {
    const secs = this.config.idleTimeoutSeconds ?? 900;
    return Math.max(30, secs) * 1_000;
  }

  get defaultSshConfig(): string | undefined {
    const raw = process.env.SSH_REMOTE_MCP_SSH_CONFIG?.trim() || this.config.defaultSshConfig?.trim();
    return raw ? expandLocalPath(raw) : undefined;
  }

  get auditLogPath(): string | undefined {
    return defaultAuditLogPath(this.config);
  }

  listConfiguredHosts(): Array<{
    name: string;
    description?: string;
    readOnly: boolean;
    transport?: TransportPreference;
    shell?: ShellPreference;
    hasPassword: boolean;
  }> {
    const names = new Set<string>([
      ...Object.keys(this.config.hosts ?? {}),
      ...Object.keys(this.secrets.hosts ?? {}),
    ]);
    const result: Array<{
      name: string;
      description?: string;
      readOnly: boolean;
      transport?: TransportPreference;
      shell?: ShellPreference;
      hasPassword: boolean;
    }> = [];
    for (const name of [...names].sort()) {
      const policy = this.config.hosts?.[name];
      const secret = this.secrets.hosts?.[name];
      result.push({
        name,
        description: policy?.description,
        readOnly: policy?.readOnly === true,
        transport: policy?.transport,
        shell: policy?.shell,
        hasPassword: Boolean(secret?.password || policy?.password),
      });
    }
    return result;
  }

  assertHostAllowed(alias: string, resolvedHost?: string): void {
    const candidates = [alias, resolvedHost].filter((x): x is string => Boolean(x));
    const deny = this.config.denyHosts ?? [];
    if (deny.length > 0 && matchesAnyPattern(candidates, deny)) {
      throw new Error(
        `SSH target ${JSON.stringify(alias)} is blocked by denyHosts policy in ${this.configPath}`,
      );
    }
    const allow = this.config.allowHosts ?? [];
    if (allow.length > 0 && !matchesAnyPattern(candidates, allow)) {
      throw new Error(
        `SSH target ${JSON.stringify(alias)} is not listed in allowHosts policy in ${this.configPath}`,
      );
    }
  }

  getHostPolicy(endpoint: EndpointIdentity): EffectiveHostPolicy {
    const entry = lookupMapCandidates(this.config.hosts, endpoint);
    const sshConfigRaw = entry?.sshConfig ?? this.defaultSshConfig;
    const knownHostsRaw = entry?.knownHostsFile;
    return {
      description: entry?.description,
      readOnly: entry?.readOnly === true,
      transport: entry?.transport ?? this.config.defaultTransport ?? "auto",
      shell: entry?.shell ?? "auto",
      sshConfig: sshConfigRaw ? expandLocalPath(sshConfigRaw) : undefined,
      connectTimeoutSeconds: entry?.connectTimeoutSeconds ?? 10,
      knownHostsFile: knownHostsRaw ? expandLocalPath(knownHostsRaw) : undefined,
    };
  }

  getCredentials(endpoint: EndpointIdentity): ResolvedCredentials {
    const secretEntry = lookupMapCandidates(this.secrets.hosts, endpoint);
    const hostEntry = lookupMapCandidates(this.config.hosts, endpoint);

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

    // Fallback to SSH_REMOTE_MCP_PASSWORD_<ALIAS> / SSH_REMOTE_MCP_PASSPHRASE_<ALIAS>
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
    }

    if (password && password.length >= 3) this.knownSecretValues.add(password);
    if (passphrase && passphrase.length >= 3) this.knownSecretValues.add(passphrase);

    return { password, passphrase };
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
