import type { RemoteAdapter, RemoteEnvironment, RemoteShell } from "../adapters/types.js";
import { selectRemoteAdapter } from "../adapters/detect.js";
import {
  PolicyStore,
  type EffectiveHostPolicy,
  type ShellPreference,
  type TransportPreference,
} from "../config/hosts-policy.js";
import { parseSshTarget, type ParsedSshTarget } from "../config/target.js";
import type { Ssh2ConfigResolverOptions } from "../config/ssh-config.js";
import { createSshTransport, type TransportFactoryOptions } from "./factory.js";
import type { SshClientOptions, SshRemoteClient, TransportKind } from "./types.js";

export interface PoolConnectionRequest {
  target: string;
  transport?: TransportPreference;
  shell?: ShellPreference;
  sshConfig?: string;
  forceReconnect?: boolean;
}

export interface PooledConnection {
  readonly key: string;
  readonly parsed: ParsedSshTarget;
  readonly policy: EffectiveHostPolicy;
  readonly client: SshRemoteClient;
  readonly adapter: RemoteAdapter;
  readonly environment: RemoteEnvironment;
  readonly warnings: string[];
  /** Ensures initial connection warnings/fallback are recorded once in audit.jsonl, not repeated on every call. */
  auditInitialWarningsLogged?: boolean;
  readonly connectedAt: number;
  lastUsedAt: number;
}

export interface ConnectionSummary {
  key: string;
  target: string;
  transport: TransportKind;
  reusesConnection: boolean;
  connected: boolean;
  platform: "unix" | "windows";
  shell: RemoteShell;
  home: string;
  readOnly: boolean;
  connectedAt: string;
  lastUsedAt: string;
  warnings: string[];
  fallbackReason?: string;
}

export interface ConnectionPoolOptions {
  policyStore?: PolicyStore;
  transportFactoryOptions?: Omit<TransportFactoryOptions, "preference" | "resolverOptions">;
  resolverOptions?: Omit<Ssh2ConfigResolverOptions, "credentialsFor">;
  idleTimeoutMs?: number;
  selectAdapter?: typeof selectRemoteAdapter;
}

export class ConnectionPool {
  readonly policyStore: PolicyStore;
  private readonly entries = new Map<string, PooledConnection>();
  private readonly connecting = new Map<string, Promise<PooledConnection>>();
  private readonly targetOverrides = new Map<
    string,
    { sshConfig?: string; transport?: TransportPreference; shell?: ShellPreference }
  >();
  private readonly fileLocks = new Map<string, Promise<void>>();
  private readonly transportFactoryOptions: Omit<
    TransportFactoryOptions,
    "preference" | "resolverOptions"
  >;
  private readonly baseResolverOptions: Omit<Ssh2ConfigResolverOptions, "credentialsFor">;
  private readonly idleTimeoutMs: number;
  private readonly selectAdapterFn: typeof selectRemoteAdapter;
  private readonly idleTimer: ReturnType<typeof setInterval>;
  private disposed = false;

  constructor(options: ConnectionPoolOptions = {}) {
    this.policyStore = options.policyStore ?? new PolicyStore();
    this.transportFactoryOptions = options.transportFactoryOptions ?? {};
    this.baseResolverOptions = options.resolverOptions ?? {};
    this.idleTimeoutMs = options.idleTimeoutMs ?? this.policyStore.idleTimeoutMs;
    this.selectAdapterFn = options.selectAdapter ?? selectRemoteAdapter;

    this.idleTimer = setInterval(() => {
      void this.evictIdle();
    }, Math.min(60_000, Math.max(10_000, Math.floor(this.idleTimeoutMs / 3))));
    this.idleTimer.unref?.();
  }

  private buildPoolKey(parsed: ParsedSshTarget): string {
    return parsed.port !== undefined
      ? `${parsed.destination}:${parsed.port}`
      : parsed.destination;
  }

  async acquire(request: PoolConnectionRequest): Promise<PooledConnection> {
    if (this.disposed) throw new Error("SSH connection pool is closed");
    const parsed = parseSshTarget(request.target);
    this.policyStore.assertHostAllowed(parsed.raw, parsed.host);

    const key = this.buildPoolKey(parsed);
    const hasExplicitOverride =
      request.transport !== undefined
      || request.shell !== undefined
      || request.sshConfig !== undefined;
    if (hasExplicitOverride) {
      this.targetOverrides.set(key, {
        transport: request.transport,
        shell: request.shell,
        sshConfig: request.sshConfig,
      });
    }
    const savedOverride = this.targetOverrides.get(key);

    const policy = this.policyStore.getHostPolicy({
      alias: parsed.raw,
      username: parsed.username ?? "",
      host: parsed.host,
      port: parsed.port ?? 22,
    });
    const effectiveTransport = request.transport ?? savedOverride?.transport ?? policy.transport;
    const effectiveShell = request.shell ?? savedOverride?.shell ?? policy.shell;
    const effectiveSshConfig = request.sshConfig ?? savedOverride?.sshConfig ?? policy.sshConfig;

    if (request.forceReconnect || hasExplicitOverride) {
      const existing = this.entries.get(key);
      if (
        request.forceReconnect
        || (existing && (
          (request.sshConfig !== undefined && existing.client.options.configFile !== effectiveSshConfig)
          || (request.transport !== undefined && request.transport !== "auto" && existing.client.transport !== request.transport)
          || (request.shell !== undefined && request.shell !== "auto" && existing.environment.shell !== request.shell)
        ))
      ) {
        await this.disconnectByKey(key);
      }
    }

    const existing = this.entries.get(key);
    if (existing) {
      if (existing.client.isConnected()) {
        existing.lastUsedAt = Date.now();
        return existing;
      }
      // Dead persistent transport: clean up BEFORE establishing a fresh connection.
      await this.disconnectByKey(key);
    }

    const inflight = this.connecting.get(key);
    if (inflight) return inflight;

    const connectPromise = this.openEntry(
      key,
      parsed,
      policy,
      effectiveTransport,
      effectiveShell,
      effectiveSshConfig,
    );
    this.connecting.set(key, connectPromise);
    try {
      const entry = await connectPromise;
      this.entries.set(key, entry);
      return entry;
    } finally {
      if (this.connecting.get(key) === connectPromise) {
        this.connecting.delete(key);
      }
    }
  }

  private async openEntry(
    key: string,
    parsed: ParsedSshTarget,
    policy: EffectiveHostPolicy,
    transportPref: TransportPreference,
    shellPref: ShellPreference,
    sshConfig: string | undefined,
  ): Promise<PooledConnection> {
    const clientOptions: SshClientOptions = {
      target: parsed.destination,
      alias: parsed.raw,
      port: parsed.port,
      configFile: sshConfig,
      connectTimeoutSeconds: policy.connectTimeoutSeconds,
      knownHostsFile: policy.knownHostsFile,
    };

    const client = createSshTransport(clientOptions, {
      ...this.transportFactoryOptions,
      preference: transportPref,
      resolverOptions: {
        ...this.baseResolverOptions,
        credentialsFor: (endpoint) => {
          this.policyStore.assertHostAllowed(endpoint.alias ?? endpoint.host, endpoint.host);
          return this.policyStore.getCredentials(endpoint);
        },
      },
    });

    try {
      await client.connect();
      const selected = await this.selectAdapterFn(client, { preference: shellPref });
      const warnings = [
        ...(client.compatibilityWarnings ?? []),
        ...(selected.warnings ?? []),
      ];
      if (client.fallbackReason) {
        warnings.push(`Transport fell back to ${client.transport}: ${client.fallbackReason}`);
      }

      const now = Date.now();
      const entry: PooledConnection = {
        key,
        parsed,
        policy,
        client,
        adapter: selected.adapter,
        environment: selected.environment,
        warnings,
        connectedAt: now,
        lastUsedAt: now,
      };

      // Evict from pool automatically when a persistent transport unexpectedly closes.
      client.onDisconnect?.(() => {
        if (this.entries.get(key) === entry && !entry.client.isConnected()) {
          this.entries.delete(key);
        }
      });

      return entry;
    } catch (error) {
      await client.dispose().catch(() => {});
      throw error;
    }
  }

  /**
   * Run a file mutation with a per-(connectionKey, remotePath) in-process mutex so
   * parallel tool calls on the same remote file serialize cleanly without corruption.
   */
  async withFileLock<T>(
    connectionKey: string,
    remotePath: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const lockKey = `${connectionKey}\0${remotePath}`;
    const prev = this.fileLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chain = prev.then(() => next);
    this.fileLocks.set(lockKey, chain);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.fileLocks.get(lockKey) === chain) {
        this.fileLocks.delete(lockKey);
      }
    }
  }

  assertWritable(entry: PooledConnection, operation: string): void {
    if (entry.policy.readOnly) {
      throw new Error(
        `Operation '${operation}' is blocked because target ${JSON.stringify(entry.parsed.raw)} `
          + "is marked readOnly=true in local hosts policy.",
      );
    }
  }

  async disconnectTarget(target: string): Promise<number> {
    const parsed = parseSshTarget(target);
    const dest = this.buildPoolKey(parsed);
    this.targetOverrides.delete(dest);
    const matchingKeys: string[] = [];
    for (const [key, entry] of this.entries) {
      if (key === dest || entry.parsed.raw === parsed.raw) {
        matchingKeys.push(key);
      }
    }
    for (const key of matchingKeys) {
      await this.disconnectByKey(key);
    }
    return matchingKeys.length;
  }

  async disconnectAll(): Promise<number> {
    this.targetOverrides.clear();
    const keys = [...this.entries.keys()];
    await Promise.all(keys.map((key) => this.disconnectByKey(key)));
    return keys.length;
  }

  private async disconnectByKey(key: string): Promise<void> {
    const entry = this.entries.get(key);
    if (!entry) return;
    this.entries.delete(key);
    await entry.client.dispose().catch(() => {});
  }

  listConnections(): ConnectionSummary[] {
    return [...this.entries.values()]
      .sort((a, b) => a.key.localeCompare(b.key))
      .map((entry) => ({
        key: entry.key,
        target: entry.parsed.raw,
        transport: entry.client.transport,
        reusesConnection: entry.client.reusesConnection,
        connected: entry.client.isConnected(),
        platform: entry.environment.platform,
        shell: entry.environment.shell,
        home: entry.environment.home,
        readOnly: entry.policy.readOnly,
        connectedAt: new Date(entry.connectedAt).toISOString(),
        lastUsedAt: new Date(entry.lastUsedAt).toISOString(),
        warnings: [...entry.warnings],
        fallbackReason: entry.client.fallbackReason,
      }));
  }

  private async evictIdle(): Promise<void> {
    const now = Date.now();
    for (const [key, entry] of this.entries) {
      if (now - entry.lastUsedAt >= this.idleTimeoutMs || !entry.client.isConnected()) {
        await this.disconnectByKey(key);
      }
    }
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    clearInterval(this.idleTimer);
    await this.disconnectAll();
  }
}
