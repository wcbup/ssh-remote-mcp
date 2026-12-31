import { createHash } from "node:crypto";
import type { RemoteAdapter, RemoteEnvironment, RemoteShell } from "../adapters/types.js";
import { selectRemoteAdapter } from "../adapters/detect.js";
import {
  PolicyStore,
  type BecomeMode,
  type EffectiveHostPolicy,
  type EndpointIdentity,
  type ShellPreference,
  type TransportPreference,
} from "../config/hosts-policy.js";
import { parseSshTarget, type ParsedSshTarget } from "../config/target.js";
import {
  getSshConfigTreeStamp,
  probeOpenSshTargetIdentity,
  resolveSsh2Connection,
  type Ssh2ConfigResolverOptions,
} from "../config/ssh-config.js";
import { createVerifiedBecomeClient } from "./become-client.js";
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
  policy: EffectiveHostPolicy;
  readonly resolvedIdentities?: readonly EndpointIdentity[];
  readonly client: SshRemoteClient;
  readonly adapter: RemoteAdapter;
  readonly environment: RemoteEnvironment;
  readonly warnings: string[];
  /** Ensures initial connection warnings/fallback are recorded once in audit.jsonl, not repeated on every call. */
  auditInitialWarningsLogged?: boolean;
  /** Cached when the remote host explicitly rejects starting the SFTP subsystem so file ops skip futile SFTP opens. */
  sftpUnsupported?: boolean;
  readonly connectedAt: number;
  lastUsedAt: number;
  policyGeneration: number;
  sshConfigTreeStamp: string;
  policyConnectionDigest: string;
  activeOps: number;
  retired?: boolean;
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
  become?: { mode: BecomeMode; user: string };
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
  private readonly retiredEntries = new Set<PooledConnection>();
  private readonly connecting = new Map<string, Promise<PooledConnection>>();
  private readonly reloadProbes = new Map<PooledConnection, Promise<boolean>>();
  private readonly keyEpochs = new Map<string, number>();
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
  private readonly fixedIdleTimeoutMs?: number;
  private readonly selectAdapterFn: typeof selectRemoteAdapter;
  private readonly idleTimer: ReturnType<typeof setInterval>;
  private disposed = false;

  constructor(options: ConnectionPoolOptions = {}) {
    this.policyStore = options.policyStore ?? new PolicyStore();
    this.transportFactoryOptions = options.transportFactoryOptions ?? {};
    this.baseResolverOptions = options.resolverOptions ?? {};
    this.fixedIdleTimeoutMs = options.idleTimeoutMs;
    this.selectAdapterFn = options.selectAdapter ?? selectRemoteAdapter;

    const initialIdleMs = this.effectiveIdleTimeoutMs;
    this.idleTimer = setInterval(() => {
      void this.evictIdle().catch(() => {});
    }, Math.min(60_000, Math.max(10_000, Math.floor(initialIdleMs / 3))));
    this.idleTimer.unref?.();
  }

  beginOperation(entry: PooledConnection): void {
    entry.activeOps++;
  }

  releaseOperation(entry: PooledConnection): void {
    entry.activeOps = Math.max(0, entry.activeOps - 1);
    if (entry.retired && entry.activeOps === 0) {
      this.retiredEntries.delete(entry);
      void entry.client.dispose().catch(() => {});
    }
  }

  private getEpoch(key: string): number {
    return this.keyEpochs.get(key) ?? 0;
  }

  private bumpEpoch(key: string): number {
    const next = this.getEpoch(key) + 1;
    this.keyEpochs.set(key, next);
    return next;
  }

  private get effectiveIdleTimeoutMs(): number {
    return this.fixedIdleTimeoutMs ?? this.policyStore.idleTimeoutMs;
  }

  private assertEntryAllowed(parsed: ParsedSshTarget, client?: SshRemoteClient): void {
    const hopIdentities = client?.resolvedIdentities ?? [];
    for (const hop of hopIdentities) {
      this.policyStore.assertHostAllowed(
        hop.alias,
        hop.host,
        `${hop.username}@${hop.host}:${hop.port}`,
      );
    }
    this.policyStore.assertHostAllowed(
      parsed.raw,
      parsed.host,
      client?.resolvedHost,
    );
  }

  private mergeTargetPolicy(
    parsed: ParsedSshTarget,
    prePolicy: EffectiveHostPolicy,
    resolvedTarget?: EndpointIdentity,
  ): EffectiveHostPolicy {
    if (!resolvedTarget) return prePolicy;
    const postPolicy = this.policyStore.getHostPolicy({
      alias: resolvedTarget.alias ?? parsed.raw,
      username: resolvedTarget.username,
      host: resolvedTarget.host,
      port: resolvedTarget.port,
    });
    const become = postPolicy.become ?? prePolicy.become;
    const becomeUser = postPolicy.become
      ? (postPolicy.becomeUser ?? prePolicy.becomeUser ?? "root")
      : prePolicy.become
        ? (prePolicy.becomeUser ?? "root")
        : undefined;
    return {
      ...prePolicy,
      description: postPolicy.description ?? prePolicy.description,
      readOnly: prePolicy.readOnly || postPolicy.readOnly,
      socks5: postPolicy.socks5 ?? prePolicy.socks5,
      ...(become ? { become, becomeUser } : {}),
    };
  }

  private computePolicyConnectionDigest(
    parsed: ParsedSshTarget,
    policy: EffectiveHostPolicy,
    effectiveTransport: TransportPreference,
    effectiveShell: ShellPreference,
    effectiveSshConfig: string | undefined,
    resolvedIdentities?: readonly EndpointIdentity[],
  ): string {
    const identities: EndpointIdentity[] =
      resolvedIdentities && resolvedIdentities.length > 0
        ? [...resolvedIdentities]
        : [
            {
              alias: parsed.raw,
              username: parsed.username ?? "",
              host: parsed.host,
              port: parsed.port ?? 22,
            },
          ];
    const hopRecords = identities.map((id) => {
      const hopPolicy = this.policyStore.getHostPolicy(id);
      const creds = this.policyStore.getCredentials(id);
      return {
        alias: id.alias ?? null,
        host: id.host,
        port: id.port,
        username: id.username,
        socks5: hopPolicy.socks5 ?? null,
        become: hopPolicy.become ?? null,
        becomeUser: hopPolicy.becomeUser ?? null,
        password: creds.password ?? null,
        passphrase: creds.passphrase ?? null,
        becomePassword: creds.becomePassword ?? null,
      };
    });
    return createHash("sha256")
      .update(
        JSON.stringify({
          transport: effectiveTransport,
          shell: effectiveShell,
          sshConfig: effectiveSshConfig ?? null,
          knownHostsFile: policy.knownHostsFile ?? null,
          socks5: policy.socks5 ?? null,
          become: policy.become ?? null,
          becomeUser: policy.becomeUser ?? null,
          connectTimeoutSeconds: policy.connectTimeoutSeconds,
          hops: hopRecords,
        }),
      )
      .digest("hex");
  }

  private buildPoolKey(parsed: ParsedSshTarget): string {
    return parsed.port !== undefined
      ? `${parsed.destination}:${parsed.port}`
      : parsed.destination;
  }

  async acquire(request: PoolConnectionRequest): Promise<PooledConnection> {
    if (this.disposed) throw new Error("SSH connection pool is closed");
    const parsed = parseSshTarget(request.target);
    const key = this.buildPoolKey(parsed);
    const preExisting = this.entries.get(key);
    try {
      this.assertEntryAllowed(parsed, preExisting?.client);
    } catch (error) {
      if (preExisting) {
        await this.evictSpecificEntry(key, preExisting, true);
      }
      throw error;
    }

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

    const prePolicy = this.policyStore.getHostPolicy({
      alias: parsed.raw,
      username: parsed.username ?? "",
      host: parsed.host,
      port: parsed.port ?? 22,
    });
    const effectiveTransport = request.transport ?? savedOverride?.transport ?? prePolicy.transport;
    const effectiveShell = request.shell ?? savedOverride?.shell ?? prePolicy.shell;
    const effectiveSshConfig = request.sshConfig ?? savedOverride?.sshConfig ?? prePolicy.sshConfig;

    if (request.forceReconnect || hasExplicitOverride) {
      const existing = this.entries.get(key);
      if (
        existing
        && (request.forceReconnect
          || (request.sshConfig !== undefined && existing.client.options.configFile !== effectiveSshConfig)
          || (request.transport !== undefined && request.transport !== "auto" && existing.client.transport !== request.transport)
          || (request.shell !== undefined && request.shell !== "auto" && existing.environment.shell !== request.shell))
      ) {
        if (request.forceReconnect) this.bumpEpoch(key);
        await this.evictSpecificEntry(key, existing, Boolean(request.forceReconnect));
      }
    }

    const existing = this.entries.get(key);
    if (existing) {
      if (existing.client.isConnected()) {
        const effIdentities = existing.resolvedIdentities ?? existing.client.resolvedIdentities;
        const resolvedTarget = effIdentities?.at(-1);
        const mergedPolicy = this.mergeTargetPolicy(parsed, prePolicy, resolvedTarget);
        existing.policy = mergedPolicy;

        const shouldReconnect = await this.checkShouldReconnect(
          existing,
          parsed,
          mergedPolicy,
          effectiveTransport,
          effectiveShell,
          effectiveSshConfig,
        );

        if (!shouldReconnect) {
          existing.lastUsedAt = Date.now();
          return existing;
        }
        await this.evictSpecificEntry(key, existing, false);
      } else {
        await this.evictSpecificEntry(key, existing, true);
      }
    }

    const inflight = this.connecting.get(key);
    if (inflight) return inflight;

    const epochAtStart = this.getEpoch(key);
    const connectPromise = this.openEntry(
      key,
      parsed,
      prePolicy,
      effectiveTransport,
      effectiveShell,
      effectiveSshConfig,
    );
    this.connecting.set(key, connectPromise);
    try {
      const entry = await connectPromise;
      if (this.disposed || this.getEpoch(key) !== epochAtStart) {
        await entry.client.dispose().catch(() => {});
        throw new Error("SSH connection was closed while establishing session");
      }
      this.entries.set(key, entry);
      return entry;
    } finally {
      if (this.connecting.get(key) === connectPromise) {
        this.connecting.delete(key);
      }
    }
  }

  private checkShouldReconnect(
    existing: PooledConnection,
    parsed: ParsedSshTarget,
    mergedPolicy: EffectiveHostPolicy,
    effectiveTransport: TransportPreference,
    effectiveShell: ShellPreference,
    effectiveSshConfig: string | undefined,
  ): Promise<boolean> {
    const currentGen = this.policyStore.generation;
    const currentSshStamp = getSshConfigTreeStamp(
      effectiveSshConfig,
      this.baseResolverOptions.home,
    );
    if (
      currentGen === existing.policyGeneration
      && currentSshStamp === existing.sshConfigTreeStamp
    ) {
      return Promise.resolve(false);
    }

    const pending = this.reloadProbes.get(existing);
    if (pending) return pending;

    const probePromise = (async (): Promise<boolean> => {
      if (currentGen !== existing.policyGeneration) {
        const nextPolicyDigest = this.computePolicyConnectionDigest(
          parsed,
          mergedPolicy,
          effectiveTransport,
          effectiveShell,
          effectiveSshConfig,
          existing.resolvedIdentities ?? existing.client.resolvedIdentities,
        );
        if (nextPolicyDigest !== existing.policyConnectionDigest) {
          return true;
        }
        existing.policyGeneration = currentGen;
      }

      if (currentSshStamp !== existing.sshConfigTreeStamp) {
        if (existing.client.configFingerprint) {
          const resolveFn =
            this.transportFactoryOptions.ssh2Dependencies?.resolveConnection
            ?? resolveSsh2Connection;
          try {
            const probed = await resolveFn(
              {
                target: parsed.destination,
                alias: parsed.raw,
                port: parsed.port,
                configFile: effectiveSshConfig,
                connectTimeoutSeconds: mergedPolicy.connectTimeoutSeconds,
                knownHostsFile: mergedPolicy.knownHostsFile,
                socks5: mergedPolicy.socks5,
              },
              {
                ...this.baseResolverOptions,
                policyFor: (endpoint) => {
                  this.policyStore.assertHostAllowed(
                    endpoint.alias,
                    endpoint.host,
                    `${endpoint.username}@${endpoint.host}:${endpoint.port}`,
                  );
                  return this.policyStore.getHostPolicy(endpoint);
                },
                credentialsFor: (endpoint) => {
                  this.policyStore.assertHostAllowed(
                    endpoint.alias,
                    endpoint.host,
                    `${endpoint.username}@${endpoint.host}:${endpoint.port}`,
                  );
                  return this.policyStore.getCredentials(endpoint);
                },
              },
            );
            if (probed.configFingerprint !== existing.client.configFingerprint) {
              return true;
            }
            existing.sshConfigTreeStamp = currentSshStamp;
          } catch {
            return true;
          }
        } else {
          return true;
        }
      }
      return false;
    })().finally(() => {
      this.reloadProbes.delete(existing);
    });

    this.reloadProbes.set(existing, probePromise);
    return probePromise;
  }

  private async openEntry(
    key: string,
    parsed: ParsedSshTarget,
    prePolicy: EffectiveHostPolicy,
    transportPref: TransportPreference,
    shellPref: ShellPreference,
    sshConfig: string | undefined,
  ): Promise<PooledConnection> {
    const policyGeneration = this.policyStore.generation;
    const sshConfigTreeStamp = getSshConfigTreeStamp(sshConfig, this.baseResolverOptions.home);

    const clientOptions: SshClientOptions = {
      target: parsed.destination,
      alias: parsed.raw,
      port: parsed.port,
      configFile: sshConfig,
      connectTimeoutSeconds: prePolicy.connectTimeoutSeconds,
      knownHostsFile: prePolicy.knownHostsFile,
      socks5: prePolicy.socks5,
    };

    const client = createSshTransport(clientOptions, {
      ...this.transportFactoryOptions,
      preference: transportPref,
      resolverOptions: {
        ...this.baseResolverOptions,
        policyFor: (endpoint) => {
          this.policyStore.assertHostAllowed(
            endpoint.alias,
            endpoint.host,
            `${endpoint.username}@${endpoint.host}:${endpoint.port}`,
          );
          return this.policyStore.getHostPolicy(endpoint);
        },
        credentialsFor: (endpoint) => {
          this.policyStore.assertHostAllowed(
            endpoint.alias,
            endpoint.host,
            `${endpoint.username}@${endpoint.host}:${endpoint.port}`,
          );
          return this.policyStore.getCredentials(endpoint);
        },
      },
    });

    try {
      let openSshProbedIdentity: EndpointIdentity | undefined;
      if (transportPref === "openssh" && !this.transportFactoryOptions.createOpenSsh) {
        openSshProbedIdentity = await probeOpenSshTargetIdentity(
          clientOptions,
          this.baseResolverOptions,
        );
        if (openSshProbedIdentity) {
          this.policyStore.assertHostAllowed(
            parsed.raw,
            parsed.host,
            openSshProbedIdentity.host,
            `${openSshProbedIdentity.username}@${openSshProbedIdentity.host}:${openSshProbedIdentity.port}`,
          );
        }
      }

      await client.connect();

      if (client.transport === "openssh" && !openSshProbedIdentity && !this.transportFactoryOptions.createOpenSsh) {
        openSshProbedIdentity = await probeOpenSshTargetIdentity(
          clientOptions,
          this.baseResolverOptions,
        );
        if (openSshProbedIdentity) {
          this.policyStore.assertHostAllowed(
            parsed.raw,
            parsed.host,
            openSshProbedIdentity.host,
            `${openSshProbedIdentity.username}@${openSshProbedIdentity.host}:${openSshProbedIdentity.port}`,
          );
        }
      }

      const rawIdentities =
        client.resolvedIdentities
        ?? (openSshProbedIdentity ? [openSshProbedIdentity] : undefined);
      const resolvedIdentities = rawIdentities?.map((hop, idx) =>
        idx === rawIdentities.length - 1
          ? { ...hop, alias: hop.alias ?? parsed.raw }
          : hop,
      );
      const effectivePolicy = this.mergeTargetPolicy(
        parsed,
        prePolicy,
        resolvedIdentities?.at(-1),
      );
      if (client.transport === "openssh" && effectivePolicy.socks5) {
        throw new Error(
          "SOCKS5 host policy ('socks5') requires transport 'ssh2' (OpenSSH CLI fallback would bypass policy-level socks5)",
        );
      }

      const policyConnectionDigest = this.computePolicyConnectionDigest(
        parsed,
        effectivePolicy,
        transportPref,
        shellPref,
        sshConfig,
        resolvedIdentities,
      );

      let activeClient: SshRemoteClient = client;
      if (effectivePolicy.become) {
        const finalHop = resolvedIdentities?.at(-1);
        const targetIdentity: EndpointIdentity = finalHop
          ? { ...finalHop, alias: finalHop.alias ?? parsed.raw }
          : {
              alias: parsed.raw,
              username: parsed.username ?? "",
              host: parsed.host,
              port: parsed.port ?? 22,
            };
        const targetCreds = this.policyStore.getCredentials(targetIdentity);
        activeClient = await createVerifiedBecomeClient(client, {
          mode: effectivePolicy.become,
          user: effectivePolicy.becomeUser ?? "root",
          becomePassword: targetCreds.becomePassword,
          loginPassword: targetCreds.password,
          targetLabel: parsed.raw,
        });
      }

      const selected = await this.selectAdapterFn(activeClient, { preference: shellPref });
      const warnings = [
        ...(activeClient.compatibilityWarnings ?? []),
        ...(selected.warnings ?? []),
      ];
      if (activeClient.fallbackReason) {
        warnings.push(`Transport fell back to ${activeClient.transport}: ${activeClient.fallbackReason}`);
      }

      const now = Date.now();
      const entry: PooledConnection = {
        key,
        parsed,
        policy: effectivePolicy,
        resolvedIdentities,
        client: activeClient,
        adapter: selected.adapter,
        environment: selected.environment,
        warnings,
        connectedAt: now,
        lastUsedAt: now,
        policyGeneration,
        sshConfigTreeStamp,
        policyConnectionDigest,
        activeOps: 0,
      };

      // Evict from pool automatically when a persistent transport unexpectedly closes.
      activeClient.onDisconnect?.(() => {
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
    this.bumpEpoch(dest);
    const hadInflight = this.connecting.has(dest);
    const matchingKeys: string[] = [];
    for (const [key, entry] of this.entries) {
      if (key === dest || entry.parsed.raw === parsed.raw) {
        matchingKeys.push(key);
      }
    }
    for (const key of matchingKeys) {
      if (key !== dest) this.bumpEpoch(key);
      await this.disconnectByKey(key, true);
    }
    return matchingKeys.length + (hadInflight && matchingKeys.length === 0 ? 1 : 0);
  }

  async disconnectAll(): Promise<number> {
    this.targetOverrides.clear();
    const allKeys = new Set<string>([...this.entries.keys(), ...this.connecting.keys()]);
    for (const key of allKeys) {
      this.bumpEpoch(key);
    }
    const entryKeys = [...this.entries.keys()];
    const retired = [...this.retiredEntries];
    this.retiredEntries.clear();
    await Promise.all([
      ...entryKeys.map((key) => this.disconnectByKey(key, true)),
      ...retired.map((entry) => entry.client.dispose().catch(() => {})),
    ]);
    return allKeys.size;
  }

  private async evictSpecificEntry(
    key: string,
    expected: PooledConnection,
    forceImmediate: boolean,
  ): Promise<void> {
    if (this.entries.get(key) !== expected) return;
    this.entries.delete(key);
    if (!forceImmediate && expected.activeOps > 0) {
      expected.retired = true;
      this.retiredEntries.add(expected);
      return;
    }
    await expected.client.dispose().catch(() => {});
  }

  private async disconnectByKey(key: string, forceImmediate = true): Promise<void> {
    const entry = this.entries.get(key);
    if (!entry) return;
    await this.evictSpecificEntry(key, entry, forceImmediate);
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
        ...(entry.policy.become
          ? {
              become: {
                mode: entry.policy.become,
                user: entry.policy.becomeUser ?? "root",
              },
            }
          : {}),
        connectedAt: new Date(entry.connectedAt).toISOString(),
        lastUsedAt: new Date(entry.lastUsedAt).toISOString(),
        warnings: [...entry.warnings],
        fallbackReason: entry.client.fallbackReason,
      }));
  }

  private async evictIdle(): Promise<void> {
    const now = Date.now();
    const idleMs = this.effectiveIdleTimeoutMs;
    for (const [key, entry] of this.entries) {
      if (!entry.client.isConnected()) {
        await this.evictSpecificEntry(key, entry, true);
      } else if (entry.activeOps === 0 && now - entry.lastUsedAt >= idleMs) {
        await this.evictSpecificEntry(key, entry, true);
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
