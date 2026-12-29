import type { Socket } from "node:net";
import type { Duplex } from "node:stream";
import ssh2, {
  type Client as RawSsh2Client,
  type ClientChannel,
  type SFTPWrapper,
} from "ssh2";
import {
  resolveSsh2Connection,
  type ResolvedSsh2Connection,
  type ResolvedSsh2Endpoint,
  type Ssh2ConfigResolverOptions,
} from "../config/ssh-config.js";
import { SshCompletionFrameFilter } from "./completion.js";
import type { EndpointIdentity } from "../config/hosts-policy.js";
import { spawnProxyCommand, type ProxyCommandHandle } from "./proxy-command.js";
import { clearSocksIdleErrorGuard, connectSocks5 } from "./socks5.js";
import {
  InFlightTransportError,
  SftpUnavailableError,
  Ssh2ConnectionError,
  type SshClientOptions,
  type SshDisconnectListener,
  type SshRemoteClient,
  type SshRunOptions,
  type SshRunResult,
} from "./types.js";

const { Client } = ssh2;

function boundedErrorText(buffer: Buffer): string {
  const text = buffer.toString("utf8").trim();
  return text.length <= 4_000 ? text : `${text.slice(0, 4_000)}…`;
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isRecoverableAgentError(error: Error): boolean {
  return (error as Error & { level?: unknown }).level === "agent";
}

const DIRECT_NETWORK_ERROR_LEVELS = new Set([
  "client-timeout",
  "client-socket",
  "client-dns",
]);

const DIRECT_NETWORK_ERROR_CODES = new Set([
  "ETIMEDOUT",
  "ECONNREFUSED",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ECONNRESET",
  "ECONNABORTED",
  "EHOSTDOWN",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EPIPE",
]);

function isDirectNetworkErrorObject(error: unknown): boolean {
  if (error && typeof error === "object") {
    const { level, code } = error as { level?: unknown; code?: unknown };
    if (typeof level === "string" && DIRECT_NETWORK_ERROR_LEVELS.has(level)) {
      return true;
    }
    if (typeof code === "string" && DIRECT_NETWORK_ERROR_CODES.has(code)) {
      return true;
    }
  }
  const msg = errorText(error);
  return (
    /\b(?:ETIMEDOUT|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ECONNRESET|ECONNABORTED|EHOSTDOWN|ENOTFOUND|EAI_AGAIN)\b/i.test(
      msg,
    )
    || /timed out while waiting for handshake|connect(?:ion)? timed out/i.test(msg)
  );
}

function isAuthErrorObject(error: unknown): boolean {
  if (error && typeof error === "object") {
    const level = (error as { level?: unknown }).level;
    if (level === "client-authentication") return true;
  }
  const msg = errorText(error);
  return /all configured authentication methods failed|authentication failed/i.test(msg);
}

export interface Ssh2ClientDependencies {
  createClient?: () => RawSsh2Client;
  resolveConnection?: typeof resolveSsh2Connection;
  resolverOptions?: Ssh2ConfigResolverOptions;
  maxChannels?: number;
  terminationGraceMs?: number;
}

interface ChannelWaiter {
  resolve: (release: () => void) => void;
  reject: (error: Error) => void;
  signal?: AbortSignal;
  onAbort?: () => void;
}

class PreFlightStaleConnectionError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "PreFlightStaleConnectionError";
  }
}

export class Ssh2Client implements SshRemoteClient {
  readonly options: Readonly<SshClientOptions>;
  readonly transport = "ssh2" as const;
  readonly reusesConnection = true;

  private readonly createClient: () => RawSsh2Client;
  private readonly resolveConnection: typeof resolveSsh2Connection;
  private readonly resolverOptions: Ssh2ConfigResolverOptions;
  private readonly maxChannels: number;
  private readonly maxControlChannels = 2;
  private readonly terminationGraceMs: number;

  private readonly channels = new Set<ClientChannel>();
  private readonly tunnelChannels = new Set<ClientChannel>();
  private readonly proxyHandles = new Set<ProxyCommandHandle>();
  private readonly socksSockets = new Set<Socket>();
  private readonly connectionClients = new Set<RawSsh2Client>();
  private readonly connectingClients = new Set<RawSsh2Client>();
  private readonly channelWaiters: ChannelWaiter[] = [];
  private readonly controlChannelWaiters: ChannelWaiter[] = [];
  private readonly disconnectListeners = new Set<SshDisconnectListener>();

  private connection?: RawSsh2Client;
  private connectPromise?: Promise<RawSsh2Client>;
  private activeChannels = 0;
  private activeControlChannels = 0;
  private warningList: string[] = [];
  private transientWarnings: string[] = [];
  private preFlightRetrying = false;
  private pendingPreFlightOpens = 0;
  private resolvedMeta?: { hostLabel: string; host: string; port: number; username: string };
  private _resolvedIdentities: readonly EndpointIdentity[] = [];
  private _configFingerprint?: string;
  private _usedSocks5 = false;
  private disposed = false;

  constructor(options: SshClientOptions, dependencies: Ssh2ClientDependencies = {}) {
    this.options = { ...options };
    this.createClient = dependencies.createClient ?? (() => new Client());
    this.resolveConnection = dependencies.resolveConnection ?? resolveSsh2Connection;
    this.resolverOptions = dependencies.resolverOptions ?? {};
    // Default 6 user channels + 2 control channels = 8 <= OpenSSH default MaxSessions (10),
    // leaving 2 wire sessions of headroom while force-closed channels drain CHANNEL_CLOSE.
    this.maxChannels = dependencies.maxChannels ?? 6;
    this.terminationGraceMs = dependencies.terminationGraceMs ?? 1_500;
    if (!Number.isInteger(this.maxChannels) || this.maxChannels < 1 || this.maxChannels > 64) {
      throw new Error("ssh2 maxChannels must be an integer from 1 to 64");
    }
    if (
      !Number.isInteger(this.terminationGraceMs)
      || this.terminationGraceMs < 1
      || this.terminationGraceMs > 30_000
    ) {
      throw new Error("ssh2 terminationGraceMs must be an integer from 1 to 30000");
    }
  }

  get compatibilityWarnings(): readonly string[] {
    return this.warningList;
  }

  get configFingerprint(): string | undefined {
    return this._configFingerprint;
  }

  get resolvedHost(): string | undefined {
    return this.resolvedMeta?.host;
  }

  get resolvedIdentities(): readonly EndpointIdentity[] {
    return this._resolvedIdentities;
  }

  get usedSocks5(): boolean {
    return this._usedSocks5;
  }

  get resolvedEndpoint(): Readonly<{ hostLabel: string; host: string; port: number; username: string }> | undefined {
    return this.resolvedMeta;
  }

  isConnected(): boolean {
    return !this.disposed && this.connection !== undefined;
  }

  async connect(): Promise<void> {
    await this.ensureConnection();
  }

  onDisconnect(listener: SshDisconnectListener): () => void {
    this.disconnectListeners.add(listener);
    return () => this.disconnectListeners.delete(listener);
  }

  drainTransientWarnings(): string[] {
    if (this.transientWarnings.length === 0) return [];
    return this.transientWarnings.splice(0);
  }

  private notifyDisconnect(error: Error): void {
    for (const listener of [...this.disconnectListeners]) {
      try {
        listener(error);
      } catch {
        // Ignore observer failures.
      }
    }
  }

  private invalidateConnection(source?: RawSsh2Client, destroySource = true): void {
    if (source && !this.connectionClients.has(source)) return;
    this.connection = undefined;
    const clients = [...this.connectionClients, ...this.connectingClients];
    this.connectionClients.clear();
    this.connectingClients.clear();
    for (const channel of this.tunnelChannels) {
      try {
        channel.close();
      } catch {}
    }
    this.tunnelChannels.clear();
    for (const proxy of this.proxyHandles) {
      try {
        proxy.close();
      } catch {}
    }
    this.proxyHandles.clear();
    for (const sock of this.socksSockets) {
      try {
        sock.destroy();
      } catch {}
    }
    this.socksSockets.clear();
    for (const client of clients) {
      if (client === source && !destroySource) continue;
      try {
        client.destroy();
      } catch {}
    }
  }

  private connectEndpoint(
    endpoint: ResolvedSsh2Endpoint,
    socket?: ClientChannel | Duplex,
    proxyHandle?: ProxyCommandHandle,
  ): Promise<RawSsh2Client> {
    if (this.disposed) return Promise.reject(new Error("SSH client is closed"));
    const client = this.createClient();
    client.setMaxListeners?.(Math.max(32, this.maxChannels + this.maxControlChannels + 8));
    this.connectingClients.add(client);
    return new Promise<RawSsh2Client>((resolvePromise, reject) => {
      let ready = false;
      let settled = false;
      let setupTimeout: ReturnType<typeof setTimeout> | undefined;

      const rejectSetup = (error: unknown, timedOut = false) => {
        if (settled) return;
        settled = true;
        if (setupTimeout) clearTimeout(setupTimeout);
        this.connectingClients.delete(client);
        // Capture proxy state BEFORE closing it so healthy-proxy stderr never overwrites real SSH errors.
        const proxyFailed = proxyHandle?.hasFailedOrClosed() ?? false;
        const proxyHadSpawnError = proxyHandle?.hadSpawnError() ?? false;
        const proxyDetail = proxyFailed ? proxyHandle?.failureDetail() : undefined;
        try {
          client.destroy();
        } catch {}
        if (proxyHandle) {
          this.proxyHandles.delete(proxyHandle);
          try {
            proxyHandle.close();
          } catch {}
        }
        const verification = endpoint.verification.rejection;
        const errLevel =
          error && typeof error === "object"
            ? (error as { level?: unknown }).level
            : undefined;
        const isAuthFailure = !verification && isAuthErrorObject(error);
        const isHandshakeError = !verification && errLevel === "handshake";
        const rawDetail =
          verification
          ?? (isAuthFailure || isHandshakeError
            ? errorText(error)
            : proxyDetail ?? errorText(error));
        // Avoid falling back to non-multiplexed OpenSSH CLI on transient network / dial failures
        // (both direct TCP/DNS/timeout errors and healthy-spawn ProxyCommand dial failures).
        const isTransientDirectNetworkFailure =
          !proxyHandle
          && !isAuthFailure
          && !isHandshakeError
          && !verification
          && (timedOut || isDirectNetworkErrorObject(error));
        const isTransientProxyDialFailure =
          Boolean(proxyHandle)
          && !proxyHadSpawnError
          && !isAuthFailure
          && !isHandshakeError
          && !verification
          && (timedOut
            || (proxyFailed
              && proxyDetail !== undefined
              && /eof|timeout|timed out|connection (?:refused|reset|closed)|websocket|tls handshake|dial|network/i.test(
                proxyDetail,
              )));
        reject(
          new Ssh2ConnectionError(
            `ssh2 connection to ${endpoint.hostLabel} failed: ${rawDetail}`,
            {
              cause: error,
              isAuthFailure,
              noFallback: isTransientDirectNetworkFailure || isTransientProxyDialFailure,
            },
          ),
        );
      };

      const onError = (error: Error) => {
        if (ready || isRecoverableAgentError(error)) return;
        rejectSetup(error);
      };

      const onClose = () => {
        this.connectingClients.delete(client);
        const established = this.connectionClients.has(client);
        if (established) this.invalidateConnection(client, false);
        if (!ready) {
          rejectSetup(new Error("connection closed before authentication completed"));
        } else if (
          established
          && !this.disposed
          && !this.preFlightRetrying
          && this.pendingPreFlightOpens === 0
        ) {
          this.notifyDisconnect(
            new Ssh2ConnectionError(`ssh2 connection to ${endpoint.hostLabel} closed`),
          );
        }
      };

      client.on("error", onError);
      client.on("close", onClose);
      client.once("handshake", () => {
        if (settled) return;
        if (this.disposed) {
          rejectSetup(new Error("SSH client is closed"));
          return;
        }
        const commitKeySync = endpoint.verification.commitAcceptedHostKeySync;
        if (commitKeySync) {
          try {
            const note = commitKeySync();
            if (note) this.warningList.push(note);
          } catch (err) {
            endpoint.verification.rejection = errorText(err);
            rejectSetup(err);
          }
        }
      });
      client.once("ready", () => {
        if (settled) return;
        if (this.disposed) {
          rejectSetup(new Error("SSH client is closed"));
          return;
        }
        ready = true;
        settled = true;
        if (setupTimeout) clearTimeout(setupTimeout);
        this.connectingClients.delete(client);
        this.connectionClients.add(client);
        resolvePromise(client);
      });

      const timeoutMilliseconds = Math.max(1_000, endpoint.config.readyTimeout ?? 10_000);
      setupTimeout = setTimeout(() => {
        rejectSetup(
          new Error(`authentication setup timed out after ${timeoutMilliseconds}ms`),
          true,
        );
      }, timeoutMilliseconds);
      setupTimeout.unref?.();

      try {
        client.connect(socket ? { ...endpoint.config, sock: socket } : endpoint.config);
        if (socket && "setNoDelay" in socket) {
          clearSocksIdleErrorGuard(socket as Socket);
        }
      } catch (error) {
        rejectSetup(error);
      }
    });
  }

  private openForward(
    client: RawSsh2Client,
    from: ResolvedSsh2Endpoint,
    to: ResolvedSsh2Endpoint,
  ): Promise<ClientChannel> {
    if (this.disposed) return Promise.reject(new Error("SSH client is closed"));
    const host = to.host;
    const port = to.port;
    if (!host || port < 1 || port > 65_535) {
      return Promise.reject(new Ssh2ConnectionError(`Invalid ProxyJump destination ${to.hostLabel}`));
    }
    const timeoutMilliseconds = Math.max(1_000, to.config.readyTimeout ?? 10_000);
    return new Promise<ClientChannel>((resolvePromise, reject) => {
      let settled = false;
      const finishReject = (error: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        reject(
          new Ssh2ConnectionError(
            `ssh2 ProxyJump through ${from.hostLabel} could not forward to ${to.hostLabel}: ${errorText(error)}. `
              + "Ensure the jump server permits TCP forwarding to this destination.",
            { cause: error },
          ),
        );
      };
      const timeout = setTimeout(() => {
        finishReject(new Error("forwarding request timed out"));
      }, timeoutMilliseconds);
      timeout.unref?.();
      try {
        client.forwardOut("127.0.0.1", 0, host, port, (error, channel) => {
          if (error) {
            finishReject(error);
            return;
          }
          if (settled || this.disposed || !this.connectionClients.has(client)) {
            try {
              channel?.close();
            } catch {}
            if (!settled) finishReject(new Error("jump connection closed"));
            return;
          }
          settled = true;
          clearTimeout(timeout);
          channel.on("error", () => {});
          this.tunnelChannels.add(channel);
          resolvePromise(channel);
        });
      } catch (error) {
        finishReject(error);
      }
    });
  }

  private async openConnection(): Promise<RawSsh2Client> {
    let resolved: ResolvedSsh2Connection;
    const wrappedResolverOptions: Ssh2ConfigResolverOptions = {
      ...this.resolverOptions,
      policyFor: this.resolverOptions.policyFor
        ? (endpoint) => {
            const pol = this.resolverOptions.policyFor!(endpoint);
            if (pol?.socks5) this._usedSocks5 = true;
            return pol;
          }
        : undefined,
    };
    try {
      resolved = await this.resolveConnection(this.options, wrappedResolverOptions);
    } catch (error) {
      if (error instanceof Error) throw error;
      throw new Ssh2ConnectionError(`Could not resolve ssh2 configuration: ${String(error)}`);
    }
    if (this.disposed) throw new Error("SSH client is closed");

    const jumps = [...(resolved.proxyJumps ?? [])];
    this.warningList = [
      ...jumps.flatMap((jump, index) =>
        jump.warnings.map((w) => `ProxyJump ${index + 1} (${jump.hostLabel}): ${w}`),
      ),
      ...resolved.warnings,
    ];
    this.resolvedMeta = {
      hostLabel: resolved.hostLabel,
      host: resolved.host,
      port: resolved.port,
      username: resolved.username,
    };
    this._resolvedIdentities = resolved.resolvedIdentities ?? [resolved.identity];
    this._configFingerprint = resolved.configFingerprint;
    this._usedSocks5 = Boolean((jumps[0] ?? resolved).socks5);

    const endpoints: ResolvedSsh2Endpoint[] = [...jumps, resolved];
    const clients: RawSsh2Client[] = [];
    let socket: ClientChannel | Duplex | undefined;
    try {
      for (let index = 0; index < endpoints.length; index++) {
        const endpoint = endpoints[index]!;
        let proxyHandle: ProxyCommandHandle | undefined;
        if (index === 0 && endpoint.socks5) {
          try {
            const socksSocket = await connectSocks5({
              proxy: endpoint.socks5,
              dstHost: endpoint.host,
              dstPort: endpoint.port,
              timeoutMs: Math.max(1_000, endpoint.config.readyTimeout ?? 10_000),
            });
            if (this.disposed) {
              socksSocket.destroy();
              throw new Error("SSH client is closed");
            }
            this.socksSockets.add(socksSocket);
            socket = socksSocket;
          } catch (error) {
            if (this.disposed) throw error;
            throw new Ssh2ConnectionError(
              `ssh2 connection to ${endpoint.hostLabel} failed: ${errorText(error)}`,
              { cause: error, noFallback: true },
            );
          }
        } else if (index === 0 && endpoint.proxyCommand) {
          try {
            proxyHandle = spawnProxyCommand(endpoint.proxyCommand, {
              platform: this.resolverOptions.platform,
              env: this.resolverOptions.env,
            });
          } catch (error) {
            throw new Ssh2ConnectionError(
              `ssh2 ProxyCommand failed to start for ${endpoint.hostLabel}: ${errorText(error)}`,
              { cause: error, noFallback: false },
            );
          }
          this.proxyHandles.add(proxyHandle);
          socket = proxyHandle.stream;
        }
        const client = await this.connectEndpoint(endpoint, socket, proxyHandle);
        clients.push(client);
        const next = endpoints[index + 1];
        if (next) socket = await this.openForward(client, endpoint, next);
      }
      if (this.disposed) throw new Error("SSH client is closed");
      if (clients.some((client) => !this.connectionClients.has(client))) {
        throw new Ssh2ConnectionError("SSH connection chain closed during setup");
      }
      const finalClient = clients.at(-1)!;
      this.connection = finalClient;
      return finalClient;
    } catch (error) {
      this.invalidateConnection();
      throw error;
    }
  }

  private ensureConnection(): Promise<RawSsh2Client> {
    if (this.disposed) return Promise.reject(new Error("SSH client is closed"));
    if (this.connection) return Promise.resolve(this.connection);
    if (this.connectPromise) return this.connectPromise;
    const pending = this.openConnection();
    this.connectPromise = pending;
    void pending
      .finally(() => {
        if (this.connectPromise === pending) this.connectPromise = undefined;
      })
      .catch(() => {});
    return pending;
  }

  private acquireChannel(signal?: AbortSignal, controlPriority = false): Promise<() => void> {
    if (this.disposed) return Promise.reject(new Error("SSH client is closed"));
    if (signal?.aborted) return Promise.reject(new Error("aborted"));
    if (controlPriority) {
      if (this.activeControlChannels < this.maxControlChannels) {
        this.activeControlChannels++;
        return Promise.resolve(this.makeControlRelease());
      }
      return new Promise((resolvePromise, reject) => {
        const waiter: ChannelWaiter = { resolve: resolvePromise, reject, signal };
        if (signal) {
          waiter.onAbort = () => {
            const index = this.controlChannelWaiters.indexOf(waiter);
            if (index >= 0) this.controlChannelWaiters.splice(index, 1);
            reject(new Error("aborted"));
          };
          signal.addEventListener("abort", waiter.onAbort, { once: true });
        }
        this.controlChannelWaiters.push(waiter);
      });
    }
    if (this.activeChannels < this.maxChannels) {
      this.activeChannels++;
      return Promise.resolve(this.makeRelease());
    }
    return new Promise((resolvePromise, reject) => {
      const waiter: ChannelWaiter = { resolve: resolvePromise, reject, signal };
      if (signal) {
        waiter.onAbort = () => {
          const index = this.channelWaiters.indexOf(waiter);
          if (index >= 0) this.channelWaiters.splice(index, 1);
          reject(new Error("aborted"));
        };
        signal.addEventListener("abort", waiter.onAbort, { once: true });
      }
      this.channelWaiters.push(waiter);
    });
  }

  private makeControlRelease(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      while (this.controlChannelWaiters.length > 0) {
        const waiter = this.controlChannelWaiters.shift()!;
        if (waiter.onAbort) waiter.signal?.removeEventListener("abort", waiter.onAbort);
        if (waiter.signal?.aborted) {
          waiter.reject(new Error("aborted"));
          continue;
        }
        waiter.resolve(this.makeControlRelease());
        return;
      }
      this.activeControlChannels--;
    };
  }

  private makeRelease(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      while (this.channelWaiters.length > 0) {
        const waiter = this.channelWaiters.shift()!;
        if (waiter.onAbort) waiter.signal?.removeEventListener("abort", waiter.onAbort);
        if (waiter.signal?.aborted) {
          waiter.reject(new Error("aborted"));
          continue;
        }
        waiter.resolve(this.makeRelease());
        return;
      }
      this.activeChannels--;
    };
  }

  async withSftp<T>(
    fn: (sftp: SFTPWrapper) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    try {
      return await this.withSftpOnce(fn, signal, true);
    } catch (error) {
      if (
        error instanceof PreFlightStaleConnectionError
        && !this.disposed
        && !signal?.aborted
      ) {
        this.transientWarnings.push(
          `Auto-reconnected after stale SSH connection closed before SFTP channel opened (${error.message})`,
        );
        this.preFlightRetrying = true;
        try {
          return await this.withSftpOnce(fn, signal, false);
        } catch (retryError) {
          if (!this.isConnected() && !this.disposed) {
            this.notifyDisconnect(
              retryError instanceof Error ? retryError : new Error(String(retryError)),
            );
          }
          throw retryError;
        } finally {
          this.preFlightRetrying = false;
        }
      }
      throw error;
    }
  }

  private async withSftpOnce<T>(
    fn: (sftp: SFTPWrapper) => Promise<T>,
    signal: AbortSignal | undefined,
    allowStaleRetry: boolean,
  ): Promise<T> {
    if (this.disposed) throw new Error("SSH client is closed");
    if (signal?.aborted) throw new Error("aborted");

    const release = await this.acquireChannel(signal);
    const hadExistingConnection = this.connection !== undefined;
    let connection: RawSsh2Client;
    try {
      connection = await this.ensureConnection();
    } catch (error) {
      release();
      throw error;
    }
    if (signal?.aborted) {
      release();
      throw new Error("aborted");
    }

    let sftp: SFTPWrapper;
    const trackPreFlight = allowStaleRetry && hadExistingConnection;
    if (trackPreFlight) this.pendingPreFlightOpens++;
    let preFlightDone = false;
    const finishPreFlight = () => {
      if (trackPreFlight && !preFlightDone) {
        preFlightDone = true;
        this.pendingPreFlightOpens = Math.max(0, this.pendingPreFlightOpens - 1);
      }
    };
    try {
      sftp = await new Promise<SFTPWrapper>((resolvePromise, reject) => {
        let settled = false;
        let openTimeout: ReturnType<typeof setTimeout> | undefined;
        const clearOpenTimer = () => {
          if (openTimeout) {
            clearTimeout(openTimeout);
            openTimeout = undefined;
          }
        };
        const onAbort = () => {
          if (settled) return;
          settled = true;
          clearOpenTimer();
          connection.removeListener("close", onClose);
          finishPreFlight();
          reject(new Error("aborted"));
        };
        const onClose = () => {
          if (settled) return;
          settled = true;
          clearOpenTimer();
          signal?.removeEventListener("abort", onAbort);
          if (allowStaleRetry && hadExistingConnection) {
            this.invalidateConnection(connection);
            finishPreFlight();
            reject(new PreFlightStaleConnectionError("connection closed before SFTP session opened"));
            return;
          }
          finishPreFlight();
          reject(new Ssh2ConnectionError("ssh2 connection closed before SFTP session opened"));
        };
        openTimeout = setTimeout(() => {
          if (settled) return;
          settled = true;
          connection.removeListener("close", onClose);
          signal?.removeEventListener("abort", onAbort);
          if (allowStaleRetry && hadExistingConnection && this.channels.size === 0) {
            this.invalidateConnection(connection);
            finishPreFlight();
            reject(new PreFlightStaleConnectionError("SFTP session startup timed out after 20s"));
            return;
          }
          finishPreFlight();
          reject(new Ssh2ConnectionError("SFTP session startup timed out after 20s"));
        }, 20_000);
        openTimeout.unref?.();
        connection.once("close", onClose);
        signal?.addEventListener("abort", onAbort, { once: true });
        try {
          connection.sftp((err, wrapper) => {
            clearOpenTimer();
            connection.removeListener("close", onClose);
            signal?.removeEventListener("abort", onAbort);
            if (settled) {
              finishPreFlight();
              try {
                wrapper?.on("error", () => {});
                wrapper?.end();
              } catch {}
              return;
            }
            settled = true;
            if (err || !wrapper) {
              const errMsg = err ? err.message : "no SFTP wrapper";
              const isPreFlightStaleErr =
                allowStaleRetry
                && hadExistingConnection
                && this.channels.size === 0
                && !/unable to start subsystem|received exit code|unexpected sftp session termination|received signal/i.test(
                  errMsg,
                )
                && /not connected|closed|socket|channel open failure|channel is not open|no response from server/i.test(
                  errMsg,
                );
              if (isPreFlightStaleErr) {
                this.invalidateConnection(connection);
                finishPreFlight();
                reject(new PreFlightStaleConnectionError(errMsg, { cause: err }));
                return;
              }
              finishPreFlight();
              reject(
                new SftpUnavailableError(
                  `SFTP subsystem unavailable: ${errMsg}`,
                  { cause: err },
                ),
              );
              return;
            }
            finishPreFlight();
            // Prevent unhandled EventEmitter 'error' crashes if remote SFTP emits protocol error.
            wrapper.on("error", () => {});
            resolvePromise(wrapper);
          });
        } catch (err) {
          clearOpenTimer();
          connection.removeListener("close", onClose);
          signal?.removeEventListener("abort", onAbort);
          settled = true;
          const msg = errorText(err);
          if (allowStaleRetry && hadExistingConnection && this.channels.size === 0 && /not connected|closed/i.test(msg)) {
            this.invalidateConnection(connection);
            finishPreFlight();
            reject(new PreFlightStaleConnectionError(msg, { cause: err }));
            return;
          }
          finishPreFlight();
          reject(new SftpUnavailableError(`SFTP failed to start: ${msg}`, { cause: err }));
        }
      });
    } catch (error) {
      finishPreFlight();
      release();
      throw error;
    }

    try {
      return await fn(sftp);
    } finally {
      try {
        sftp.end();
      } catch {}
      release();
    }
  }

  async run(command: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    try {
      return await this.runOnce(command, options, true);
    } catch (error) {
      if (
        error instanceof PreFlightStaleConnectionError
        && !this.disposed
        && !options.signal?.aborted
      ) {
        this.transientWarnings.push(
          `Auto-reconnected after stale SSH connection closed before command dispatch (${error.message})`,
        );
        this.preFlightRetrying = true;
        try {
          return await this.runOnce(command, options, false);
        } catch (retryError) {
          if (!this.isConnected() && !this.disposed) {
            this.notifyDisconnect(
              retryError instanceof Error ? retryError : new Error(String(retryError)),
            );
          }
          throw retryError;
        } finally {
          this.preFlightRetrying = false;
        }
      }
      throw error;
    }
  }

  private async runOnce(
    command: string,
    options: SshRunOptions,
    allowStaleRetry: boolean,
  ): Promise<SshRunResult> {
    if (this.disposed) throw new Error("SSH client is closed");
    if (options.signal?.aborted) throw new Error("aborted");
    if (
      options.timeoutSeconds !== undefined
      && (!Number.isFinite(options.timeoutSeconds) || options.timeoutSeconds <= 0)
    ) {
      throw new Error("SSH timeout must be a positive number of seconds");
    }

    const completionFilter = options.completion
      ? new SshCompletionFrameFilter(options.completion)
      : undefined;
    const maxOutputBytes = options.maxOutputBytes;

    const useControlSlot = options.controlPriority === true;
    let release: () => void;
    if (options.timeoutSeconds !== undefined) {
      const queueAc = new AbortController();
      let queueTimedOut = false;
      const onOuterAbort = () => queueAc.abort();
      options.signal?.addEventListener("abort", onOuterAbort, { once: true });
      const queueTimer = setTimeout(() => {
        queueTimedOut = true;
        queueAc.abort();
      }, options.timeoutSeconds * 1_000);
      queueTimer.unref?.();
      try {
        release = await this.acquireChannel(queueAc.signal, useControlSlot);
      } catch (error) {
        if (queueTimedOut && !options.signal?.aborted) {
          throw new Error(`timeout:${options.timeoutSeconds}`);
        }
        throw error;
      } finally {
        clearTimeout(queueTimer);
        options.signal?.removeEventListener("abort", onOuterAbort);
      }
    } else {
      release = await this.acquireChannel(options.signal, useControlSlot);
    }
    const hadExistingConnection = this.connection !== undefined;
    let connection: RawSsh2Client;
    try {
      connection = await this.ensureConnection();
    } catch (error) {
      release();
      throw error;
    }
    if (options.signal?.aborted) {
      release();
      throw new Error("aborted");
    }

    const trackPreFlight = allowStaleRetry && hadExistingConnection;
    let preFlightDone = false;
    const finishPreFlight = () => {
      if (trackPreFlight && !preFlightDone) {
        preFlightDone = true;
        this.pendingPreFlightOpens = Math.max(0, this.pendingPreFlightOpens - 1);
      }
    };
    if (trackPreFlight) this.pendingPreFlightOpens++;

    return new Promise<SshRunResult>((resolvePromise, reject) => {
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let stdoutTruncated = false;
      let stderrTruncated = false;
      let stream: ClientChannel | undefined;
      let inFlight = false;
      let exitCode: number | null = null;
      let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
      let forceCloseHandle: ReturnType<typeof setTimeout> | undefined;
      let completionHandle: ReturnType<typeof setTimeout> | undefined;
      let channelOpenHandle: ReturnType<typeof setTimeout> | undefined;
      let channelOpenStartedAt = 0;
      let timedOut = false;
      let settled = false;
      let terminationRequested = false;
      let terminationApplied = false;
      let completionMatched = false;
      let completionExitCode: number | null = null;

      const emitStdout = (data: Buffer): void => {
        if (settled || data.length === 0) return;
        if (options.captureOutput !== false) {
          if (maxOutputBytes !== undefined) {
            const remaining = maxOutputBytes - stdoutBytes;
            if (remaining > 0) {
              const slice = data.length > remaining ? data.subarray(0, remaining) : data;
              stdout.push(slice);
              stdoutBytes += slice.length;
              if (data.length > remaining) stdoutTruncated = true;
            } else {
              stdoutTruncated = true;
            }
          } else {
            stdout.push(data);
            stdoutBytes += data.length;
          }
        }
        options.onStdout?.(data);
      };

      const emitStderr = (data: Buffer): void => {
        if (settled || data.length === 0) return;
        if (options.captureOutput !== false) {
          if (maxOutputBytes !== undefined) {
            const remaining = maxOutputBytes - stderrBytes;
            if (remaining > 0) {
              const slice = data.length > remaining ? data.subarray(0, remaining) : data;
              stderr.push(slice);
              stderrBytes += slice.length;
              if (data.length > remaining) stderrTruncated = true;
            } else {
              stderrTruncated = true;
            }
          } else {
            stderr.push(data);
            stderrBytes += data.length;
          }
        }
        options.onStderr?.(data);
      };

      const processStderr = (data: Buffer): void => {
        if (!completionFilter) {
          emitStderr(data);
          return;
        }
        const filtered = completionFilter.push(data);
        emitStderr(filtered.data);
        if (filtered.completion) {
          requestCompletion(filtered.completion.exitCode);
        }
      };

      const flushCompletion = (discardPartialFrame = false): void => {
        if (completionFilter) {
          emitStderr(completionFilter.flush(discardPartialFrame));
        }
      };

      const cleanup = () => {
        finishPreFlight();
        if (timeoutHandle) clearTimeout(timeoutHandle);
        if (forceCloseHandle) clearTimeout(forceCloseHandle);
        if (completionHandle) clearTimeout(completionHandle);
        if (channelOpenHandle) clearTimeout(channelOpenHandle);
        options.signal?.removeEventListener("abort", onAbort);
        connection.removeListener("close", onConnectionClose);
        if (stream) this.channels.delete(stream);
        release();
      };

      const finishReject = (error: Error) => {
        if (settled) return;
        settled = true;
        flushCompletion(true);
        try {
          stream?.close();
        } catch {}
        cleanup();
        reject(error);
      };

      const finishResolve = (resolvedExitCode: number | null) => {
        if (settled) return;
        flushCompletion();
        settled = true;
        cleanup();
        if (options.signal?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        if (timedOut) {
          reject(new Error(`timeout:${options.timeoutSeconds}`));
          return;
        }
        resolvePromise({
          stdout: Buffer.concat(stdout),
          stderr: Buffer.concat(stderr),
          exitCode: resolvedExitCode,
          stdoutTruncated,
          stderrTruncated,
        });
      };

      function requestCompletion(remoteExitCode: number | null): void {
        if (settled || completionMatched || !options.completion) return;
        completionMatched = true;
        completionExitCode = remoteExitCode;
        completionHandle = setTimeout(() => {
          if (settled || options.signal?.aborted || timedOut) return;
          try {
            stream?.close();
          } catch {}
          try {
            stream?.destroy();
          } catch {}
          finishResolve(completionExitCode ?? exitCode);
        }, options.completion.graceMs);
        completionHandle.unref?.();
      }

      const cancellationError = (): Error =>
        options.signal?.aborted
          ? new Error("aborted")
          : timedOut
            ? new Error(`timeout:${options.timeoutSeconds}`)
            : new Error("SSH command cancellation did not close the channel");

      const forceTermination = () => {
        if (settled) return;
        const hadOpenChannel = stream !== undefined;
        try {
          stream?.signal("KILL");
        } catch {}
        try {
          stream?.close();
        } catch {}
        try {
          stream?.destroy();
        } catch {}
        finishReject(cancellationError());
        // Never tear down a healthy multiplexed SSH connection when closing an already-opened
        // channel (e.g. Win32-OpenSSH ignores SSH channel signals, so destroying `connection`
        // would kill sibling in-flight commands with TRANSPORT_LOST_IN_FLIGHT). However, if
        // `SSH_MSG_CHANNEL_OPEN` / `exec` was sent >=1s ago and received zero wire reply at all
        // (`!hadOpenChannel`), the socket itself is blackholed/wedged and must be evicted.
        const channelOpenUnresponsive =
          !hadOpenChannel
          && (this.channels.size === 0
            || (channelOpenStartedAt > 0 && Date.now() - channelOpenStartedAt >= 1_000));
        if (channelOpenUnresponsive) {
          this.invalidateConnection(connection);
        }
      };

      const applyTermination = () => {
        if (!stream || terminationApplied) return;
        terminationApplied = true;
        try {
          stream.signal("TERM");
        } catch {}
      };

      const requestTermination = () => {
        if (!terminationRequested) {
          terminationRequested = true;
          forceCloseHandle = setTimeout(forceTermination, this.terminationGraceMs);
          forceCloseHandle.unref?.();
        }
        applyTermination();
      };

      const onAbort = () => requestTermination();
      const onConnectionClose = () => {
        if (terminationRequested) {
          finishReject(cancellationError());
          return;
        }
        if (inFlight) {
          finishReject(
            new InFlightTransportError(
              "SSH connection dropped while an operation was already in flight; inspect remote state before retrying.",
            ),
          );
          return;
        }
        if (allowStaleRetry && hadExistingConnection) {
          this.preFlightRetrying = true;
          this.invalidateConnection(connection);
          finishReject(
            new PreFlightStaleConnectionError("connection closed before command channel opened"),
          );
          return;
        }
        finishReject(new Ssh2ConnectionError("ssh2 connection closed before command started"));
      };

      connection.once("close", onConnectionClose);
      if (options.timeoutSeconds !== undefined) {
        timeoutHandle = setTimeout(() => {
          timedOut = true;
          requestTermination();
        }, options.timeoutSeconds * 1_000);
        timeoutHandle.unref?.();
      }
      options.signal?.addEventListener("abort", onAbort, { once: true });

      try {
        options.onDispatched?.();
        channelOpenStartedAt = Date.now();
        channelOpenHandle = setTimeout(() => {
          if (settled || stream !== undefined) return;
          if (allowStaleRetry && hadExistingConnection && this.channels.size === 0) {
            this.preFlightRetrying = true;
            this.invalidateConnection(connection);
            finishReject(
              new PreFlightStaleConnectionError("SSH command channel open timed out after 20s"),
            );
            return;
          }
          this.invalidateConnection(connection);
          finishReject(new Ssh2ConnectionError("SSH command channel open timed out after 20s"));
        }, 20_000);
        channelOpenHandle.unref?.();

        connection.exec(command, (error, channel) => {
          if (channelOpenHandle) {
            clearTimeout(channelOpenHandle);
            channelOpenHandle = undefined;
          }
          finishPreFlight();
          if (error) {
            // Never invalidate a connection carrying active sibling channels; a single channel-open
            // rejection when other channels are alive is a session-limit rejection, not a dead socket.
            if (
              allowStaleRetry
              && hadExistingConnection
              && this.channels.size === 0
              && !terminationRequested
              && !options.signal?.aborted
              && !timedOut
            ) {
              this.preFlightRetrying = true;
              this.invalidateConnection(connection);
              finishReject(new PreFlightStaleConnectionError(error.message, { cause: error }));
              return;
            }
            finishReject(
              new Ssh2ConnectionError(`Could not open an ssh2 command channel: ${error.message}`, {
                cause: error,
              }),
            );
            return;
          }
          if (settled) {
            channel.on("error", () => {});
            try {
              channel.close();
            } catch {}
            try {
              channel.destroy();
            } catch {}
            return;
          }
          stream = channel;
          inFlight = true;
          this.channels.add(channel);

          channel.on("data", (chunk: Buffer | string) => {
            const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            emitStdout(data);
          });
          channel.stderr.on("data", (chunk: Buffer | string) => {
            const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            processStderr(data);
          });
          channel.on("exit", (code: number | null) => {
            exitCode = typeof code === "number" ? code : null;
          });
          channel.once("error", (streamError: Error) => finishReject(streamError));
          channel.once("close", () => {
            finishResolve(completionMatched ? completionExitCode ?? exitCode : exitCode);
          });
          channel.on("error", () => {});
          channel.end(options.input);
          if (options.signal?.aborted || timedOut || terminationRequested) {
            requestTermination();
          }
        });
      } catch (error) {
        finishPreFlight();
        const msg = errorText(error);
        if (
          allowStaleRetry
          && hadExistingConnection
          && this.channels.size === 0
          && !terminationRequested
          && !options.signal?.aborted
          && !timedOut
          && /not connected|closed|socket/i.test(msg)
        ) {
          this.preFlightRetrying = true;
          this.invalidateConnection(connection);
          finishReject(new PreFlightStaleConnectionError(msg, { cause: error }));
          return;
        }
        finishReject(
          new Ssh2ConnectionError(`Could not execute an ssh2 command: ${msg}`, {
            cause: error,
          }),
        );
      }
    });
  }

  async runChecked(command: string, options?: SshRunOptions): Promise<SshRunResult> {
    const result = await this.run(command, options);
    if (result.exitCode === 0) return result;
    const detail = boundedErrorText(result.stderr);
    throw new Error(
      `SSH command failed (${result.exitCode ?? "signal"})${detail ? `: ${detail}` : ""}`,
    );
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    this.disconnectListeners.clear();
    for (const waiter of this.channelWaiters.splice(0)) {
      if (waiter.onAbort) waiter.signal?.removeEventListener("abort", waiter.onAbort);
      waiter.reject(new Error("SSH client is closed"));
    }
    for (const waiter of this.controlChannelWaiters.splice(0)) {
      if (waiter.onAbort) waiter.signal?.removeEventListener("abort", waiter.onAbort);
      waiter.reject(new Error("SSH client is closed"));
    }
    for (const channel of this.channels) {
      try {
        channel.close();
      } catch {}
    }
    this.channels.clear();

    const clients = [...new Set([...this.connectionClients, ...this.connectingClients])];
    this.connection = undefined;
    this.connectionClients.clear();
    this.connectingClients.clear();
    for (const channel of this.tunnelChannels) {
      try {
        channel.close();
      } catch {}
    }
    this.tunnelChannels.clear();
    const proxiesToClose = [...this.proxyHandles];
    this.proxyHandles.clear();
    const socksToClose = [...this.socksSockets];
    this.socksSockets.clear();
    if (clients.length === 0) {
      for (const proxy of proxiesToClose) {
        try {
          proxy.close();
        } catch {}
      }
      for (const sock of socksToClose) {
        try {
          sock.destroy();
        } catch {}
      }
      return;
    }

    await new Promise<void>((resolvePromise) => {
      const pending = new Set(clients);
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        for (const proxy of proxiesToClose) {
          try {
            proxy.close();
          } catch {}
        }
        for (const sock of socksToClose) {
          try {
            sock.destroy();
          } catch {}
        }
        resolvePromise();
      };
      const timeout = setTimeout(() => {
        for (const client of pending) {
          try {
            client.destroy();
          } catch {}
        }
        finish();
      }, 1_000);
      timeout.unref?.();
      for (const client of clients) {
        client.once("close", () => {
          pending.delete(client);
          if (pending.size === 0) finish();
        });
      }
      for (const client of [...clients].reverse()) {
        try {
          client.end();
        } catch {
          pending.delete(client);
        }
      }
      if (pending.size === 0) finish();
    });
  }
}
