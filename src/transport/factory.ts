import type { SFTPWrapper } from "ssh2";
import type { EndpointIdentity, TransportPreference } from "../config/hosts-policy.js";
import type { Ssh2ConfigResolverOptions } from "../config/ssh-config.js";
import { OpenSshClient } from "./openssh-client.js";
import { Ssh2Client, type Ssh2ClientDependencies } from "./ssh2-client.js";
import {
  SftpUnavailableError,
  Ssh2CompatibilityError,
  Ssh2ConnectionError,
  type SshClientOptions,
  type SshDisconnectListener,
  type SshRemoteClient,
  type SshRunOptions,
  type SshRunResult,
  type TransportKind,
} from "./types.js";

export interface TransportFactoryOptions {
  platform?: NodeJS.Platform;
  preference?: TransportPreference;
  resolverOptions?: Ssh2ConfigResolverOptions;
  ssh2Dependencies?: Ssh2ClientDependencies;
  createOpenSsh?: (options: SshClientOptions) => SshRemoteClient;
  createSsh2?: (options: SshClientOptions) => SshRemoteClient;
}

function boundedReason(error: unknown): string {
  const msg = error instanceof Error ? error.message : String(error);
  const compact = msg.replace(/\s+/g, " ").trim();
  return compact.length <= 400 ? compact : `${compact.slice(0, 400)}…`;
}

function shouldFallbackFromSsh2(error: unknown): boolean {
  if (error instanceof Ssh2CompatibilityError) {
    // Do NOT weaken security by falling back on unknown/revoked host keys.
    const blockedReasons = new Set(["unknown host key", "revoked host key", "ProxyJump cycle"]);
    if (error.unsupported.some((u) => blockedReasons.has(u))) {
      return false;
    }
    return true;
  }
  if (error instanceof Ssh2ConnectionError) {
    // Only fall back on setup/compatibility issues, not explicit auth/hostkey rejection
    // or transient direct/ProxyCommand network dial failures.
    if (error.isAuthFailure || error.noFallback) return false;
    if (/host key|@revoked|known_hosts/i.test(error.message)) return false;
    return true;
  }
  return false;
}

/**
 * Auto transport wrapper: starts with ssh2 (persistent connection, native ProxyCommand + SFTP),
 * and transparently falls back to OpenSSH CLI if ssh2 reports an unsupported OpenSSH
 * directive (CertificateFile, ProxyUseFdpass, PKCS11Provider, etc.) before establishing a session.
 */
class AutoFallbackSshClient implements SshRemoteClient {
  private delegate: SshRemoteClient;
  private readonly fallbackFactory: () => SshRemoteClient;
  private established = false;
  private fallbackPromise?: Promise<void>;
  private reason?: string;
  private disposed = false;

  constructor(primary: SshRemoteClient, fallbackFactory: () => SshRemoteClient) {
    this.delegate = primary;
    this.fallbackFactory = fallbackFactory;
  }

  get options(): Readonly<SshClientOptions> {
    return this.delegate.options;
  }

  get transport(): TransportKind {
    return this.delegate.transport;
  }

  get reusesConnection(): boolean {
    return this.delegate.reusesConnection;
  }

  get fallbackReason(): string | undefined {
    return this.reason;
  }

  get compatibilityWarnings(): readonly string[] | undefined {
    return this.delegate.compatibilityWarnings;
  }

  get configFingerprint(): string | undefined {
    return this.delegate.configFingerprint;
  }

  get resolvedHost(): string | undefined {
    return this.delegate.resolvedHost;
  }

  get resolvedIdentities(): readonly EndpointIdentity[] | undefined {
    return this.delegate.resolvedIdentities;
  }

  private isSocks5Mandated(selected: SshRemoteClient): boolean {
    if (selected.options.socks5) return true;
    return selected instanceof Ssh2Client && selected.usedSocks5;
  }

  isConnected(): boolean {
    return !this.disposed && this.delegate.isConnected();
  }

  private async switchToFallback(error: unknown): Promise<void> {
    if (this.fallbackPromise) return this.fallbackPromise;
    const prev = this.delegate;
    this.reason = boundedReason(error);
    const pending = (async () => {
      await prev.dispose();
      if (this.disposed) throw new Error("SSH client is closed");
      if (this.delegate === prev) {
        this.delegate = this.fallbackFactory();
      }
    })();
    this.fallbackPromise = pending;
    try {
      await pending;
    } finally {
      if (this.fallbackPromise === pending) this.fallbackPromise = undefined;
    }
  }

  async connect(): Promise<void> {
    if (this.disposed) throw new Error("SSH client is closed");
    const selected = this.delegate;
    try {
      await selected.connect();
      this.established = true;
    } catch (error) {
      if (this.established || !shouldFallbackFromSsh2(error) || this.isSocks5Mandated(selected)) {
        throw error;
      }
      await this.switchToFallback(error);
      try {
        await this.delegate.connect();
        this.established = true;
      } catch (fallbackError) {
        throw new Error(
          `ssh2 unavailable (${this.reason}); OpenSSH fallback failed: ${boundedReason(fallbackError)}`,
          { cause: fallbackError },
        );
      }
    }
  }

  async run(command: string, options?: SshRunOptions): Promise<SshRunResult> {
    if (this.disposed) throw new Error("SSH client is closed");
    const selected = this.delegate;
    try {
      const result = await selected.run(command, options);
      this.established = true;
      return result;
    } catch (error) {
      if (selected !== this.delegate && this.reason) {
        await this.fallbackPromise?.catch(() => {});
        return this.delegate.run(command, options);
      }
      if (this.established || !shouldFallbackFromSsh2(error) || this.isSocks5Mandated(selected)) {
        throw error;
      }
      await this.switchToFallback(error);
      try {
        const result = await this.delegate.run(command, options);
        this.established = true;
        return result;
      } catch (fallbackError) {
        throw new Error(
          `ssh2 unavailable (${this.reason}); OpenSSH fallback failed: ${boundedReason(fallbackError)}`,
          { cause: fallbackError },
        );
      }
    }
  }

  async runChecked(command: string, options?: SshRunOptions): Promise<SshRunResult> {
    const result = await this.run(command, options);
    if (result.exitCode === 0) return result;
    const detail = result.stderr.toString("utf8").trim().slice(0, 4_000);
    throw new Error(
      `SSH command failed (${result.exitCode ?? "signal"})${detail ? `: ${detail}` : ""}`,
    );
  }

  async withSftp<T>(
    fn: (sftp: SFTPWrapper) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    if (!this.delegate.withSftp) {
      throw new SftpUnavailableError("Active transport does not support native SFTP");
    }
    return this.delegate.withSftp(fn, signal);
  }

  onDisconnect(listener: SshDisconnectListener): () => void {
    return this.delegate.onDisconnect?.(listener) ?? (() => {});
  }

  drainTransientWarnings(): string[] {
    return this.delegate.drainTransientWarnings?.() ?? [];
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    await this.fallbackPromise?.catch(() => {});
    await this.delegate.dispose();
  }
}

export function createSshTransport(
  options: SshClientOptions,
  factoryOptions: TransportFactoryOptions = {},
): SshRemoteClient {
  const platform = factoryOptions.platform ?? process.platform;
  const preference = factoryOptions.preference ?? "auto";

  const makeSsh2 = factoryOptions.createSsh2
    ?? ((opts: SshClientOptions) =>
      new Ssh2Client(opts, {
        ...factoryOptions.ssh2Dependencies,
        resolverOptions: factoryOptions.resolverOptions ?? factoryOptions.ssh2Dependencies?.resolverOptions,
      }));

  const makeOpenSsh = factoryOptions.createOpenSsh
    ?? ((opts: SshClientOptions) =>
      new OpenSshClient({
        ...opts,
        multiplex: platform !== "win32",
      }));

  if (preference === "ssh2") {
    return makeSsh2(options);
  }

  if (preference === "openssh") {
    if (options.socks5) {
      throw new Error(
        "SOCKS5 host policy ('socks5') requires transport 'ssh2' or 'auto' (OpenSSH CLI transport does not support policy-level socks5; configure ProxyCommand in ~/.ssh/config instead)",
      );
    }
    return makeOpenSsh(options);
  }

  // `auto`: Prefer ssh2 (gives native persistent connection, ProxyCommand tunneling, SFTP,
  // and password/passphrase auth on Windows, Linux, and macOS), falling back to OpenSSH CLI
  // automatically when CertificateFile, ProxyUseFdpass, PKCS11Provider, or other OpenSSH-only
  // features are used.
  const primary = makeSsh2(options);
  return new AutoFallbackSshClient(primary, () => makeOpenSsh(options));
}
