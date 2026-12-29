import type { SFTPWrapper } from "ssh2";
import type { EndpointIdentity, TransportPreference } from "../config/hosts-policy.js";

export type TransportKind = Exclude<TransportPreference, "auto">;

export interface SshRunCompletion {
  /** Random, operation-scoped frame prefix written after the remote command finishes. */
  startMarker: Buffer;
  /** Frame terminator following a decimal exit code or `?` when it is unknown. */
  endMarker: Buffer;
  /** Brief drain period before a lingering transport channel is finalized locally. */
  graceMs: number;
}

export interface SshClientOptions {
  /** Destination passed to OpenSSH (`host` or `user@host`, without `:port`). */
  target: string;
  /** Original alias / raw target supplied by caller (for policy & secret lookup). */
  alias?: string;
  /** Explicit destination port (overrides ssh_config Port). */
  port?: number;
  /** Alternate local OpenSSH config file (`-F`). */
  configFile?: string;
  /** Override `ssh` / `ssh.exe` executable path. */
  executable?: string;
  /** Connection timeout in seconds (1-600). */
  connectTimeoutSeconds?: number;
  /** Optional known_hosts file override (primarily for tests / host policy). */
  knownHostsFile?: string;
  /** Optional SOCKS5 proxy for the outermost SSH connection (e.g. "127.0.0.1:10808" or "socks5://..."). */
  socks5?: string;
  /** OpenSSH multiplexing flag (true on POSIX, false on Win32). */
  multiplex?: boolean;
  /** Managed ControlMaster socket path on POSIX. */
  controlPath?: string;
  /** Internal: password passed via SSHPASS env for POSIX OpenSSH `sshpass -e`. */
  sshpassPassword?: string;
}

export interface SshRunOptions {
  input?: string | Buffer;
  signal?: AbortSignal;
  timeoutSeconds?: number;
  captureOutput?: boolean;
  maxOutputBytes?: number;
  onStdout?: (data: Buffer) => void;
  onStderr?: (data: Buffer) => void;
  completion?: SshRunCompletion;
  /**
   * Internal: use dedicated control-channel slots so short-lived remote process-tree/group
   * cleanup commands never deadlock behind a full pool of user channels.
   */
  controlPriority?: boolean;
  /**
   * Internal: invoked immediately when the transport dispatches the command onto the wire/child
   * (after channel-slot wait and any pre-staging complete).
   */
  onDispatched?: () => void;
}

export interface SshRunResult {
  stdout: Buffer;
  stderr: Buffer;
  exitCode: number | null;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
}

export interface SshExecutor {
  run(command: string, options?: SshRunOptions): Promise<SshRunResult>;
  runChecked(command: string, options?: SshRunOptions): Promise<SshRunResult>;
}

export type SshDisconnectListener = (error: Error) => void;

export interface SshRemoteClient extends SshExecutor {
  readonly options: Readonly<SshClientOptions>;
  readonly transport: TransportKind;
  readonly reusesConnection: boolean;
  readonly fallbackReason?: string;
  readonly compatibilityWarnings?: readonly string[];
  /** Effective connection/config fingerprint when established (used for zero-restart config change detection). */
  readonly configFingerprint?: string;
  /** Resolved endpoint hostname/IP once connected (used for dynamic denyHosts re-validation). */
  readonly resolvedHost?: string;
  /** All resolved hop identities (ProxyJump chain + final target) for policy & credential tracking. */
  readonly resolvedIdentities?: readonly EndpointIdentity[];
  /** True while a persistent transport is known-alive. */
  isConnected(): boolean;
  /** Explicitly establish the underlying connection/handshake if persistent. */
  connect(): Promise<void>;
  /**
   * Run a callback with a managed SFTP session over the persistent ssh2 transport.
   * Returns undefined if this transport does not support native SFTP (e.g. OpenSSH CLI)
   * or throws SftpUnavailableError if the remote server rejects the sftp subsystem.
   */
  withSftp?<T>(fn: (sftp: SFTPWrapper) => Promise<T>, signal?: AbortSignal): Promise<T>;
  onDisconnect?(listener: SshDisconnectListener): () => void;
  /** Drain non-fatal runtime warnings (e.g. automatic pre-flight stale reconnects) for audit logging. */
  drainTransientWarnings?(): string[];
  dispose(): Promise<void>;
}

/**
 * Thrown when a connection breaks AFTER an operation was already transmitted.
 * Callers MUST NOT blindly retry non-idempotent operations on this error.
 */
export class InFlightTransportError extends Error {
  readonly code = "TRANSPORT_LOST_IN_FLIGHT";

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "InFlightTransportError";
  }
}

export class SftpUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "SftpUnavailableError";
  }
}

export class Ssh2CompatibilityError extends Error {
  readonly unsupported: readonly string[];

  constructor(message: string, unsupported: readonly string[] = []) {
    super(message);
    this.name = "Ssh2CompatibilityError";
    this.unsupported = unsupported;
  }
}

export class Ssh2ConnectionError extends Error {
  readonly isAuthFailure: boolean;
  readonly noFallback: boolean;

  constructor(
    message: string,
    options?: ErrorOptions & { isAuthFailure?: boolean; noFallback?: boolean },
  ) {
    super(message, options);
    this.name = "Ssh2ConnectionError";
    this.isAuthFailure = options?.isAuthFailure === true;
    this.noFallback = options?.noFallback === true;
  }
}
