import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { lstat, mkdir, readdir, readFile, rename, unlink } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, win32 } from "node:path";
import type { SFTPWrapper, Stats } from "ssh2";
import { expandLocalPath, resolveExplicitRemotePath } from "../config/target.js";
import type { ConnectionPool, PooledConnection } from "../transport/pool.js";
import { InFlightTransportError, SftpUnavailableError } from "../transport/types.js";

const DEFAULT_STALL_TIMEOUT_MS = 60_000;
const SFTP_RPC_TIMEOUT_MS = 30_000;
const SFTP_FAST_CONCURRENCY = 32;
const SFTP_FAST_CHUNK_SIZE = 32_768;
const PROGRESS_THROTTLE_MS = 250;

export interface TransferProgress {
  transferredBytes: number;
  totalBytes?: number;
  filesCompleted?: number;
  totalFiles?: number;
}

export interface UploadInput {
  localPath: string;
  remotePath: string;
  recursive?: boolean;
  overwrite?: boolean;
  exclude?: string[];
  verifyChecksum?: boolean;
  preservePermissions?: boolean;
  /** Abort transfer if 0 bytes of progress occur for this many ms (default: 60000). */
  stallTimeoutMs?: number;
  onProgress?: (progress: TransferProgress) => void;
}

export interface DownloadInput {
  remotePath: string;
  localPath: string;
  recursive?: boolean;
  overwrite?: boolean;
  exclude?: string[];
  verifyChecksum?: boolean;
  /** Abort transfer if 0 bytes of progress occur for this many ms (default: 60000). */
  stallTimeoutMs?: number;
  onProgress?: (progress: TransferProgress) => void;
}

export interface TransferResult {
  direction: "upload" | "download";
  localPath: string;
  remotePath: string;
  transport: "sftp" | "pipe";
  filesTransferred: number;
  bytesTransferred: number;
  durationMs: number;
  sha256?: string;
  checksumVerified?: boolean;
  warnings: string[];
}

function assertNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new Error("aborted");
  }
}

function globToRegex(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, "/").replace(/^\/+/, "");
  let re = "^";
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i]!;
    if (ch === "*" && norm[i + 1] === "*") {
      re += ".*";
      i++;
      if (norm[i + 1] === "/") i++;
    } else if (ch === "*") {
      re += "[^/]*";
    } else if (ch === "?") {
      re += "[^/]";
    } else if (".+^${}()|[]\\".includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  re += "$";
  return new RegExp(re);
}

export function matchesExcludePatterns(
  relPath: string,
  excludes: readonly string[] | undefined,
): boolean {
  if (!excludes || excludes.length === 0) return false;
  const norm = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const segments = norm.split("/").filter(Boolean);
  for (const raw of excludes) {
    const pattern = raw.trim();
    if (!pattern) continue;
    if (!pattern.includes("/") && !pattern.includes("*") && !pattern.includes("?")) {
      if (segments.includes(pattern)) return true;
      continue;
    }
    const regex = globToRegex(pattern);
    if (regex.test(norm) || segments.some((seg) => regex.test(seg))) {
      return true;
    }
  }
  return false;
}

/**
 * Resolve a relative transfer entry against a local root directory and reject
 * any attempt to escape the root directory (path traversal / zip-slip defense).
 */
export function assertSafeLocalDestination(rootDir: string, relPosixPath: string): string {
  if (!relPosixPath || relPosixPath.includes("\0")) {
    throw new Error(`Invalid relative transfer path: ${JSON.stringify(relPosixPath)}`);
  }
  const normalized = relPosixPath.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[A-Za-z]:/.test(normalized)) {
    throw new Error(`Absolute path blocked during transfer: ${JSON.stringify(relPosixPath)}`);
  }
  const segments = normalized.split("/").filter(Boolean);
  if (segments.length === 0 || segments.some((s) => s === "." || s === "..")) {
    throw new Error(`Path traversal segment blocked during transfer: ${JSON.stringify(relPosixPath)}`);
  }
  const absRoot = resolve(rootDir);
  const absDest = resolve(absRoot, ...segments);
  const rel = relative(absRoot, absDest);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`Destination escapes local root directory: ${JSON.stringify(relPosixPath)}`);
  }
  return absDest;
}

export function joinRemotePath(platform: "unix" | "windows", base: string, relPosix: string): string {
  const segments = relPosix.replace(/\\/g, "/").split("/").filter(Boolean);
  if (segments.some((s) => s === "." || s === "..")) {
    throw new Error(`Unsafe remote relative path: ${JSON.stringify(relPosix)}`);
  }
  return platform === "windows"
    ? win32.join(base, ...segments)
    : posix.join(base, ...segments);
}

/** Convert a remote native path into SFTP path syntax (Windows OpenSSH SFTP accepts `/C:/...`). */
export function toSftpPath(platform: "unix" | "windows", nativePath: string): string {
  if (platform === "unix") return nativePath;
  const slash = nativePath.replace(/\\/g, "/");
  if (/^[A-Za-z]:\//.test(slash)) return `/${slash}`;
  return slash;
}

export function sftpParentPath(platform: "unix" | "windows", nativePath: string): string {
  return platform === "windows" ? win32.dirname(nativePath) : posix.dirname(nativePath);
}

export function sftpBaseName(platform: "unix" | "windows", nativePath: string): string {
  return platform === "windows" ? win32.basename(nativePath) : posix.basename(nativePath);
}

export function sftpIsOpen(sftp: SFTPWrapper): boolean {
  const internal = sftp as SFTPWrapper & {
    outgoing?: { state?: string };
    incoming?: { state?: string };
    readable?: boolean;
  };
  if (internal.outgoing?.state !== undefined && internal.outgoing.state !== "open") return false;
  if (internal.incoming?.state !== undefined && internal.incoming.state !== "open") return false;
  if (internal.readable === false) return false;
  return true;
}

function isNonFallbackRpcError(error: unknown): boolean {
  if (error instanceof InFlightTransportError || error instanceof SftpUnavailableError) return true;
  const msg = error instanceof Error ? error.message : String(error);
  return /^aborted$|timed out|No response from server/i.test(msg);
}

export function wrapSftpError(label: string, error: unknown): Error {
  if (
    error instanceof InFlightTransportError
    || error instanceof SftpUnavailableError
  ) {
    return error;
  }
  const err = error instanceof Error ? error : new Error(String(error));
  if (/^aborted$|timed out|SFTP (?:operation|transfer)|Transfer stalled|Transfer aborted:/i.test(err.message)) {
    return err;
  }
  const wrapped = new Error(`SFTP operation '${label}' failed: ${err.message}`, { cause: err });
  const code = (err as Error & { code?: number | string }).code;
  if (code !== undefined) {
    (wrapped as Error & { code?: number | string }).code = code;
  }
  return wrapped;
}

export function runSftpRpc<T>(
  sftp: SFTPWrapper,
  label: string,
  invoke: (cb: (err?: Error | null, value?: T) => void) => void,
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? SFTP_RPC_TIMEOUT_MS;
  const signal = options.signal;
  assertNotAborted(signal);
  if (!sftpIsOpen(sftp)) {
    return Promise.reject(
      new InFlightTransportError(
        `SFTP connection lost before '${label}' could run; inspect remote state before retrying.`,
      ),
    );
  }

  return new Promise<T>((resolvePromise, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      timer = undefined;
      signal?.removeEventListener("abort", onAbort);
      sftp.removeListener("close", onChannelLost);
      sftp.removeListener("end", onChannelLost);
    };

    const finishResolve = (value: T) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(value);
    };

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onAbort = () => finishReject(new Error("aborted"));
    const onChannelLost = () =>
      finishReject(
        new InFlightTransportError(
          `SFTP connection lost while '${label}' was in flight; inspect remote state before retrying.`,
        ),
      );

    signal?.addEventListener("abort", onAbort, { once: true });
    sftp.once("close", onChannelLost);
    sftp.once("end", onChannelLost);

    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        const secs = Math.max(1, Math.round(timeoutMs / 1000));
        finishReject(new Error(`SFTP operation '${label}' timed out after ${secs}s`));
      }, timeoutMs);
      timer.unref?.();
    }

    try {
      invoke((err, value) => {
        if (err) {
          if (!sftpIsOpen(sftp) || /no response from server/i.test(err.message)) {
            finishReject(
              new InFlightTransportError(
                `SFTP connection lost while '${label}' was in flight (${err.message}); inspect remote state before retrying.`,
                { cause: err },
              ),
            );
            return;
          }
          finishReject(err);
          return;
        }
        finishResolve(value as T);
      });
    } catch (err) {
      finishReject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export interface SftpBasicStat {
  isDir: boolean;
  isFile: boolean;
  isSymbolicLink: boolean;
  size: number;
  mode: number;
  mtime: number;
}

export async function sftpStat(
  sftp: SFTPWrapper,
  path: string,
  signal?: AbortSignal,
): Promise<SftpBasicStat | null> {
  try {
    const stats = await runSftpRpc<Stats>(
      sftp,
      "stat",
      (cb) => sftp.stat(path, cb),
      { signal },
    );
    return {
      isDir: stats.isDirectory(),
      isFile: stats.isFile(),
      isSymbolicLink: stats.isSymbolicLink(),
      size: stats.size,
      mode: stats.mode,
      mtime: stats.mtime,
    };
  } catch (err) {
    const code = (err as Error & { code?: number }).code;
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 2 || /no such file/i.test(msg)) {
      return null;
    }
    throw wrapSftpError("stat", err);
  }
}

export async function sftpLstat(
  sftp: SFTPWrapper,
  path: string,
  signal?: AbortSignal,
): Promise<SftpBasicStat | null> {
  try {
    const stats = await runSftpRpc<Stats>(
      sftp,
      "lstat",
      (cb) => sftp.lstat(path, cb),
      { signal },
    );
    return {
      isDir: stats.isDirectory(),
      isFile: stats.isFile(),
      isSymbolicLink: stats.isSymbolicLink(),
      size: stats.size,
      mode: stats.mode,
      mtime: stats.mtime,
    };
  } catch (err) {
    const code = (err as Error & { code?: number }).code;
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 2 || /no such file/i.test(msg)) {
      return null;
    }
    throw wrapSftpError("lstat", err);
  }
}

export async function sftpFstat(
  sftp: SFTPWrapper,
  handle: Buffer,
  signal?: AbortSignal,
): Promise<SftpBasicStat | null> {
  try {
    const stats = await runSftpRpc<Stats>(
      sftp,
      "fstat",
      (cb) => sftp.fstat(handle, cb),
      { signal },
    );
    return {
      isDir: stats.isDirectory(),
      isFile: stats.isFile(),
      isSymbolicLink: stats.isSymbolicLink(),
      size: stats.size,
      mode: stats.mode,
      mtime: stats.mtime,
    };
  } catch {
    return null;
  }
}

export async function sftpMkdirRecursive(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  nativeDir: string,
  signal?: AbortSignal,
): Promise<void> {
  assertNotAborted(signal);
  const targetSftp = toSftpPath(platform, nativeDir);
  const existing = await sftpStat(sftp, targetSftp, signal);
  if (existing) {
    if (!existing.isDir) throw new Error(`Remote path exists and is not a directory: ${nativeDir}`);
    return;
  }
  const parent = sftpParentPath(platform, nativeDir);
  if (parent && parent !== nativeDir) {
    await sftpMkdirRecursive(sftp, platform, parent, signal);
  }
  try {
    await runSftpRpc<void>(sftp, "mkdir", (cb) => sftp.mkdir(targetSftp, cb), { signal });
  } catch (err) {
    if (isNonFallbackRpcError(err) || !sftpIsOpen(sftp) || signal?.aborted) {
      throw wrapSftpError("mkdir", err);
    }
    const st = await sftpStat(sftp, targetSftp, signal).catch(() => null);
    if (st?.isDir) return;
    throw wrapSftpError("mkdir", err);
  }
}

export function isPreservedTempError(error: unknown): boolean {
  return Boolean(
    error
      && typeof error === "object"
      && (error as { preserveTempFile?: unknown }).preserveTempFile === true,
  );
}

type SftpWithRenameFlags = SFTPWrapper & {
  ext_openssh_rename?: (src: string, dest: string, cb: (err?: Error | null) => void) => boolean;
  _sshMcpDisablePosixRename?: boolean;
};

export async function sftpAtomicRename(
  sftp: SFTPWrapper,
  tmpSftp: string,
  dstSftp: string,
  overwrite: boolean,
  signal?: AbortSignal,
): Promise<void> {
  if (!overwrite) {
    try {
      await runSftpRpc<void>(sftp, "rename", (cb) => sftp.rename(tmpSftp, dstSftp, cb), {
        signal,
      });
      return;
    } catch (err) {
      throw wrapSftpError("rename", err);
    }
  }

  // Prefer OpenSSH's atomic posix-rename@openssh.com extension when available and working.
  // Note: Go SFTP gateways built on github.com/pkg/sftp advertise posix-rename@openssh.com="1"
  // in SSH_FXP_VERSION by default, yet often map PosixRename to non-overwriting SFTPv3 RENAME
  // (returning SSH_FX_FAILURE code=4 when dstSftp already exists).
  const sftpExt = sftp as SftpWithRenameFlags;
  if (typeof sftpExt.ext_openssh_rename === "function" && !sftpExt._sshMcpDisablePosixRename) {
    try {
      await runSftpRpc<void>(
        sftp,
        "posix-rename",
        (cb) => {
          sftpExt.ext_openssh_rename!.call(sftp, tmpSftp, dstSftp, cb);
        },
        { signal },
      );
      return;
    } catch (err) {
      const code = (err as Error & { code?: number }).code;
      const msg = err instanceof Error ? err.message : String(err);
      const isExtUnsupported =
        code === 8 || /does not support this extended request|op_unsupported|unsupported/i.test(msg);
      const isFallbackEligibleStatus =
        isExtUnsupported
        || code === 4
        || code === 11
        || /\bSSH_FX_FAILURE\b|file already exists/i.test(msg);
      const isHardDeny =
        code === 2 || code === 3 || /no such file|permission denied/i.test(msg);

      if (
        isHardDeny
        || !isFallbackEligibleStatus
        || isNonFallbackRpcError(err)
        || !sftpIsOpen(sftp)
        || signal?.aborted
      ) {
        throw wrapSftpError("posix-rename", err);
      }
      // Disable posix-rename for the rest of this SFTP session and fall through to SFTPv3 overwrite.
      sftpExt._sshMcpDisablePosixRename = true;
    }
  }

  try {
    await runSftpRpc<void>(sftp, "rename", (cb) => sftp.rename(tmpSftp, dstSftp, cb), { signal });
  } catch (err) {
    const code = (err as Error & { code?: number }).code;
    const msg = err instanceof Error ? err.message : String(err);
    if (
      isNonFallbackRpcError(err)
      || !sftpIsOpen(sftp)
      || signal?.aborted
      || code === 2
      || code === 3
      || code === 8
      || /no such file|permission denied|unsupported/i.test(msg)
    ) {
      throw wrapSftpError("rename", err);
    }

    // Verify tmpSftp genuinely exists before touching dstSftp (prevents deleting dstSftp if a
    // non-standard server returned SSH_FX_FAILURE instead of NO_SUCH_FILE for a missing tmp).
    const tmpStillPresent = await sftpLstat(sftp, tmpSftp, signal).catch(() => null);
    if (!tmpStillPresent) {
      throw wrapSftpError("rename", err);
    }

    const dstLstat = await sftpLstat(sftp, dstSftp, signal);
    if (dstLstat?.isDir && !dstLstat.isSymbolicLink) {
      throw new Error(`Target path is a directory: ${dstSftp}`);
    }

    let dstRemoved = dstLstat === null;
    if (!dstRemoved) {
      try {
        await runSftpRpc<void>(sftp, "unlink", (cb) => sftp.unlink(dstSftp, cb), { signal });
        dstRemoved = true;
      } catch (unlinkErr) {
        const uCode = (unlinkErr as Error & { code?: number }).code;
        const uMsg = unlinkErr instanceof Error ? unlinkErr.message : String(unlinkErr);
        if (
          uCode === 2
          || (/no such file/i.test(uMsg)
            && !isNonFallbackRpcError(unlinkErr)
            && sftpIsOpen(sftp)
            && !signal?.aborted)
        ) {
          dstRemoved = true;
        } else {
          // Destination could not be unlinked (e.g. locked/immutable/EACCES) and remains intact.
          throw wrapSftpError("unlink", unlinkErr);
        }
      }
    }

    try {
      await runSftpRpc<void>(sftp, "rename", (cb) => sftp.rename(tmpSftp, dstSftp, cb), {
        signal,
      });
    } catch (retryErr) {
      const wrapped = wrapSftpError("rename", retryErr);
      if (!dstRemoved) {
        throw wrapped;
      }
      // Zero-data-loss safeguard: dstSftp has already been unlinked, so tmpSftp is now the sole
      // surviving copy on disk. Mark preserveTempFile=true so outer catch blocks do not delete it.
      const preserveMsg = /^aborted$/i.test(wrapped.message.trim())
        ? `Request cancelled by MCP client after unlinking existing destination; new content preserved at ${tmpSftp}`
        : `${wrapped.message} (existing destination was already unlinked; new content preserved at ${tmpSftp})`;
      if (wrapped instanceof InFlightTransportError) {
        throw Object.assign(new InFlightTransportError(preserveMsg, { cause: retryErr }), {
          preserveTempFile: true as const,
        });
      }
      throw Object.assign(new Error(preserveMsg, { cause: retryErr }), {
        code: (wrapped as Error & { code?: number | string }).code,
        preserveTempFile: true as const,
      });
    }
  }
}

export async function sftpUnlinkAttempt(
  sftp: SFTPWrapper,
  path: string,
  timeoutMs = 2_000,
): Promise<Error | null> {
  if (!sftpIsOpen(sftp)) return new Error("SFTP channel is not open");
  return new Promise<Error | null>((resolvePromise) => {
    let done = false;
    const finish = (err: Error | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sftp.removeListener("close", onClose);
      sftp.removeListener("end", onClose);
      resolvePromise(err);
    };
    const onClose = () => finish(new Error("SFTP channel closed"));
    const timer = setTimeout(() => finish(new Error("unlink timed out")), timeoutMs);
    timer.unref?.();
    sftp.once("close", onClose);
    sftp.once("end", onClose);
    try {
      sftp.unlink(path, (err) => finish(err ?? null));
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export async function sftpUnlinkQuiet(sftp: SFTPWrapper, path: string): Promise<void> {
  await sftpUnlinkAttempt(sftp, path, 2_000);
}

export async function sftpChmodQuiet(sftp: SFTPWrapper, path: string, mode: number): Promise<void> {
  if (!sftpIsOpen(sftp)) return;
  await new Promise<void>((resolvePromise) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sftp.removeListener("close", finish);
      sftp.removeListener("end", finish);
      resolvePromise();
    };
    const timer = setTimeout(finish, 2_000);
    timer.unref?.();
    sftp.once("close", finish);
    sftp.once("end", finish);
    try {
      sftp.chmod(path, mode, () => finish());
    } catch {
      finish();
    }
  });
}

export async function cleanupRemoteTempFallback(
  conn: PooledConnection,
  tmpSftp: string,
): Promise<void> {
  // Never resurrect an already-disconnected/evicted client just for best-effort temp cleanup.
  if (!conn.client.withSftp || !conn.client.isConnected()) return;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 3_000);
  timer.unref?.();
  try {
    await conn.client.withSftp(async (freshSftp) => {
      const firstErr = await sftpUnlinkAttempt(freshSftp, tmpSftp, 1_500);
      if (!firstErr || ac.signal.aborted) return;
      const code = (firstErr as Error & { code?: number }).code;
      // On Windows OpenSSH, the aborted sftp-server process may take ~100-200ms to release its handle.
      if (code !== 2 && !/no such file/i.test(firstErr.message) && sftpIsOpen(freshSftp)) {
        await new Promise((r) => setTimeout(r, 200));
        if (!ac.signal.aborted && sftpIsOpen(freshSftp)) {
          await sftpUnlinkAttempt(freshSftp, tmpSftp, 1_200);
        }
      }
    }, ac.signal);
  } catch {
    // Best-effort cleanup; ignore if connection itself is down.
  } finally {
    clearTimeout(timer);
  }
}

async function unlinkLocalQuiet(path: string): Promise<void> {
  try {
    await unlink(path);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return;
    // On Windows, fastGet's fs.close may still be releasing the handle on abort.
    if (code === "EBUSY" || code === "EPERM") {
      await new Promise((r) => setTimeout(r, 120));
      await unlink(path).catch(() => {});
    }
  }
}

async function hashLocalFile(filePath: string, signal?: AbortSignal): Promise<string> {
  assertNotAborted(signal);
  const hash = createHash("sha256");
  const stream = createReadStream(filePath);
  for await (const chunk of stream) {
    if (signal?.aborted) {
      stream.destroy();
      throw new Error("aborted");
    }
    hash.update(chunk as Buffer);
  }
  return hash.digest("hex");
}

interface FastTransferResult {
  bytes: number;
}

/**
 * Wrap ssh2's pipelined `fastPut` / `fastGet` with:
 * - AbortSignal cancellation (terminates SFTP channel immediately so nothing keeps running in background)
 * - Inactivity / stall watchdog (aborts if 0 bytes move for `stallTimeoutMs`)
 * - Unexpected SFTP channel close/error detection
 * - Throttled progress callbacks
 */
async function runFastTransfer(options: {
  sftp: SFTPWrapper;
  kind: "put" | "get";
  srcPath: string;
  dstPath: string;
  mode?: number;
  signal?: AbortSignal;
  stallTimeoutMs: number;
  emitFinalStep?: boolean;
  onChannelTerminated?: () => void;
  onStepBytes?: (transferredInFile: number, fileTotal: number) => void;
}): Promise<FastTransferResult> {
  const {
    sftp,
    kind,
    srcPath,
    dstPath,
    mode,
    signal,
    stallTimeoutMs,
    emitFinalStep = true,
    onChannelTerminated,
    onStepBytes,
  } = options;
  assertNotAborted(signal);
  if (!sftpIsOpen(sftp)) {
    throw new InFlightTransportError(
      "SFTP connection closed before transfer started; inspect remote state before retrying.",
    );
  }

  return new Promise<FastTransferResult>((resolvePromise, reject) => {
    let settled = false;
    let transferred = 0;
    let lastProgressAt = 0;
    let stallTimer: ReturnType<typeof setTimeout> | undefined;
    let abortGraceTimer: ReturnType<typeof setTimeout> | undefined;
    let closeGraceTimer: ReturnType<typeof setTimeout> | undefined;
    let pendingRejectError: Error | undefined;
    let channelLostError: Error | undefined;

    const clearTimers = () => {
      if (stallTimer) clearTimeout(stallTimer);
      if (abortGraceTimer) clearTimeout(abortGraceTimer);
      if (closeGraceTimer) clearTimeout(closeGraceTimer);
      stallTimer = undefined;
      abortGraceTimer = undefined;
      closeGraceTimer = undefined;
    };

    const cleanup = () => {
      clearTimers();
      signal?.removeEventListener("abort", onAbort);
      sftp.removeListener("close", onUnexpectedClose);
      sftp.removeListener("end", onUnexpectedClose);
      sftp.removeListener("error", onSftpError);
    };

    const finishResolve = () => {
      if (settled) return;
      settled = true;
      cleanup();
      if (signal?.aborted) {
        reject(new Error("aborted"));
        return;
      }
      resolvePromise({ bytes: transferred });
    };

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const terminateChannel = (err: Error) => {
      if (settled || pendingRejectError) return;
      pendingRejectError = err;
      onChannelTerminated?.();
      clearTimers();
      // Poison subsequent SFTP RPCs on this terminated wrapper so ssh2's fastXfer
      // immediately enters onerror() even if sftp._requests was empty (e.g. fastPut's
      // 0-byte write nextTick spin on truncated files, or fastGet mid-fs.write).
      const failNextTick = (...args: unknown[]) => {
        const cb = args.at(-1);
        if (typeof cb === "function") {
          process.nextTick(cb as (e: Error) => void, err);
        }
      };
      const deadSftp = sftp as unknown as Record<string, unknown> & {
        push?: (chunk: null) => void;
      };
      for (const method of ["open", "fstat", "stat", "fchmod", "chmod", "read", "write", "close"]) {
        deadSftp[method] = failNextTick;
      }
      try {
        sftp.end();
      } catch {}
      // Trigger ssh2's cleanupRequests immediately even if a frozen/blackholed remote peer
      // never replies with CHANNEL_CLOSE. Because sftp.end() already set outgoing.state='closing',
      // fastXfer's onerror skips remote sftp.close() and immediately closes the local fs handle.
      try {
        deadSftp.push?.(null);
      } catch {}
      // Safety net in case ssh2's fastXfer skips cb() (e.g. handle open before local fd existed).
      abortGraceTimer = setTimeout(() => {
        finishReject(err);
      }, 300);
      abortGraceTimer.unref?.();
    };

    const onUnexpectedClose = () => {
      if (settled || pendingRejectError) return;
      onChannelTerminated?.();
      if (stallTimer) {
        clearTimeout(stallTimer);
        stallTimer = undefined;
      }
      channelLostError ??= new InFlightTransportError(
        "SFTP connection lost while transfer was in flight; inspect remote state before retrying.",
      );
      if (closeGraceTimer) return;
      closeGraceTimer = setTimeout(() => {
        finishReject(channelLostError!);
      }, 200);
      closeGraceTimer.unref?.();
    };

    const onSftpError = (err: Error) => {
      if (settled || pendingRejectError) return;
      onChannelTerminated?.();
      if (stallTimer) {
        clearTimeout(stallTimer);
        stallTimer = undefined;
      }
      channelLostError ??= new InFlightTransportError(
        `SFTP channel error while transfer was in flight (${err.message}); inspect remote state before retrying.`,
        { cause: err },
      );
      if (closeGraceTimer) return;
      closeGraceTimer = setTimeout(() => {
        finishReject(channelLostError!);
      }, 150);
      closeGraceTimer.unref?.();
    };

    const armStallTimer = () => {
      if (stallTimer) clearTimeout(stallTimer);
      if (!Number.isFinite(stallTimeoutMs) || stallTimeoutMs <= 0) return;
      stallTimer = setTimeout(() => {
        const secs = Math.max(1, Math.round(stallTimeoutMs / 1000));
        terminateChannel(
          new Error(`Transfer stalled with no progress for ${secs}s (aborted cleanly)`),
        );
      }, stallTimeoutMs);
      stallTimer.unref?.();
    };

    const onAbort = () => terminateChannel(new Error("aborted"));
    signal?.addEventListener("abort", onAbort, { once: true });
    sftp.once("close", onUnexpectedClose);
    sftp.once("end", onUnexpectedClose);
    sftp.on("error", onSftpError);
    armStallTimer();

    const transferOpts = {
      concurrency: SFTP_FAST_CONCURRENCY,
      chunkSize: SFTP_FAST_CHUNK_SIZE,
      ...(mode !== undefined ? { mode } : {}),
      step: (totalTransferred: number, nb: number, fsize: number) => {
        if (settled || pendingRejectError) return;
        // Guard against ssh2 fastXfer's infinite 0-byte read/write loop if source shrinks/truncates mid-transfer.
        if (nb <= 0) {
          terminateChannel(
            new Error(
              "Transfer aborted: source file shrank or reached unexpected EOF during transfer",
            ),
          );
          return;
        }
        transferred = totalTransferred;
        armStallTimer();
        if (onStepBytes) {
          const now = Date.now();
          const isFinal = emitFinalStep && totalTransferred >= fsize;
          if (now - lastProgressAt >= PROGRESS_THROTTLE_MS || isFinal) {
            lastProgressAt = now;
            onStepBytes(totalTransferred, fsize);
          }
        }
      },
    };

    const doneCb = (err?: Error | null) => {
      if (pendingRejectError) {
        finishReject(pendingRejectError);
        return;
      }
      if (err) {
        if (
          channelLostError
          || !sftpIsOpen(sftp)
          || /no response from server/i.test(err.message)
        ) {
          finishReject(
            channelLostError
              ?? new InFlightTransportError(
                `SFTP connection lost while transfer was in flight (${err.message}); inspect remote state before retrying.`,
                { cause: err },
              ),
          );
          return;
        }
        finishReject(wrapSftpError(kind === "put" ? "upload" : "download", err));
        return;
      }
      finishResolve();
    };

    try {
      if (kind === "put") {
        sftp.fastPut(srcPath, dstPath, transferOpts, doneCb);
      } else {
        sftp.fastGet(srcPath, dstPath, transferOpts, doneCb);
      }
    } catch (err) {
      finishReject(wrapSftpError(kind === "put" ? "upload" : "download", err));
    }
  });
}

async function sftpUploadSingleFile(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  localFile: string,
  remoteFile: string,
  options: {
    overwrite: boolean;
    preservePermissions?: boolean;
    computeHash: boolean;
    signal?: AbortSignal;
    stallTimeoutMs: number;
    emitFinalStep?: boolean;
    onOrphanedRemoteTemp?: (tmpSftp: string) => void;
    onStepBytes?: (transferredInFile: number, fileTotal: number) => void;
  },
): Promise<{ bytes: number; sha256?: string }> {
  assertNotAborted(options.signal);
  const dstSftp = toSftpPath(platform, remoteFile);
  const existing = await sftpStat(sftp, dstSftp, options.signal);
  if (existing?.isDir) {
    throw new Error(
      `Remote destination is an existing directory: ${remoteFile}. Provide the full destination file path.`,
    );
  }
  if (existing && !options.overwrite) {
    throw new Error(`Remote file already exists: ${remoteFile} (pass overwrite=true to replace)`);
  }

  const parent = sftpParentPath(platform, remoteFile);
  if (parent && parent !== remoteFile) {
    await sftpMkdirRecursive(sftp, platform, parent, options.signal);
  }

  const localStat = await lstat(localFile);
  const token = randomBytes(8).toString("hex");
  const base = sftpBaseName(platform, remoteFile);
  const tmpNative =
    platform === "windows"
      ? win32.join(parent, `.${base}.ssh-mcp-up.${token}`)
      : posix.join(parent, `.${base}.ssh-mcp-up.${token}`);
  const tmpSftp = toSftpPath(platform, tmpNative);

  const mode =
    platform === "unix"
      ? options.preservePermissions
        ? localStat.mode & 0o777
        : existing
          ? existing.mode & 0o777
          : undefined
      : undefined;

  let terminatedChannel = false;
  try {
    const res = await runFastTransfer({
      sftp,
      kind: "put",
      srcPath: localFile,
      dstPath: tmpSftp,
      mode: localStat.size > 0 ? mode : undefined,
      signal: options.signal,
      stallTimeoutMs: options.stallTimeoutMs,
      emitFinalStep: options.emitFinalStep,
      onChannelTerminated: () => {
        terminatedChannel = true;
      },
      onStepBytes: options.onStepBytes,
    });

    // fastXfer skips fchmod for 0-byte files; apply mode explicitly if needed.
    if (res.bytes === 0 && mode !== undefined) {
      await sftpChmodQuiet(sftp, tmpSftp, mode);
    }

    assertNotAborted(options.signal);
    await sftpAtomicRename(sftp, tmpSftp, dstSftp, options.overwrite, options.signal);
    const sha256 = options.computeHash
      ? await hashLocalFile(localFile, options.signal)
      : undefined;
    return { bytes: res.bytes, sha256 };
  } catch (error) {
    if (!isPreservedTempError(error)) {
      if (terminatedChannel || options.signal?.aborted || !sftpIsOpen(sftp)) {
        options.onOrphanedRemoteTemp?.(tmpSftp);
      } else {
        await sftpUnlinkQuiet(sftp, tmpSftp);
      }
    }
    throw error;
  }
}

async function sftpDownloadSingleFile(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  remoteFile: string,
  localFile: string,
  options: {
    overwrite: boolean;
    computeHash: boolean;
    signal?: AbortSignal;
    stallTimeoutMs: number;
    emitFinalStep?: boolean;
    onStepBytes?: (transferredInFile: number, fileTotal: number) => void;
  },
): Promise<{ bytes: number; sha256?: string }> {
  assertNotAborted(options.signal);
  const srcSftp = toSftpPath(platform, remoteFile);
  const remoteStat = await sftpStat(sftp, srcSftp, options.signal);
  if (!remoteStat) {
    throw new Error(`Remote file not found: ${remoteFile}`);
  }
  if (remoteStat.isDir) {
    throw new Error(
      `Remote path is a directory (pass recursive=true to download directory): ${remoteFile}`,
    );
  }

  let localExists = false;
  try {
    const lst = await lstat(localFile);
    if (lst.isDirectory()) {
      throw new Error(
        `Local destination is an existing directory: ${localFile}. Provide the full destination file path.`,
      );
    }
    localExists = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (localExists && !options.overwrite) {
    throw new Error(`Local file already exists: ${localFile} (pass overwrite=true to replace)`);
  }

  const parent = dirname(localFile);
  await mkdir(parent, { recursive: true });

  const token = randomBytes(8).toString("hex");
  const tmpLocal = join(parent, `.${basename(localFile)}.ssh-mcp-dl.${token}`);

  try {
    const res = await runFastTransfer({
      sftp,
      kind: "get",
      srcPath: srcSftp,
      dstPath: tmpLocal,
      signal: options.signal,
      stallTimeoutMs: options.stallTimeoutMs,
      emitFinalStep: options.emitFinalStep,
      onStepBytes: options.onStepBytes,
    });
    assertNotAborted(options.signal);
    await rename(tmpLocal, localFile);
    const sha256 = options.computeHash
      ? await hashLocalFile(localFile, options.signal)
      : undefined;
    return { bytes: res.bytes, sha256 };
  } catch (error) {
    await unlinkLocalQuiet(tmpLocal);
    throw error;
  }
}

async function collectLocalFiles(
  rootDir: string,
  excludes: readonly string[] | undefined,
  warnings: string[],
  signal?: AbortSignal,
): Promise<Array<{ absPath: string; relPosix: string; size: number }>> {
  const files: Array<{ absPath: string; relPosix: string; size: number }> = [];
  const walk = async (currentDir: string, relPrefix: string) => {
    assertNotAborted(signal);
    const entries = await readdir(currentDir);
    entries.sort();
    for (const name of entries) {
      assertNotAborted(signal);
      const abs = join(currentDir, name);
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (matchesExcludePatterns(rel, excludes)) continue;
      const st = await lstat(abs);
      if (st.isSymbolicLink()) {
        warnings.push(`Skipped local symlink during upload: ${rel}`);
        continue;
      }
      if (st.isDirectory()) {
        await walk(abs, rel);
      } else if (st.isFile()) {
        files.push({ absPath: abs, relPosix: rel, size: st.size });
      }
    }
  };
  await walk(rootDir, "");
  return files;
}

async function collectRemoteFilesSftp(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  rootNative: string,
  excludes: readonly string[] | undefined,
  warnings: string[],
  signal?: AbortSignal,
): Promise<Array<{ remoteNative: string; relPosix: string; size: number }>> {
  const files: Array<{ remoteNative: string; relPosix: string; size: number }> = [];
  const walk = async (currentNative: string, relPrefix: string) => {
    assertNotAborted(signal);
    const sftpDir = toSftpPath(platform, currentNative);
    const list = await runSftpRpc<Array<{ filename: string; attrs: { mode: number; size: number } }>>(
      sftp,
      "readdir",
      (cb) => sftp.readdir(sftpDir, cb),
      { signal },
    ).catch((err) => {
      throw wrapSftpError("readdir", err);
    });
    list.sort((a, b) => a.filename.localeCompare(b.filename));
    for (const entry of list) {
      assertNotAborted(signal);
      if (entry.filename === "." || entry.filename === "..") continue;
      const rel = relPrefix ? `${relPrefix}/${entry.filename}` : entry.filename;
      if (matchesExcludePatterns(rel, excludes)) continue;
      const childNative = joinRemotePath(platform, currentNative, entry.filename);
      const mode = entry.attrs.mode;
      const fileType = mode & 0o170000;
      if (fileType === 0o120000) {
        warnings.push(`Skipped remote symlink during download: ${rel}`);
        continue;
      }
      if (fileType === 0o040000) {
        await walk(childNative, rel);
      } else if (fileType === 0o100000 || fileType === 0) {
        files.push({ remoteNative: childNative, relPosix: rel, size: entry.attrs.size || 0 });
      }
    }
  };
  await walk(rootNative, "");
  return files;
}

export function markSftpUnsupportedIfPermanent(conn: PooledConnection, error: unknown): void {
  const msg = error instanceof Error ? error.message : String(error);
  if (
    (error instanceof SftpUnavailableError
      && /unable to start subsystem|received exit code|received signal .* while establishing sftp|unexpected sftp session termination|does not support native sftp|expected version packet|packet length .* exceeds max length/i.test(
        msg,
      ))
    || /active transport does not support native sftp/i.test(msg)
  ) {
    conn.sftpUnsupported = true;
  }
}

export function shouldFallbackFromSftp(error: unknown): boolean {
  if (error instanceof SftpUnavailableError) return true;
  const msg = error instanceof Error ? error.message : String(error);
  return /sftp subsystem|does not support native sftp|channel open failure|unexpected sftp session termination|expected version packet/i.test(
    msg,
  );
}

export async function uploadToRemote(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: UploadInput,
  signal?: AbortSignal,
): Promise<TransferResult> {
  pool.assertWritable(conn, "ssh_upload");
  assertNotAborted(signal);
  const start = Date.now();
  const localPath = expandLocalPath(input.localPath);
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.remotePath,
    conn.environment.home,
    "remote path",
  );
  const overwrite = input.overwrite === true;
  const verifyChecksum = input.verifyChecksum !== false;
  const stallTimeoutMs = input.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
  const warnings: string[] = [];

  let localStat;
  try {
    localStat = await lstat(localPath);
  } catch (err) {
    throw new Error(
      `Local path not found or inaccessible: ${localPath} (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  if (localStat.isSymbolicLink()) {
    throw new Error(`Refusing to upload symlink directly: ${localPath}`);
  }

  const isDir = localStat.isDirectory();
  if (isDir && !input.recursive) {
    throw new Error(
      `Local path is a directory: ${localPath}. Pass recursive=true to upload directories.`,
    );
  }

  if (conn.client.withSftp && !conn.sftpUnsupported) {
    let orphanedRemoteTmpSftp: string | undefined;
    try {
      const sftpResult = await conn.client.withSftp(async (sftp) => {
        if (!isDir) {
          const single = await sftpUploadSingleFile(
            sftp,
            conn.environment.platform,
            localPath,
            remotePath,
            {
              overwrite,
              preservePermissions: input.preservePermissions,
              computeHash: true,
              signal,
              stallTimeoutMs,
              onOrphanedRemoteTemp: (tmp) => {
                orphanedRemoteTmpSftp = tmp;
              },
              onStepBytes: (transferredBytes, totalBytes) => {
                input.onProgress?.({
                  transferredBytes,
                  totalBytes,
                  filesCompleted: transferredBytes >= totalBytes ? 1 : 0,
                  totalFiles: 1,
                });
              },
            },
          );
          return {
            files: 1,
            bytes: single.bytes,
            sha256: single.sha256,
          };
        }

        const localFiles = await collectLocalFiles(localPath, input.exclude, warnings, signal);
        const totalExpectedBytes = localFiles.reduce((sum, f) => sum + f.size, 0);
        await sftpMkdirRecursive(sftp, conn.environment.platform, remotePath, signal);
        let completedBytes = 0;
        let completedFiles = 0;
        for (const item of localFiles) {
          assertNotAborted(signal);
          const dst = joinRemotePath(conn.environment.platform, remotePath, item.relPosix);
          const r = await sftpUploadSingleFile(
            sftp,
            conn.environment.platform,
            item.absPath,
            dst,
            {
              overwrite,
              preservePermissions: input.preservePermissions,
              computeHash: false,
              signal,
              stallTimeoutMs,
              emitFinalStep: false,
              onOrphanedRemoteTemp: (tmp) => {
                orphanedRemoteTmpSftp = tmp;
              },
              onStepBytes: (fileBytes) => {
                const moved = completedBytes + fileBytes;
                input.onProgress?.({
                  transferredBytes: moved,
                  totalBytes: Math.max(totalExpectedBytes, moved),
                  filesCompleted: completedFiles,
                  totalFiles: localFiles.length,
                });
              },
            },
          );
          completedBytes += r.bytes;
          completedFiles += 1;
          input.onProgress?.({
            transferredBytes: completedBytes,
            totalBytes: Math.max(totalExpectedBytes, completedBytes),
            filesCompleted: completedFiles,
            totalFiles: localFiles.length,
          });
        }
        return { files: localFiles.length, bytes: completedBytes, sha256: undefined };
      }, signal);

      let checksumVerified: boolean | undefined;
      if (!isDir && verifyChecksum && sftpResult.sha256) {
        assertNotAborted(signal);
        const remoteDigest = await conn.adapter.sha256(remotePath, signal);
        if (remoteDigest !== sftpResult.sha256) {
          throw new Error(
            `CHECKSUM_MISMATCH after SFTP upload to ${remotePath}: local=${sftpResult.sha256}, remote=${remoteDigest}`,
          );
        }
        checksumVerified = true;
      }

      return {
        direction: "upload",
        localPath,
        remotePath,
        transport: "sftp",
        filesTransferred: sftpResult.files,
        bytesTransferred: sftpResult.bytes,
        durationMs: Date.now() - start,
        sha256: sftpResult.sha256,
        checksumVerified,
        warnings,
      };
    } catch (error) {
      if (orphanedRemoteTmpSftp) {
        await cleanupRemoteTempFallback(conn, orphanedRemoteTmpSftp);
        orphanedRemoteTmpSftp = undefined;
      }
      markSftpUnsupportedIfPermanent(conn, error);
      if (signal?.aborted || !shouldFallbackFromSftp(error)) throw error;
      warnings.push(
        `SFTP unavailable (${error instanceof Error ? error.message : String(error)}); fell back to SSH pipe transfer.`,
      );
    }
  } else if (conn.sftpUnsupported) {
    warnings.push("SFTP unavailable on target; fell back to SSH pipe transfer.");
  }

  // Pipe fallback (handles BusyBox/OpenWrt without sftp-server and OpenSSH CLI transport)
  assertNotAborted(signal);
  if (!isDir) {
    const content = await readFile(localPath);
    assertNotAborted(signal);
    const localDigest = createHash("sha256").update(content).digest("hex");
    await conn.adapter.writeFileAtomic(
      remotePath,
      content,
      {
        overwrite,
        createDirs: true,
        mode:
          conn.environment.platform === "unix" && input.preservePermissions
            ? localStat.mode & 0o777
            : undefined,
      },
      signal,
    );
    let checksumVerified: boolean | undefined;
    if (verifyChecksum) {
      const remoteDigest = await conn.adapter.sha256(remotePath, signal);
      if (remoteDigest !== localDigest) {
        throw new Error(
          `CHECKSUM_MISMATCH after pipe upload to ${remotePath}: local=${localDigest}, remote=${remoteDigest}`,
        );
      }
      checksumVerified = true;
    }
    return {
      direction: "upload",
      localPath,
      remotePath,
      transport: "pipe",
      filesTransferred: 1,
      bytesTransferred: content.length,
      durationMs: Date.now() - start,
      sha256: localDigest,
      checksumVerified,
      warnings,
    };
  }

  const localFiles = await collectLocalFiles(localPath, input.exclude, warnings, signal);
  await conn.adapter.mkdir(remotePath, signal);
  let totalBytes = 0;
  for (const item of localFiles) {
    assertNotAborted(signal);
    const dst = joinRemotePath(conn.environment.platform, remotePath, item.relPosix);
    const content = await readFile(item.absPath);
    await conn.adapter.writeFileAtomic(dst, content, { overwrite, createDirs: true }, signal);
    totalBytes += content.length;
  }

  return {
    direction: "upload",
    localPath,
    remotePath,
    transport: "pipe",
    filesTransferred: localFiles.length,
    bytesTransferred: totalBytes,
    durationMs: Date.now() - start,
    warnings,
  };
}

export async function downloadFromRemote(
  conn: PooledConnection,
  input: DownloadInput,
  signal?: AbortSignal,
): Promise<TransferResult> {
  assertNotAborted(signal);
  const start = Date.now();
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.remotePath,
    conn.environment.home,
    "remote path",
  );
  const localPath = expandLocalPath(input.localPath);
  const overwrite = input.overwrite === true;
  const verifyChecksum = input.verifyChecksum !== false;
  const stallTimeoutMs = input.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
  const warnings: string[] = [];

  const remoteStat = await conn.adapter.stat(remotePath, signal);
  if (!remoteStat.exists) {
    throw new Error(`Remote path not found: ${remotePath}`);
  }
  const isDir = remoteStat.type === "directory";
  if (isDir && !input.recursive) {
    throw new Error(
      `Remote path is a directory: ${remotePath}. Pass recursive=true to download directories.`,
    );
  }

  if (conn.client.withSftp && !conn.sftpUnsupported) {
    try {
      const sftpResult = await conn.client.withSftp(async (sftp) => {
        if (!isDir) {
          const single = await sftpDownloadSingleFile(
            sftp,
            conn.environment.platform,
            remotePath,
            localPath,
            {
              overwrite,
              computeHash: true,
              signal,
              stallTimeoutMs,
              onStepBytes: (transferredBytes, totalBytes) => {
                input.onProgress?.({
                  transferredBytes,
                  totalBytes,
                  filesCompleted: transferredBytes >= totalBytes ? 1 : 0,
                  totalFiles: 1,
                });
              },
            },
          );
          return { files: 1, bytes: single.bytes, sha256: single.sha256 };
        }

        const remoteFiles = await collectRemoteFilesSftp(
          sftp,
          conn.environment.platform,
          remotePath,
          input.exclude,
          warnings,
          signal,
        );
        const totalExpectedBytes = remoteFiles.reduce((sum, f) => sum + f.size, 0);
        await mkdir(localPath, { recursive: true });
        let completedBytes = 0;
        let completedFiles = 0;
        for (const item of remoteFiles) {
          assertNotAborted(signal);
          const safeLocalDest = assertSafeLocalDestination(localPath, item.relPosix);
          const r = await sftpDownloadSingleFile(
            sftp,
            conn.environment.platform,
            item.remoteNative,
            safeLocalDest,
            {
              overwrite,
              computeHash: false,
              signal,
              stallTimeoutMs,
              emitFinalStep: false,
              onStepBytes: (fileBytes) => {
                const moved = completedBytes + fileBytes;
                input.onProgress?.({
                  transferredBytes: moved,
                  totalBytes: Math.max(totalExpectedBytes, moved),
                  filesCompleted: completedFiles,
                  totalFiles: remoteFiles.length,
                });
              },
            },
          );
          completedBytes += r.bytes;
          completedFiles += 1;
          input.onProgress?.({
            transferredBytes: completedBytes,
            totalBytes: Math.max(totalExpectedBytes, completedBytes),
            filesCompleted: completedFiles,
            totalFiles: remoteFiles.length,
          });
        }
        return { files: remoteFiles.length, bytes: completedBytes, sha256: undefined };
      }, signal);

      let checksumVerified: boolean | undefined;
      if (!isDir && verifyChecksum && sftpResult.sha256) {
        assertNotAborted(signal);
        const remoteDigest = await conn.adapter.sha256(remotePath, signal);
        if (remoteDigest !== sftpResult.sha256) {
          await unlinkLocalQuiet(localPath);
          throw new Error(
            `CHECKSUM_MISMATCH after SFTP download of ${remotePath}: remote=${remoteDigest}, local=${sftpResult.sha256}`,
          );
        }
        checksumVerified = true;
      }

      return {
        direction: "download",
        localPath,
        remotePath,
        transport: "sftp",
        filesTransferred: sftpResult.files,
        bytesTransferred: sftpResult.bytes,
        durationMs: Date.now() - start,
        sha256: sftpResult.sha256,
        checksumVerified,
        warnings,
      };
    } catch (error) {
      markSftpUnsupportedIfPermanent(conn, error);
      if (signal?.aborted || !shouldFallbackFromSftp(error)) throw error;
      warnings.push(
        `SFTP unavailable (${error instanceof Error ? error.message : String(error)}); fell back to SSH pipe transfer.`,
      );
    }
  } else if (conn.sftpUnsupported) {
    warnings.push("SFTP unavailable on target; fell back to SSH pipe transfer.");
  }

  // Pipe fallback
  assertNotAborted(signal);
  if (!isDir) {
    let localExists = false;
    try {
      const lst = await lstat(localPath);
      if (lst.isDirectory()) {
        throw new Error(`Local path is a directory: ${localPath}. Provide full destination file path.`);
      }
      localExists = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    if (localExists && !overwrite) {
      throw new Error(`Local file already exists: ${localPath} (pass overwrite=true to replace)`);
    }

    const buf = await conn.adapter.readFileRaw(remotePath, signal);
    assertNotAborted(signal);
    const parent = dirname(localPath);
    await mkdir(parent, { recursive: true });
    const tmpLocal = join(
      parent,
      `.${basename(localPath)}.ssh-mcp-dl.${randomBytes(8).toString("hex")}`,
    );
    try {
      const ws = createWriteStream(tmpLocal);
      await new Promise<void>((res, rej) => {
        ws.on("error", rej);
        ws.on("finish", res);
        ws.end(buf);
      });
      assertNotAborted(signal);
      await rename(tmpLocal, localPath);
    } catch (error) {
      await unlinkLocalQuiet(tmpLocal);
      throw error;
    }

    const localDigest = await hashLocalFile(localPath, signal);
    let checksumVerified: boolean | undefined;
    if (verifyChecksum) {
      const remoteDigest = await conn.adapter.sha256(remotePath, signal);
      if (remoteDigest !== localDigest) {
        await unlinkLocalQuiet(localPath);
        throw new Error(
          `CHECKSUM_MISMATCH after pipe download of ${remotePath}: remote=${remoteDigest}, local=${localDigest}`,
        );
      }
      checksumVerified = true;
    }

    return {
      direction: "download",
      localPath,
      remotePath,
      transport: "pipe",
      filesTransferred: 1,
      bytesTransferred: buf.length,
      durationMs: Date.now() - start,
      sha256: localDigest,
      checksumVerified,
      warnings,
    };
  }

  const found = await conn.adapter.findEntries(remotePath, "*", 5_000, signal);
  await mkdir(localPath, { recursive: true });
  let filesTransferred = 0;
  let bytesTransferred = 0;
  for (const entry of found) {
    assertNotAborted(signal);
    if (entry.isDirectory) continue;
    if (matchesExcludePatterns(entry.path, input.exclude)) continue;
    const safeLocalDest = assertSafeLocalDestination(localPath, entry.path);
    const remoteFile = joinRemotePath(conn.environment.platform, remotePath, entry.path);
    const buf = await conn.adapter.readFileRaw(remoteFile, signal);
    assertNotAborted(signal);
    const parent = dirname(safeLocalDest);
    await mkdir(parent, { recursive: true });
    let exists = false;
    try {
      await lstat(safeLocalDest);
      exists = true;
    } catch {}
    if (exists && !overwrite) {
      throw new Error(`Local file already exists: ${safeLocalDest} (pass overwrite=true to replace)`);
    }
    const tmpLocal = join(
      parent,
      `.${basename(safeLocalDest)}.ssh-mcp-dl.${randomBytes(8).toString("hex")}`,
    );
    try {
      const ws = createWriteStream(tmpLocal);
      await new Promise<void>((res, rej) => {
        ws.on("error", rej);
        ws.on("finish", res);
        ws.end(buf);
      });
      assertNotAborted(signal);
      await rename(tmpLocal, safeLocalDest);
    } catch (error) {
      await unlinkLocalQuiet(tmpLocal);
      throw error;
    }
    filesTransferred++;
    bytesTransferred += buf.length;
  }

  return {
    direction: "download",
    localPath,
    remotePath,
    transport: "pipe",
    filesTransferred,
    bytesTransferred,
    durationMs: Date.now() - start,
    warnings,
  };
}
