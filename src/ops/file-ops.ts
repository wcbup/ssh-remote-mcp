import { createHash, randomBytes } from "node:crypto";
import { posix, win32 } from "node:path";
import { createTwoFilesPatch } from "diff";
import ssh2, { type SFTPWrapper } from "ssh2";
import { resolveExplicitRemotePath } from "../config/target.js";
import type { ConnectionPool, PooledConnection } from "../transport/pool.js";
import {
  cleanupRemoteTempFallback,
  isPreservedTempError,
  markSftpUnsupportedIfPermanent,
  runSftpRpc,
  sftpAtomicRename,
  sftpBaseName,
  sftpChmodQuiet,
  sftpFstat,
  sftpIsOpen,
  sftpLstat,
  sftpMkdirRecursive,
  sftpParentPath,
  sftpStat,
  sftpUnlinkAttempt,
  shouldFallbackFromSftp,
  toSftpPath,
  wrapSftpError,
  type SftpBasicStat,
} from "./transfer.js";

const { OPEN_MODE } = ssh2.utils.sftp;

const DEFAULT_MAX_DIRECT_READ_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_MAX_DIRECT_EDIT_BYTES = 32 * 1024 * 1024; // 32 MiB
const DEFAULT_MAX_READ_LINES = 800;
const DEFAULT_MAX_OUTPUT_CHARS = 120_000;
const SFTP_READ_CHUNK_BYTES = 32_768;
const SFTP_READ_CONCURRENCY = 8;
const SFTP_WRITE_CHUNK_BYTES = 65_536;

export type DetectedEol = "lf" | "crlf" | "mixed" | "none";

export interface ReadRemoteFileInput {
  path: string;
  startLine?: number;
  endLine?: number;
  maxLines?: number;
}

export interface ReadRemoteFileResult {
  path: string;
  content: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  sizeBytes: number;
  eol: DetectedEol;
  sha256: string;
  truncated: boolean;
  note?: string;
}

export interface WriteRemoteFileInput {
  path: string;
  content: string;
  overwrite?: boolean;
  createDirs?: boolean;
  mode?: number;
  eol?: "preserve" | "lf" | "crlf";
}

export interface WriteRemoteFileResult {
  path: string;
  bytes: number;
  created: boolean;
  sha256: string;
}

export interface FileEditOperation {
  old_text: string;
  new_text: string;
  replace_all?: boolean;
}

export interface EditRemoteFileInput {
  path: string;
  edits: FileEditOperation[];
  expectedSha256?: string;
  dryRun?: boolean;
}

export interface EditRemoteFileResult {
  path: string;
  dryRun: boolean;
  changed: boolean;
  replacements: number;
  eol: DetectedEol;
  beforeSha256: string;
  afterSha256: string;
  diff: string;
}

function canUseSftpForPath(conn: PooledConnection, remotePath: string): boolean {
  if (!conn.client.withSftp || conn.sftpUnsupported) return false;
  // Windows OpenSSH SFTP root syntax (`/C:/...`) does not address UNC shares (`\\server\share`).
  if (conn.environment.platform === "windows" && remotePath.startsWith("\\\\")) {
    return false;
  }
  return true;
}

function fromSftpResolvedPath(platform: "unix" | "windows", sftpPath: string): string | null {
  if (platform === "unix") {
    return sftpPath.startsWith("/") ? posix.normalize(sftpPath) : null;
  }
  if (/^\/[A-Za-z]:\//.test(sftpPath)) {
    return win32.normalize(sftpPath.slice(1));
  }
  if (/^[A-Za-z]:[\\/]/.test(sftpPath)) {
    return win32.normalize(sftpPath);
  }
  return null;
}

async function sftpCloseQuiet(sftp: SFTPWrapper, handle: Buffer): Promise<void> {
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
      sftp.close(handle, () => finish());
    } catch {
      finish();
    }
  });
}

type SftpBoundedReadOutcome =
  | { kind: "raw"; raw: Buffer }
  | { kind: "large"; size: number };

async function resolveTrueOverflowSize(
  sftp: SFTPWrapper,
  sftpPath: string,
  handle: Buffer,
  observedOffset: number,
  signal?: AbortSignal,
): Promise<number> {
  const fst =
    (await sftpFstat(sftp, handle, signal))
    ?? (await sftpStat(sftp, sftpPath, signal).catch(() => null));
  return Math.max(observedOffset, fst?.size ?? 0);
}

async function sftpReadSequentialStream(
  sftp: SFTPWrapper,
  sftpPath: string,
  remotePath: string,
  maxDirectBytes: number,
  rejectLarge: boolean,
  signal?: AbortSignal,
): Promise<
  | { kind: "large"; size: number }
  | { kind: "raw"; raw: Buffer; preFstat: SftpBasicStat | null; postFstat: SftpBasicStat | null }
> {
  const handle = await runSftpRpc<Buffer>(
    sftp,
    "open",
    (cb) => sftp.open(sftpPath, "r", cb),
    { signal },
  ).catch((err) => {
    throw wrapSftpError("open", err);
  });

  try {
    const preFstat = await sftpFstat(sftp, handle, signal);
    const chunks: Buffer[] = [];
    let offset = 0;
    const scratch = Buffer.alloc(SFTP_READ_CHUNK_BYTES);
    for (;;) {
      const n = await runSftpRpc<number>(
        sftp,
        "read",
        (cb) =>
          sftp.read(
            handle,
            scratch,
            0,
            SFTP_READ_CHUNK_BYTES,
            offset,
            (err, bytesRead) => cb(err, bytesRead ?? 0),
          ),
        { signal },
      ).catch((err) => {
        throw wrapSftpError("read", err);
      });
      if (n === 0) break;
      offset += n;
      if (offset > maxDirectBytes) {
        const trueSize = await resolveTrueOverflowSize(sftp, sftpPath, handle, offset, signal);
        if (rejectLarge) {
          throw new Error(
            `Remote file grew beyond in-memory edit limit (${trueSize} bytes > ${maxDirectBytes} bytes): ${remotePath}`,
          );
        }
        return { kind: "large", size: trueSize };
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    const postFstat = await sftpFstat(sftp, handle, signal);
    return {
      kind: "raw",
      raw: chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, offset),
      preFstat,
      postFstat,
    };
  } finally {
    await sftpCloseQuiet(sftp, handle);
  }
}

async function sftpReadFileBounded(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  remotePath: string,
  options: {
    maxDirectBytes: number;
    rejectLarge?: boolean;
    signal?: AbortSignal;
  },
): Promise<SftpBoundedReadOutcome> {
  const { maxDirectBytes, rejectLarge = false, signal } = options;
  const sftpPath = toSftpPath(platform, remotePath);
  const st = await sftpStat(sftp, sftpPath, signal);
  if (!st) {
    throw new Error(`Remote file not found: ${remotePath}`);
  }
  if (st.isDir) {
    throw new Error(`Remote path is a directory (use ssh_ls instead): ${remotePath}`);
  }
  const fileType = st.mode & 0o170000;
  if (!st.isFile && fileType !== 0) {
    // Fail closed on FIFOs, character/block devices (/dev/zero, /dev/sda), and Unix sockets
    // instead of falling back to unbounded `cat`. (Note: /proc and /sys files report S_IFREG.)
    throw new Error(`Remote path is not a regular file: ${remotePath}`);
  }
  if (st.size > maxDirectBytes) {
    if (rejectLarge) {
      throw new Error(
        `Remote file is too large for in-memory text editing (${st.size} bytes > ${maxDirectBytes} bytes): ${remotePath}`,
      );
    }
    return { kind: "large", size: st.size };
  }

  // Single-chunk and 0-stat files (/proc/cpuinfo, small configs) read sequentially in one pass.
  if (st.size <= SFTP_READ_CHUNK_BYTES) {
    const seq = await sftpReadSequentialStream(
      sftp,
      sftpPath,
      remotePath,
      maxDirectBytes,
      rejectLarge,
      signal,
    );
    return seq.kind === "large" ? seq : { kind: "raw", raw: seq.raw };
  }

  const handle = await runSftpRpc<Buffer>(
    sftp,
    "open",
    (cb) => sftp.open(sftpPath, "r", cb),
    { signal },
  ).catch((err) => {
    throw wrapSftpError("open", err);
  });

  let needsSequentialReread = false;
  try {
    const mainBuf = Buffer.alloc(st.size);
    const rangeCount = Math.ceil(st.size / SFTP_READ_CHUNK_BYTES);
    let nextRangeIdx = 0;
    let earlyEofAt: number | undefined;
    let failed = false;

    const readRangeWorker = async (): Promise<void> => {
      for (;;) {
        if (failed) return;
        const idx = nextRangeIdx++;
        if (idx >= rangeCount) return;
        const rangeStart = idx * SFTP_READ_CHUNK_BYTES;
        if (earlyEofAt !== undefined && rangeStart >= earlyEofAt) return;
        const rangeLen = Math.min(SFTP_READ_CHUNK_BYTES, st.size - rangeStart);
        let filled = 0;
        while (filled < rangeLen && !failed) {
          let n: number;
          try {
            n = await runSftpRpc<number>(
              sftp,
              "read",
              (cb) =>
                sftp.read(
                  handle,
                  mainBuf,
                  rangeStart + filled,
                  rangeLen - filled,
                  rangeStart + filled,
                  (err, bytesRead) => cb(err, bytesRead ?? 0),
                ),
              { signal },
            );
          } catch (err) {
            failed = true;
            throw wrapSftpError("read", err);
          }
          if (n === 0) {
            const hit = rangeStart + filled;
            if (earlyEofAt === undefined || hit < earlyEofAt) {
              earlyEofAt = hit;
            }
            break;
          }
          filled += n;
        }
      }
    };

    const workerCount = Math.min(SFTP_READ_CONCURRENCY, rangeCount);
    await Promise.all(Array.from({ length: workerCount }, () => readRangeWorker()));

    // Detect mid-read shrink or O_TRUNC rewrite across parallel chunks via fstat before trusting mainBuf.
    const postFstat = await sftpFstat(sftp, handle, signal);
    if (
      earlyEofAt !== undefined
      || (postFstat !== null && (postFstat.size < st.size || postFstat.mtime !== st.mtime))
    ) {
      needsSequentialReread = true;
    } else {
      const tailChunks: Buffer[] = [];
      let offset = st.size;
      const scratch = Buffer.alloc(SFTP_READ_CHUNK_BYTES);
      for (;;) {
        const n = await runSftpRpc<number>(
          sftp,
          "read",
          (cb) =>
            sftp.read(
              handle,
              scratch,
              0,
              SFTP_READ_CHUNK_BYTES,
              offset,
              (err, bytesRead) => cb(err, bytesRead ?? 0),
            ),
          { signal },
        ).catch((err) => {
          throw wrapSftpError("read", err);
        });
        if (n === 0) break;
        offset += n;
        if (offset > maxDirectBytes) {
          const trueSize = await resolveTrueOverflowSize(sftp, sftpPath, handle, offset, signal);
          if (rejectLarge) {
            throw new Error(
              `Remote file grew beyond in-memory edit limit (${trueSize} bytes > ${maxDirectBytes} bytes): ${remotePath}`,
            );
          }
          return { kind: "large", size: trueSize };
        }
        tailChunks.push(Buffer.from(scratch.subarray(0, n)));
      }

      if (tailChunks.length === 0) {
        return { kind: "raw", raw: mainBuf };
      }
      return { kind: "raw", raw: Buffer.concat([mainBuf, ...tailChunks], offset) };
    }
  } finally {
    await sftpCloseQuiet(sftp, handle);
  }

  // File shrank or was rewritten mid-parallel-read: take a clean single-stream sequential snapshot.
  void needsSequentialReread;
  const seq = await sftpReadSequentialStream(
    sftp,
    sftpPath,
    remotePath,
    maxDirectBytes,
    rejectLarge,
    signal,
  );
  if (seq.kind === "large") return seq;
  if (
    rejectLarge
    && seq.preFstat
    && seq.postFstat
    && (seq.preFstat.size !== seq.postFstat.size || seq.preFstat.mtime !== seq.postFstat.mtime)
  ) {
    throw new Error(
      `CONFLICT: Remote file ${remotePath} changed concurrently while being read. Re-read the file before editing.`,
    );
  }
  return { kind: "raw", raw: seq.raw };
}

async function sftpWriteFileAtomic(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  remotePath: string,
  content: Buffer,
  options: {
    overwrite: boolean;
    createDirs: boolean;
    mode?: number;
    followSymlinks?: boolean;
    signal?: AbortSignal;
    onMutationStarted?: () => void;
    onOrphanedRemoteTemp?: (tmpSftp: string) => void;
  },
): Promise<{ created: boolean }> {
  const { signal } = options;
  let targetNativePath = remotePath;
  let dstSftp = toSftpPath(platform, targetNativePath);

  if (options.followSymlinks) {
    const linkStat = await sftpLstat(sftp, dstSftp, signal);
    if (linkStat?.isSymbolicLink) {
      try {
        const realSftp = await runSftpRpc<string>(
          sftp,
          "realpath",
          (cb) => sftp.realpath(dstSftp, cb),
          { signal },
        );
        const mapped = realSftp ? fromSftpResolvedPath(platform, realSftp) : null;
        if (mapped) {
          targetNativePath = mapped;
          dstSftp = toSftpPath(platform, targetNativePath);
        }
      } catch {
        // If server does not support REALPATH or link is dangling, proceed with original path check.
      }
    }
  }

  const existingStat = await sftpStat(sftp, dstSftp, signal);
  if (existingStat?.isDir) {
    throw new Error(`Target path is a directory: ${remotePath}`);
  }
  const existingLstat = existingStat ?? (await sftpLstat(sftp, dstSftp, signal));
  const existed = existingLstat !== null;
  if (existed && !options.overwrite) {
    throw new Error(`File already exists: ${remotePath} (pass overwrite=true to replace)`);
  }

  const parent = sftpParentPath(platform, targetNativePath);
  if (parent && parent !== targetNativePath) {
    const parentStat = await sftpStat(sftp, toSftpPath(platform, parent), signal);
    if (parentStat && !parentStat.isDir) {
      throw new Error(`Remote path exists and is not a directory: ${parent}`);
    }
    if (!parentStat) {
      if (options.createDirs) {
        options.onMutationStarted?.();
        await sftpMkdirRecursive(sftp, platform, parent, signal);
      } else {
        throw new Error(`Parent directory does not exist: ${parent}`);
      }
    }
  }

  const explicitMode =
    platform === "unix" && options.mode !== undefined
      ? options.mode & 0o7777
      : undefined;
  const preservedMode =
    platform === "unix" && explicitMode === undefined && existingStat
      ? existingStat.mode & 0o7777
      : undefined;

  const base = sftpBaseName(platform, targetNativePath);
  const token = randomBytes(8).toString("hex");
  const tmpNative =
    platform === "windows"
      ? win32.join(parent, `.${base}.ssh-mcp-tmp.${token}`)
      : posix.join(parent, `.${base}.ssh-mcp-tmp.${token}`);
  const tmpSftp = toSftpPath(platform, tmpNative);

  options.onMutationStarted?.();

  let openDispatched = false;
  let handle: Buffer | undefined;
  let handleClosed = false;
  try {
    openDispatched = true;
    handle = await runSftpRpc<Buffer>(
      sftp,
      "open",
      (cb) =>
        sftp.open(
          tmpSftp,
          OPEN_MODE.WRITE | OPEN_MODE.CREAT | OPEN_MODE.EXCL,
          explicitMode ?? preservedMode ?? 0o666,
          cb,
        ),
      { signal },
    ).catch((err) => {
      throw wrapSftpError("open", err);
    });

    let offset = 0;
    while (offset < content.length) {
      const chunkLen = Math.min(SFTP_WRITE_CHUNK_BYTES, content.length - offset);
      await runSftpRpc<void>(
        sftp,
        "write",
        (cb) => sftp.write(handle!, content, offset, chunkLen, offset, (err) => cb(err)),
        { signal },
      ).catch((err) => {
        throw wrapSftpError("write", err);
      });
      offset += chunkLen;
    }

    await runSftpRpc<void>(sftp, "close", (cb) => sftp.close(handle!, cb), { signal }).catch(
      (err) => {
        throw wrapSftpError("close", err);
      },
    );
    handleClosed = true;

    // Apply chmod explicitly after close so user umask does not mask explicit/preserved mode bits.
    if (explicitMode !== undefined) {
      await runSftpRpc<void>(
        sftp,
        "chmod",
        (cb) => sftp.chmod(tmpSftp, explicitMode, cb),
        { signal },
      ).catch((err) => {
        throw wrapSftpError("chmod", err);
      });
    } else if (preservedMode !== undefined) {
      await sftpChmodQuiet(sftp, tmpSftp, preservedMode);
    }

    await sftpAtomicRename(sftp, tmpSftp, dstSftp, options.overwrite, signal);
    return { created: !existed };
  } catch (error) {
    if (handle && !handleClosed) {
      await sftpCloseQuiet(sftp, handle);
      handleClosed = true;
    }
    if (openDispatched && !isPreservedTempError(error)) {
      if (!signal?.aborted && sftpIsOpen(sftp)) {
        const unlinkErr = await sftpUnlinkAttempt(sftp, tmpSftp, 2_000);
        const code = (unlinkErr as (Error & { code?: number }) | null)?.code;
        if (unlinkErr && code !== 2 && !/no such file/i.test(unlinkErr.message)) {
          options.onOrphanedRemoteTemp?.(tmpSftp);
        }
      } else {
        options.onOrphanedRemoteTemp?.(tmpSftp);
      }
    }
    throw error;
  }
}

async function writeFileSftpFirst(
  conn: PooledConnection,
  remotePath: string,
  buf: Buffer,
  options: {
    overwrite: boolean;
    createDirs: boolean;
    mode?: number;
    followSymlinks?: boolean;
  },
  signal?: AbortSignal,
): Promise<{ created: boolean }> {
  if (canUseSftpForPath(conn, remotePath)) {
    let mutationStarted = false;
    let orphanedRemoteTmpSftp: string | undefined;
    try {
      return await conn.client.withSftp!(
        (sftp) =>
          sftpWriteFileAtomic(sftp, conn.environment.platform, remotePath, buf, {
            overwrite: options.overwrite,
            createDirs: options.createDirs,
            mode: options.mode,
            followSymlinks: options.followSymlinks,
            signal,
            onMutationStarted: () => {
              mutationStarted = true;
            },
            onOrphanedRemoteTemp: (tmp) => {
              orphanedRemoteTmpSftp = tmp;
            },
          }),
        signal,
      );
    } catch (error) {
      if (orphanedRemoteTmpSftp) {
        await cleanupRemoteTempFallback(conn, orphanedRemoteTmpSftp);
      }
      markSftpUnsupportedIfPermanent(conn, error);
      if (signal?.aborted || mutationStarted || !shouldFallbackFromSftp(error)) {
        throw error;
      }
    }
  }

  return conn.adapter.writeFileAtomic(
    remotePath,
    buf,
    {
      overwrite: options.overwrite,
      createDirs: options.createDirs,
      mode: options.mode,
      followSymlinks: options.followSymlinks,
    },
    signal,
  );
}

async function readRawFileSftpFirst(
  conn: PooledConnection,
  remotePath: string,
  maxDirectBytes: number,
  rejectLarge: boolean,
  signal?: AbortSignal,
): Promise<SftpBoundedReadOutcome | null> {
  if (!canUseSftpForPath(conn, remotePath)) return null;
  try {
    return await conn.client.withSftp!(
      (sftp) =>
        sftpReadFileBounded(sftp, conn.environment.platform, remotePath, {
          maxDirectBytes,
          rejectLarge,
          signal,
        }),
      signal,
    );
  } catch (error) {
    markSftpUnsupportedIfPermanent(conn, error);
    if (!signal?.aborted && shouldFallbackFromSftp(error)) {
      return null;
    }
    throw error;
  }
}

export function sha256Buffer(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

export function isLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8_192);
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i++) {
    const byte = buf[i]!;
    if (byte === 0) return true;
    if (byte < 7 || (byte > 14 && byte < 32 && byte !== 27)) {
      suspicious++;
    }
  }
  return sampleLen > 0 && suspicious / sampleLen > 0.3;
}

export function detectEol(text: string): DetectedEol {
  let crlf = 0;
  let lf = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") {
      if (i > 0 && text[i - 1] === "\r") crlf++;
      else lf++;
    }
  }
  if (crlf === 0 && lf === 0) return "none";
  if (crlf > 0 && lf === 0) return "crlf";
  if (lf > 0 && crlf === 0) return "lf";
  return "mixed";
}

export function applyEol(text: string, eol: "lf" | "crlf"): string {
  const normalized = text.replace(/\r\n/g, "\n");
  return eol === "crlf" ? normalized.replace(/\n/g, "\r\n") : normalized;
}

function formatNumberedLines(lines: readonly string[], startLine: number): string {
  const endLine = startLine + lines.length - 1;
  const width = Math.max(1, String(endLine).length);
  return lines
    .map((line, idx) => `${String(startLine + idx).padStart(width, " ")}: ${line}`)
    .join("\n");
}

export function applyEditsInMemory(
  rawText: string,
  edits: readonly FileEditOperation[],
): {
  updatedText: string;
  eol: DetectedEol;
  replacements: number;
  changed: boolean;
} {
  if (edits.length === 0) {
    throw new Error("edits array must contain at least one edit");
  }
  const eol = detectEol(rawText);
  let working = rawText.replace(/\r\n/g, "\n");
  let totalReplacements = 0;

  for (let idx = 0; idx < edits.length; idx++) {
    const edit = edits[idx]!;
    const oldNorm = edit.old_text.replace(/\r\n/g, "\n");
    const newNorm = edit.new_text.replace(/\r\n/g, "\n");
    if (!oldNorm) {
      throw new Error(`Edit #${idx + 1}: old_text cannot be empty`);
    }

    // Count occurrences
    let count = 0;
    let searchFrom = 0;
    while (true) {
      const pos = working.indexOf(oldNorm, searchFrom);
      if (pos === -1) break;
      count++;
      searchFrom = pos + oldNorm.length;
    }

    if (count === 0) {
      throw new Error(
        `Edit #${idx + 1}: old_text was not found in remote file. `
          + "Re-read the file to verify exact content and whitespace.",
      );
    }
    if (count > 1 && !edit.replace_all) {
      throw new Error(
        `Edit #${idx + 1}: old_text matched ${count} occurrences. `
          + "Provide more surrounding context to make the match unique, or set replace_all=true.",
      );
    }

    if (edit.replace_all) {
      working = working.split(oldNorm).join(newNorm);
      totalReplacements += count;
    } else {
      const pos = working.indexOf(oldNorm);
      working = working.slice(0, pos) + newNorm + working.slice(pos + oldNorm.length);
      totalReplacements += 1;
    }
  }

  const finalText = eol === "crlf" ? working.replace(/\n/g, "\r\n") : working;
  return {
    updatedText: finalText,
    eol,
    replacements: totalReplacements,
    changed: finalText !== rawText,
  };
}

async function readLargeRemoteFileSlice(
  conn: PooledConnection,
  remotePath: string,
  fileSize: number,
  input: ReadRemoteFileInput,
  maxLines: number,
  signal?: AbortSignal,
): Promise<ReadRemoteFileResult> {
  const startLine = Math.max(1, input.startLine ?? 1);
  const requestedEnd = input.endLine ?? startLine + maxLines - 1;
  const clampedEnd = Math.min(requestedEnd, startLine + maxLines - 1);
  const [ranged, digest] = await Promise.all([
    conn.adapter.readFileLines(remotePath, startLine, clampedEnd, signal),
    conn.adapter.sha256(remotePath, signal),
  ]);
  if (isLikelyBinary(Buffer.from(ranged.text, "utf8"))) {
    throw new Error(
      `Remote file appears to be binary (${fileSize} bytes): ${remotePath}. Use ssh_download instead.`,
    );
  }
  const lines = ranged.text.length === 0
    ? []
    : ranged.text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  const eol = detectEol(ranged.text);
  const numbered = lines.length > 0 ? formatNumberedLines(lines, ranged.startLine) : "";
  const truncated =
    ranged.endLine < ranged.totalLines || numbered.length > DEFAULT_MAX_OUTPUT_CHARS;
  const content = numbered.length > DEFAULT_MAX_OUTPUT_CHARS
    ? `${numbered.slice(0, DEFAULT_MAX_OUTPUT_CHARS)}\n... [truncated]`
    : numbered;
  return {
    path: remotePath,
    content,
    startLine: ranged.startLine,
    endLine: ranged.endLine,
    totalLines: ranged.totalLines,
    sizeBytes: fileSize,
    eol,
    sha256: digest,
    truncated,
    note:
      `Large file (${fileSize} bytes) sliced remotely. Pass start_line/end_line to read other ranges, or use ssh_download.`,
  };
}

export async function readRemoteFile(
  conn: PooledConnection,
  input: ReadRemoteFileInput,
  signal?: AbortSignal,
): Promise<ReadRemoteFileResult> {
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );
  const maxLines = Math.max(1, Math.min(2_000, input.maxLines ?? DEFAULT_MAX_READ_LINES));

  // Prefer SFTP on ssh2 connections: avoids spawning 2 remote shell processes (`stat` + `cat`)
  // and eliminates premature `exec` channel close truncation on Go/K8s SSH bastion proxies.
  let raw: Buffer | undefined;
  const sftpOutcome = await readRawFileSftpFirst(
    conn,
    remotePath,
    DEFAULT_MAX_DIRECT_READ_BYTES,
    false,
    signal,
  );
  if (sftpOutcome) {
    if (sftpOutcome.kind === "large") {
      return readLargeRemoteFileSlice(
        conn,
        remotePath,
        sftpOutcome.size,
        input,
        maxLines,
        signal,
      );
    }
    raw = sftpOutcome.raw;
  } else {
    const st = await conn.adapter.stat(remotePath, signal);
    if (!st.exists) {
      throw new Error(`Remote file not found: ${remotePath}`);
    }
    if (st.type === "directory") {
      throw new Error(`Remote path is a directory (use ssh_ls instead): ${remotePath}`);
    }
    if (st.type === "other") {
      throw new Error(`Remote path is not a regular file: ${remotePath}`);
    }
    if (st.size > DEFAULT_MAX_DIRECT_READ_BYTES) {
      return readLargeRemoteFileSlice(conn, remotePath, st.size, input, maxLines, signal);
    }
    raw = await conn.adapter.readFileRaw(remotePath, signal);
  }

  if (isLikelyBinary(raw)) {
    throw new Error(
      `Remote file appears to be binary (${raw.length} bytes): ${remotePath}. Use ssh_download instead.`,
    );
  }
  const digest = sha256Buffer(raw);
  const text = raw.toString("utf8");
  const eol = detectEol(text);

  if (text.length === 0) {
    return {
      path: remotePath,
      content: "",
      startLine: 0,
      endLine: 0,
      totalLines: 0,
      sizeBytes: raw.length,
      eol,
      sha256: digest,
      truncated: false,
    };
  }

  const normalized = text.replace(/\r\n/g, "\n");
  const allLines = normalized.endsWith("\n")
    ? normalized.slice(0, -1).split("\n")
    : normalized.split("\n");
  const totalLines = allLines.length;

  const startLine = Math.max(1, Math.min(input.startLine ?? 1, totalLines));
  const requestedEnd = input.endLine ?? totalLines;
  const endLine = Math.max(
    startLine,
    Math.min(totalLines, requestedEnd, startLine + maxLines - 1),
  );
  const slice = allLines.slice(startLine - 1, endLine);
  let numbered = formatNumberedLines(slice, startLine);
  let truncated = endLine < totalLines;
  if (numbered.length > DEFAULT_MAX_OUTPUT_CHARS) {
    numbered = `${numbered.slice(0, DEFAULT_MAX_OUTPUT_CHARS)}\n... [output truncated at ${DEFAULT_MAX_OUTPUT_CHARS} chars]`;
    truncated = true;
  }

  return {
    path: remotePath,
    content: numbered,
    startLine,
    endLine,
    totalLines,
    sizeBytes: raw.length,
    eol,
    sha256: digest,
    truncated,
  };
}

export async function writeRemoteFile(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: WriteRemoteFileInput,
  signal?: AbortSignal,
): Promise<WriteRemoteFileResult> {
  pool.assertWritable(conn, "ssh_write");
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );
  const text =
    input.eol === "lf" || input.eol === "crlf"
      ? applyEol(input.content, input.eol)
      : input.content;
  const buf = Buffer.from(text, "utf8");
  const digest = sha256Buffer(buf);

  const result = await pool.withFileLock(conn.key, remotePath, () =>
    writeFileSftpFirst(
      conn,
      remotePath,
      buf,
      {
        overwrite: input.overwrite === true,
        createDirs: input.createDirs !== false,
        mode: input.mode,
      },
      signal,
    ),
  );

  return {
    path: remotePath,
    bytes: buf.length,
    created: result.created,
    sha256: digest,
  };
}

export async function editRemoteFile(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: EditRemoteFileInput,
  signal?: AbortSignal,
): Promise<EditRemoteFileResult> {
  if (!input.dryRun) {
    pool.assertWritable(conn, "ssh_edit");
  }
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );

  return pool.withFileLock(conn.key, remotePath, async () => {
    const sftpOutcome = await readRawFileSftpFirst(
      conn,
      remotePath,
      DEFAULT_MAX_DIRECT_EDIT_BYTES,
      true,
      signal,
    );
    let raw: Buffer;
    if (sftpOutcome && sftpOutcome.kind === "raw") {
      raw = sftpOutcome.raw;
    } else {
      const st = await conn.adapter.stat(remotePath, signal);
      if (!st.exists) {
        throw new Error(`Remote file not found: ${remotePath}`);
      }
      if (st.type === "directory") {
        throw new Error(`Remote path is a directory (use ssh_ls instead): ${remotePath}`);
      }
      if (st.type === "other") {
        throw new Error(`Remote path is not a regular file: ${remotePath}`);
      }
      if (st.size > DEFAULT_MAX_DIRECT_EDIT_BYTES) {
        throw new Error(
          `Remote file is too large for in-memory text editing (${st.size} bytes > ${DEFAULT_MAX_DIRECT_EDIT_BYTES} bytes): ${remotePath}`,
        );
      }
      raw = await conn.adapter.readFileRaw(remotePath, signal);
    }

    if (isLikelyBinary(raw)) {
      throw new Error(`Refusing to text-edit binary file: ${remotePath}`);
    }
    const beforeSha256 = sha256Buffer(raw);
    if (
      input.expectedSha256
      && input.expectedSha256.trim().toLowerCase() !== beforeSha256
    ) {
      throw new Error(
        `CONFLICT: Remote file ${remotePath} changed since it was read `
          + `(expected sha256=${input.expectedSha256.trim().toLowerCase()}, actual=${beforeSha256}). `
          + "Re-read the file before editing.",
      );
    }

    const beforeText = raw.toString("utf8");
    const applied = applyEditsInMemory(beforeText, input.edits);
    const afterBuf = Buffer.from(applied.updatedText, "utf8");
    const afterSha256 = sha256Buffer(afterBuf);
    const diff = createTwoFilesPatch(
      remotePath,
      remotePath,
      beforeText.replace(/\r\n/g, "\n"),
      applied.updatedText.replace(/\r\n/g, "\n"),
      "before",
      "after",
      { context: 3 },
    );

    if (!input.dryRun && applied.changed) {
      await writeFileSftpFirst(
        conn,
        remotePath,
        afterBuf,
        { overwrite: true, createDirs: false, followSymlinks: true },
        signal,
      );
    }

    return {
      path: remotePath,
      dryRun: Boolean(input.dryRun),
      changed: applied.changed,
      replacements: applied.replacements,
      eol: applied.eol,
      beforeSha256,
      afterSha256,
      diff,
    };
  });
}
