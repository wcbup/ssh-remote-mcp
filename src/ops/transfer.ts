import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { lstat, mkdir, readdir, readFile, rename, unlink } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, win32 } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { SFTPWrapper } from "ssh2";
import { expandLocalPath, resolveExplicitRemotePath } from "../config/target.js";
import type { ConnectionPool, PooledConnection } from "../transport/pool.js";
import { SftpUnavailableError } from "../transport/types.js";

export interface UploadInput {
  localPath: string;
  remotePath: string;
  recursive?: boolean;
  overwrite?: boolean;
  exclude?: string[];
  verifyChecksum?: boolean;
  preservePermissions?: boolean;
}

export interface DownloadInput {
  remotePath: string;
  localPath: string;
  recursive?: boolean;
  overwrite?: boolean;
  exclude?: string[];
  verifyChecksum?: boolean;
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

/** Convert a remote native path into SFTP path syntax (Windows OpenSSH SFTP accepts `/C:/...` or `C:/...`). */
function toSftpPath(platform: "unix" | "windows", nativePath: string): string {
  if (platform === "unix") return nativePath;
  const slash = nativePath.replace(/\\/g, "/");
  if (/^[A-Za-z]:\//.test(slash)) return `/${slash}`;
  return slash;
}

function sftpParentPath(platform: "unix" | "windows", nativePath: string): string {
  return platform === "windows" ? win32.dirname(nativePath) : posix.dirname(nativePath);
}

function sftpBaseName(platform: "unix" | "windows", nativePath: string): string {
  return platform === "windows" ? win32.basename(nativePath) : posix.basename(nativePath);
}

function sftpStat(sftp: SFTPWrapper, path: string): Promise<{ isDir: boolean; isFile: boolean; size: number; mode: number } | null> {
  return new Promise((resolvePromise, reject) => {
    sftp.stat(path, (err, stats) => {
      if (err) {
        const code = (err as Error & { code?: number }).code;
        if (code === 2 || /no such file/i.test(err.message)) {
          resolvePromise(null);
          return;
        }
        reject(err);
        return;
      }
      resolvePromise({
        isDir: stats.isDirectory(),
        isFile: stats.isFile(),
        size: stats.size,
        mode: stats.mode,
      });
    });
  });
}

async function sftpMkdirRecursive(sftp: SFTPWrapper, platform: "unix" | "windows", nativeDir: string): Promise<void> {
  const targetSftp = toSftpPath(platform, nativeDir);
  const existing = await sftpStat(sftp, targetSftp);
  if (existing) {
    if (!existing.isDir) throw new Error(`Remote path exists and is not a directory: ${nativeDir}`);
    return;
  }
  const parent = sftpParentPath(platform, nativeDir);
  if (parent && parent !== nativeDir) {
    await sftpMkdirRecursive(sftp, platform, parent);
  }
  await new Promise<void>((resolvePromise, reject) => {
    sftp.mkdir(targetSftp, (err) => {
      if (err) {
        // Ignore race where directory already exists
        sftpStat(sftp, targetSftp)
          .then((st) => (st?.isDir ? resolvePromise() : reject(err)))
          .catch(() => reject(err));
        return;
      }
      resolvePromise();
    });
  });
}

async function sftpAtomicRename(
  sftp: SFTPWrapper,
  tmpSftp: string,
  dstSftp: string,
  overwrite: boolean,
): Promise<void> {
  if (!overwrite) {
    await new Promise<void>((resolvePromise, reject) => {
      sftp.rename(tmpSftp, dstSftp, (err) => (err ? reject(err) : resolvePromise()));
    });
    return;
  }

  // Prefer OpenSSH's atomic posix-rename@openssh.com extension when available.
  const extRename = (sftp as SFTPWrapper & {
    ext_openssh_rename?: (src: string, dest: string, cb: (err?: Error | null) => void) => boolean;
  }).ext_openssh_rename;

  if (typeof extRename === "function") {
    const extOk = await new Promise<boolean>((resolvePromise) => {
      try {
        extRename.call(sftp, tmpSftp, dstSftp, (err) => {
          resolvePromise(!err);
        });
      } catch {
        resolvePromise(false);
      }
    });
    if (extOk) return;
  }

  // Fallback for non-OpenSSH SFTP servers: try direct rename, then unlink + rename.
  try {
    await new Promise<void>((resolvePromise, reject) => {
      sftp.rename(tmpSftp, dstSftp, (err) => (err ? reject(err) : resolvePromise()));
    });
  } catch {
    await new Promise<void>((resolvePromise) => {
      sftp.unlink(dstSftp, () => resolvePromise());
    });
    await new Promise<void>((resolvePromise, reject) => {
      sftp.rename(tmpSftp, dstSftp, (err) => (err ? reject(err) : resolvePromise()));
    });
  }
}

async function sftpUnlinkQuiet(sftp: SFTPWrapper, path: string): Promise<void> {
  await new Promise<void>((resolvePromise) => {
    sftp.unlink(path, () => resolvePromise());
  });
}

async function sftpUploadSingleFile(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  localFile: string,
  remoteFile: string,
  options: { overwrite: boolean; preservePermissions?: boolean },
): Promise<{ bytes: number; sha256: string }> {
  const dstSftp = toSftpPath(platform, remoteFile);
  const existing = await sftpStat(sftp, dstSftp);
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
    await sftpMkdirRecursive(sftp, platform, parent);
  }

  const localStat = await lstat(localFile);
  const token = randomBytes(8).toString("hex");
  const base = sftpBaseName(platform, remoteFile);
  const tmpNative = platform === "windows"
    ? win32.join(parent, `.${base}.ssh-mcp-up.${token}`)
    : posix.join(parent, `.${base}.ssh-mcp-up.${token}`);
  const tmpSftp = toSftpPath(platform, tmpNative);

  const hash = createHash("sha256");
  let bytes = 0;
  const tap = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      bytes += chunk.length;
      hash.update(chunk);
      cb(null, chunk);
    },
  });

  try {
    const mode =
      platform === "unix"
        ? options.preservePermissions
          ? localStat.mode & 0o777
          : existing
            ? existing.mode & 0o777
            : undefined
        : undefined;
    const writeStream = sftp.createWriteStream(tmpSftp, mode !== undefined ? { mode } : undefined);
    await pipeline(createReadStream(localFile), tap, writeStream);
    await sftpAtomicRename(sftp, tmpSftp, dstSftp, options.overwrite);
    return { bytes, sha256: hash.digest("hex") };
  } catch (error) {
    await sftpUnlinkQuiet(sftp, tmpSftp);
    throw error;
  }
}

async function sftpDownloadSingleFile(
  sftp: SFTPWrapper,
  platform: "unix" | "windows",
  remoteFile: string,
  localFile: string,
  options: { overwrite: boolean },
): Promise<{ bytes: number; sha256: string }> {
  const srcSftp = toSftpPath(platform, remoteFile);
  const remoteStat = await sftpStat(sftp, srcSftp);
  if (!remoteStat) {
    throw new Error(`Remote file not found: ${remoteFile}`);
  }
  if (remoteStat.isDir) {
    throw new Error(`Remote path is a directory (pass recursive=true to download directory): ${remoteFile}`);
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
  const hash = createHash("sha256");
  let bytes = 0;
  const tap = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      bytes += chunk.length;
      hash.update(chunk);
      cb(null, chunk);
    },
  });

  try {
    await pipeline(sftp.createReadStream(srcSftp), tap, createWriteStream(tmpLocal));
    await rename(tmpLocal, localFile);
    return { bytes, sha256: hash.digest("hex") };
  } catch (error) {
    await unlink(tmpLocal).catch(() => {});
    throw error;
  }
}

async function collectLocalFiles(
  rootDir: string,
  excludes: readonly string[] | undefined,
  warnings: string[],
): Promise<Array<{ absPath: string; relPosix: string }>> {
  const files: Array<{ absPath: string; relPosix: string }> = [];
  const walk = async (currentDir: string, relPrefix: string) => {
    const entries = await readdir(currentDir);
    entries.sort();
    for (const name of entries) {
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
        files.push({ absPath: abs, relPosix: rel });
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
): Promise<Array<{ remoteNative: string; relPosix: string }>> {
  const files: Array<{ remoteNative: string; relPosix: string }> = [];
  const walk = async (currentNative: string, relPrefix: string) => {
    const sftpDir = toSftpPath(platform, currentNative);
    const list = await new Promise<Array<{ filename: string; attrs: { mode: number } }>>(
      (resolvePromise, reject) => {
        sftp.readdir(sftpDir, (err, entries) => (err ? reject(err) : resolvePromise(entries)));
      },
    );
    list.sort((a, b) => a.filename.localeCompare(b.filename));
    for (const entry of list) {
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
        files.push({ remoteNative: childNative, relPosix: rel });
      }
    }
  };
  await walk(rootNative, "");
  return files;
}

async function hashLocalFile(filePath: string): Promise<string> {
  const hash = createHash("sha256");
  const stream = createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk as Buffer);
  }
  return hash.digest("hex");
}

function shouldFallbackFromSftp(error: unknown): boolean {
  if (error instanceof SftpUnavailableError) return true;
  const msg = error instanceof Error ? error.message : String(error);
  return /sftp subsystem|does not support native sftp|channel open failure/i.test(msg);
}

export async function uploadToRemote(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: UploadInput,
  signal?: AbortSignal,
): Promise<TransferResult> {
  pool.assertWritable(conn, "ssh_upload");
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
    throw new Error(`Local path is a directory: ${localPath}. Pass recursive=true to upload directories.`);
  }

  // Try SFTP first when supported by the active transport.
  if (conn.client.withSftp) {
    try {
      const sftpResult = await conn.client.withSftp(async (sftp) => {
        if (!isDir) {
          const single = await sftpUploadSingleFile(
            sftp,
            conn.environment.platform,
            localPath,
            remotePath,
            { overwrite, preservePermissions: input.preservePermissions },
          );
          return {
            files: 1,
            bytes: single.bytes,
            sha256: single.sha256,
          };
        }

        const localFiles = await collectLocalFiles(localPath, input.exclude, warnings);
        await sftpMkdirRecursive(sftp, conn.environment.platform, remotePath);
        let totalBytes = 0;
        for (const item of localFiles) {
          const dst = joinRemotePath(conn.environment.platform, remotePath, item.relPosix);
          const r = await sftpUploadSingleFile(
            sftp,
            conn.environment.platform,
            item.absPath,
            dst,
            { overwrite, preservePermissions: input.preservePermissions },
          );
          totalBytes += r.bytes;
        }
        return { files: localFiles.length, bytes: totalBytes, sha256: undefined };
      }, signal);

      let checksumVerified: boolean | undefined;
      if (!isDir && verifyChecksum && sftpResult.sha256) {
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
      if (!shouldFallbackFromSftp(error)) throw error;
      warnings.push(
        `SFTP unavailable (${error instanceof Error ? error.message : String(error)}); fell back to SSH pipe transfer.`,
      );
    }
  }

  // Pipe fallback (handles BusyBox/OpenWrt without sftp-server and OpenSSH CLI transport)
  if (!isDir) {
    const content = await readFile(localPath);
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

  const localFiles = await collectLocalFiles(localPath, input.exclude, warnings);
  await conn.adapter.mkdir(remotePath, signal);
  let totalBytes = 0;
  for (const item of localFiles) {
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

  if (conn.client.withSftp) {
    try {
      const sftpResult = await conn.client.withSftp(async (sftp) => {
        if (!isDir) {
          const single = await sftpDownloadSingleFile(
            sftp,
            conn.environment.platform,
            remotePath,
            localPath,
            { overwrite },
          );
          return { files: 1, bytes: single.bytes, sha256: single.sha256 };
        }

        const remoteFiles = await collectRemoteFilesSftp(
          sftp,
          conn.environment.platform,
          remotePath,
          input.exclude,
          warnings,
        );
        await mkdir(localPath, { recursive: true });
        let totalBytes = 0;
        for (const item of remoteFiles) {
          const safeLocalDest = assertSafeLocalDestination(localPath, item.relPosix);
          const r = await sftpDownloadSingleFile(
            sftp,
            conn.environment.platform,
            item.remoteNative,
            safeLocalDest,
            { overwrite },
          );
          totalBytes += r.bytes;
        }
        return { files: remoteFiles.length, bytes: totalBytes, sha256: undefined };
      }, signal);

      let checksumVerified: boolean | undefined;
      if (!isDir && verifyChecksum && sftpResult.sha256) {
        const remoteDigest = await conn.adapter.sha256(remotePath, signal);
        if (remoteDigest !== sftpResult.sha256) {
          await unlink(localPath).catch(() => {});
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
      if (!shouldFallbackFromSftp(error)) throw error;
      warnings.push(
        `SFTP unavailable (${error instanceof Error ? error.message : String(error)}); fell back to SSH pipe transfer.`,
      );
    }
  }

  // Pipe fallback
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
    const parent = dirname(localPath);
    await mkdir(parent, { recursive: true });
    const tmpLocal = join(parent, `.${basename(localPath)}.ssh-mcp-dl.${randomBytes(8).toString("hex")}`);
    try {
      const ws = createWriteStream(tmpLocal);
      await new Promise<void>((res, rej) => {
        ws.on("error", rej);
        ws.on("finish", res);
        ws.end(buf);
      });
      await rename(tmpLocal, localPath);
    } catch (error) {
      await unlink(tmpLocal).catch(() => {});
      throw error;
    }

    const localDigest = await hashLocalFile(localPath);
    let checksumVerified: boolean | undefined;
    if (verifyChecksum) {
      const remoteDigest = await conn.adapter.sha256(remotePath, signal);
      if (remoteDigest !== localDigest) {
        await unlink(localPath).catch(() => {});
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
    if (entry.isDirectory) continue;
    if (matchesExcludePatterns(entry.path, input.exclude)) continue;
    const safeLocalDest = assertSafeLocalDestination(localPath, entry.path);
    const remoteFile = joinRemotePath(conn.environment.platform, remotePath, entry.path);
    const buf = await conn.adapter.readFileRaw(remoteFile, signal);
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
      await rename(tmpLocal, safeLocalDest);
    } catch (error) {
      await unlink(tmpLocal).catch(() => {});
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
