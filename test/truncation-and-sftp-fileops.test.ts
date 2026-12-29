import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { SFTPWrapper, Stats } from "ssh2";
import { afterEach, describe, expect, it, vi } from "vitest";
import { UnixAdapter } from "../src/adapters/unix.js";
import {
  buildPowerShellExecution,
  MAX_ENCODED_POWERSHELL_CHARS,
  runPowerShellPlan,
  WindowsAdapter,
} from "../src/adapters/windows.js";
import { classifyError } from "../src/errors.js";
import { editRemoteFile, readRemoteFile, writeRemoteFile } from "../src/ops/file-ops.js";
import { sftpAtomicRename } from "../src/ops/transfer.js";
import { SshCompletionFrameFilter } from "../src/transport/completion.js";
import { createSshTransport } from "../src/transport/factory.js";
import { ConnectionPool, type PooledConnection } from "../src/transport/pool.js";
import {
  SftpUnavailableError,
  Ssh2CompatibilityError,
  type SshExecutor,
  type SshRemoteClient,
  type SshRunOptions,
  type SshRunResult,
} from "../src/transport/types.js";

const GIT_SH = "C:\\Program Files\\Git\\bin\\sh.exe";
const HAS_POSIX_SH = process.platform !== "win32" || existsSync(GIT_SH);
const IS_WIN = process.platform === "win32";

const tmpDirs: string[] = [];
function makeTmpDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-trunc-test-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

function toPosixPath(winOrPosix: string): string {
  if (process.platform !== "win32") return winOrPosix;
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(winOrPosix);
  if (!m) return winOrPosix.replace(/\\/g, "/");
  return `/${m[1]!.toLowerCase()}/${m[2]!.replace(/\\/g, "/")}`;
}

interface FaultRule {
  remaining: number;
  truncateStdoutBytes?: number;
  recoverWhenDrainHoldPresent?: boolean;
  truncateStdinBytes?: number;
  removeStagedScript?: boolean;
  corruptStagedScript?: boolean;
}

function decodeEncodedPowerShellBody(encoded: string): string {
  const outer = Buffer.from(encoded, "base64").toString("utf16le");
  const gzipMatch = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(outer);
  if (gzipMatch && outer.includes("GzipStream")) {
    try {
      return gunzipSync(Buffer.from(gzipMatch[1]!, "base64")).toString("utf8");
    } catch {
      return outer;
    }
  }
  return outer;
}

function createFaultInjectingPosixExecutor(getFault: () => FaultRule | undefined): {
  executor: SshExecutor;
  callCount: () => number;
} {
  const shBin = process.platform === "win32" ? GIT_SH : "/bin/sh";
  let calls = 0;

  const run = (command: string, options: SshRunOptions = {}): Promise<SshRunResult> => {
    calls++;
    const fault = getFault();
    const applyFault = Boolean(fault && fault.remaining > 0);
    if (applyFault && fault) {
      fault.remaining--;
    }

    return new Promise((resolvePromise, reject) => {
      const child = spawn(shBin, ["-c", command], {
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];

      child.stdout.on("data", (d: Buffer) => stdout.push(d));
      child.stderr.on("data", (d: Buffer) => stderr.push(d));
      child.on("error", reject);
      child.on("close", (code) => {
        let out = Buffer.concat(stdout);
        if (applyFault && fault?.truncateStdoutBytes !== undefined) {
          const hasDrainHold = command.includes("sleep 0.05");
          if (!(fault.recoverWhenDrainHoldPresent && hasDrainHold)) {
            out = out.subarray(0, Math.min(out.length, fault.truncateStdoutBytes));
          }
        }
        resolvePromise({
          stdout: out,
          stderr: Buffer.concat(stderr),
          exitCode: code,
        });
      });

      child.stdin.on("error", () => {});
      if (options.input !== undefined) {
        const buf = Buffer.isBuffer(options.input)
          ? options.input
          : Buffer.from(options.input, "utf8");
        const payload =
          applyFault && fault?.truncateStdinBytes !== undefined
            ? buf.subarray(0, Math.min(buf.length, fault.truncateStdinBytes))
            : buf;
        child.stdin.end(payload);
      } else {
        child.stdin.end();
      }
    });
  };

  return {
    callCount: () => calls,
    executor: {
      run,
      async runChecked(command, options) {
        const res = await run(command, options);
        if (res.exitCode !== 0) {
          throw new Error(
            `SSH command failed (${res.exitCode ?? "signal"}): ${res.stderr.toString("utf8").trim()}`,
          );
        }
        return res;
      },
    },
  };
}

function createFaultInjectingPowerShellExecutor(getFault: () => FaultRule | undefined): {
  executor: SshExecutor;
  callCount: () => number;
  lastCommand: () => string;
  sawNonEmptyStdin: () => boolean;
  stagedFilesSeen: () => string[];
} {
  let calls = 0;
  let lastCmd = "";
  let anyStdinSent = false;
  const seenStaged = new Set<string>();

  const run = (command: string, options: SshRunOptions = {}): Promise<SshRunResult> => {
    calls++;
    lastCmd = command;
    if (options.input !== undefined) {
      const len = Buffer.isBuffer(options.input)
        ? options.input.length
        : Buffer.byteLength(options.input, "utf8");
      if (len > 0) anyStdinSent = true;
    }

    const psMatch = /^(pwsh\.exe|powershell\.exe)\s+(.*)$/i.exec(command.trim());
    if (!psMatch) {
      throw new Error(`Unexpected Windows command: ${command}`);
    }

    const args = psMatch[2]!.split(/\s+/);
    const encIdx = args.findIndex((a) => a.toLowerCase() === "-encodedcommand");
    const outerDecoded =
      encIdx >= 0 && args[encIdx + 1] ? decodeEncodedPowerShellBody(args[encIdx + 1]!) : "";
    const isStagingWriteChunk =
      outerDecoded.includes("WriteAllBytes($__p,$__b)")
      || outerDecoded.includes("[IO.FileMode]::Append");

    const fault = !isStagingWriteChunk ? getFault() : undefined;
    const applyFault = Boolean(fault && fault.remaining > 0);
    if (applyFault && fault) {
      fault.remaining--;
    }

    let stagedDecoded = "";
    const stagedMatch = /'((?:ssh-mcp-ps-)[a-f0-9]+\.gz)'/.exec(outerDecoded);
    if (stagedMatch?.[1]) {
      seenStaged.add(stagedMatch[1]);
    }
    if (
      !isStagingWriteChunk
      && stagedMatch
      && outerDecoded.includes("Missing staged PowerShell control script")
    ) {
      const stagedPath = join(tmpdir(), stagedMatch[1]!);
      if (applyFault && fault?.removeStagedScript) {
        try {
          unlinkSync(stagedPath);
        } catch {}
      } else if (applyFault && fault?.corruptStagedScript) {
        try {
          writeFileSync(stagedPath, Buffer.from([0x00, 0xff, 0x13, 0x37]));
        } catch {}
      } else if (existsSync(stagedPath)) {
        try {
          stagedDecoded = gunzipSync(readFileSync(stagedPath)).toString("utf8");
        } catch {}
      }
    }

    const decodedScript = stagedDecoded || outerDecoded;
    const completionFilter = options.completion
      ? new SshCompletionFrameFilter(options.completion)
      : undefined;

    return new Promise((resolvePromise, reject) => {
      const child = spawn(psMatch[1]!, args, {
        stdio: [options.input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
        windowsHide: true,
      });
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      let completionExitCode: number | null | undefined;

      child.stdout.on("data", (d: Buffer) => stdout.push(d));
      child.stderr.on("data", (d: Buffer) => {
        if (!completionFilter) {
          stderr.push(d);
          return;
        }
        const filtered = completionFilter.push(d);
        if (filtered.data.length > 0) stderr.push(filtered.data);
        if (filtered.completion && completionExitCode === undefined) {
          completionExitCode = filtered.completion.exitCode;
        }
      });
      child.on("error", reject);
      child.on("close", (code) => {
        if (completionFilter) {
          const tail = completionFilter.flush();
          if (tail.length > 0) stderr.push(tail);
        }
        let out = Buffer.concat(stdout);
        if (applyFault && fault?.truncateStdoutBytes !== undefined) {
          const hasDrainHold = decodedScript.includes("Start-Sleep -Milliseconds 50");
          if (!(fault.recoverWhenDrainHoldPresent && hasDrainHold)) {
            out = out.subarray(0, Math.min(out.length, fault.truncateStdoutBytes));
          }
        }
        resolvePromise({
          stdout: out,
          stderr: Buffer.concat(stderr),
          exitCode: completionExitCode !== undefined ? completionExitCode ?? code : code,
        });
      });

      if (options.input !== undefined && child.stdin) {
        child.stdin.on("error", () => {});
        const buf = Buffer.isBuffer(options.input)
          ? options.input
          : Buffer.from(options.input, "utf8");
        const payload =
          applyFault && fault?.truncateStdinBytes !== undefined
            ? buf.subarray(0, Math.min(buf.length, fault.truncateStdinBytes))
            : buf;
        child.stdin.end(payload);
      }
    });
  };

  return {
    callCount: () => calls,
    lastCommand: () => lastCmd,
    sawNonEmptyStdin: () => anyStdinSent,
    stagedFilesSeen: () => [...seenStaged],
    executor: {
      run,
      async runChecked(command, options) {
        const res = await run(command, options);
        if (res.exitCode !== 0) {
          throw new Error(
            `SSH command failed (${res.exitCode ?? "signal"}): ${res.stderr.toString("utf8").trim()}`,
          );
        }
        return res;
      },
    },
  };
}

function makeFakeStats(opts: {
  size: number;
  mode?: number;
  mtime?: number;
  isDir?: boolean;
  isFile?: boolean;
  isSymlink?: boolean;
}): Stats {
  const mode =
    opts.mode
    ?? (opts.isDir ? 0o040755 : opts.isSymlink ? 0o120777 : 0o100644);
  const fileType = mode & 0o170000;
  return {
    mode,
    uid: 0,
    gid: 0,
    size: opts.size,
    atime: 0,
    mtime: opts.mtime ?? 1700000000,
    isDirectory: () => opts.isDir === true || fileType === 0o040000,
    isFile: () =>
      opts.isFile !== undefined ? opts.isFile : fileType === 0o100000,
    isSymbolicLink: () => opts.isSymlink === true || fileType === 0o120000,
    isBlockDevice: () => fileType === 0o060000,
    isCharacterDevice: () => fileType === 0o020000,
    isFIFO: () => fileType === 0o010000,
    isSocket: () => fileType === 0o140000,
  };
}

interface InMemorySftpEntry {
  content: Buffer;
  mode: number;
  mtime?: number;
  reportedStatSize?: number;
  isDir?: boolean;
  symlinkTarget?: string;
  danglingSymlink?: boolean;
}

function createInMemorySftp(options: {
  files: Map<string, InMemorySftpEntry>;
  maxReadSliceBytes?: number;
  umask?: number;
  supportPosixRename?: boolean;
  /** Simulate Go pkg/sftp proxy advertising posix-rename@openssh.com="1" but failing with SSH_FX_FAILURE when dst exists. */
  posixRenameFailsWhenDstExists?: boolean;
  failUnlinkError?: { message: string; code: number };
  failRenameAfterUnlinkError?: Error;
  onPosixRename?: () => void;
  onRead?: (path: string, position: number, len: number) => void;
  delayOpenWriteMs?: number;
}): {
  sftp: SFTPWrapper;
  openHandles: () => number;
} {
  const maxSlice = options.maxReadSliceBytes ?? 32_768;
  const umask = options.umask ?? 0o022;
  let nextHandle = 1;
  let unlinkedAny = false;
  const handles = new Map<string, { path: string; flags: number }>();

  const resolveEntry = (p: string): { path: string; entry: InMemorySftpEntry } | null => {
    const raw = options.files.get(p);
    if (!raw || raw.danglingSymlink) return null;
    if (raw.symlinkTarget) {
      const target = options.files.get(raw.symlinkTarget);
      if (!target || target.danglingSymlink) return null;
      return { path: raw.symlinkTarget, entry: target };
    }
    return { path: p, entry: raw };
  };

  const sftp = {
    outgoing: { state: "open" },
    incoming: { state: "open" },
    readable: true,
    once: () => sftp,
    on: () => sftp,
    removeListener: () => sftp,
    stat(path: string, cb: (err?: Error | null, stats?: Stats) => void) {
      const resolved = resolveEntry(path);
      if (!resolved) {
        const err = Object.assign(new Error("No such file"), { code: 2 });
        queueMicrotask(() => cb(err));
        return;
      }
      const { entry } = resolved;
      queueMicrotask(() =>
        cb(
          null,
          makeFakeStats({
            size: entry.reportedStatSize ?? entry.content.length,
            mode: entry.mode,
            mtime: entry.mtime,
            isDir: entry.isDir,
          }),
        ),
      );
    },
    lstat(path: string, cb: (err?: Error | null, stats?: Stats) => void) {
      const entry = options.files.get(path);
      if (!entry) {
        const err = Object.assign(new Error("No such file"), { code: 2 });
        queueMicrotask(() => cb(err));
        return;
      }
      queueMicrotask(() =>
        cb(
          null,
          makeFakeStats({
            size: entry.reportedStatSize ?? entry.content.length,
            mode: entry.mode,
            mtime: entry.mtime,
            isDir: entry.isDir,
            isSymlink: Boolean(entry.danglingSymlink || entry.symlinkTarget),
          }),
        ),
      );
    },
    fstat(handle: Buffer, cb: (err?: Error | null, stats?: Stats) => void) {
      const h = handles.get(handle.toString("hex"));
      if (!h) {
        queueMicrotask(() => cb(Object.assign(new Error("Invalid handle"), { code: 4 })));
        return;
      }
      const resolved = resolveEntry(h.path);
      if (!resolved) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return;
      }
      const { entry } = resolved;
      queueMicrotask(() =>
        cb(
          null,
          makeFakeStats({
            size: entry.content.length,
            mode: entry.mode,
            mtime: entry.mtime,
            isDir: entry.isDir,
          }),
        ),
      );
    },
    realpath(path: string, cb: (err?: Error | null, absPath?: string) => void) {
      const resolved = resolveEntry(path);
      if (!resolved) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return;
      }
      queueMicrotask(() => cb(null, resolved.path));
    },
    mkdir(path: string, cb: (err?: Error | null) => void) {
      options.files.set(path, { content: Buffer.alloc(0), mode: 0o040755, isDir: true });
      queueMicrotask(() => cb(null));
    },
    open(
      path: string,
      flags: string | number,
      attrsOrCb: unknown,
      maybeCb?: (err?: Error | null, handle?: Buffer) => void,
    ) {
      const cb = (typeof attrsOrCb === "function" ? attrsOrCb : maybeCb)!;
      const modeArg = typeof attrsOrCb === "number" ? attrsOrCb : 0o666;
      if (flags === "r") {
        const resolved = resolveEntry(path);
        if (!resolved || resolved.entry.isDir) {
          queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
          return;
        }
        const h = Buffer.alloc(4);
        h.writeUInt32BE(nextHandle++, 0);
        handles.set(h.toString("hex"), { path: resolved.path, flags: 0 });
        queueMicrotask(() => cb(null, h));
        return;
      }

      if (options.files.has(path)) {
        queueMicrotask(() => cb(Object.assign(new Error("File already exists"), { code: 11 })));
        return;
      }
      // Create file immediately on server (applying simulated umask!)
      options.files.set(path, {
        content: Buffer.alloc(0),
        mode: 0o100000 | ((modeArg & 0o7777) & ~umask),
        mtime: 1700000010,
      });
      const finishOpen = () => {
        const h = Buffer.alloc(4);
        h.writeUInt32BE(nextHandle++, 0);
        handles.set(h.toString("hex"), { path, flags: typeof flags === "number" ? flags : 0 });
        cb(null, h);
      };
      if (options.delayOpenWriteMs && options.delayOpenWriteMs > 0) {
        setTimeout(finishOpen, options.delayOpenWriteMs);
      } else {
        queueMicrotask(finishOpen);
      }
    },
    read(
      handle: Buffer,
      buf: Buffer,
      off: number,
      len: number,
      position: number,
      cb: (err?: Error | null, bytesRead?: number) => void,
    ) {
      const h = handles.get(handle.toString("hex"));
      if (!h) {
        queueMicrotask(() => cb(new Error("Invalid handle")));
        return;
      }
      options.onRead?.(h.path, position, len);
      const entry = options.files.get(h.path)!;
      if (position >= entry.content.length) {
        queueMicrotask(() => cb(null, 0));
        return;
      }
      const n = Math.min(len, maxSlice, entry.content.length - position);
      entry.content.copy(buf, off, position, position + n);
      queueMicrotask(() => cb(null, n));
    },
    write(
      handle: Buffer,
      buf: Buffer,
      off: number,
      len: number,
      position: number,
      cb: (err?: Error | null) => void,
    ) {
      const h = handles.get(handle.toString("hex"));
      if (!h) {
        queueMicrotask(() => cb(new Error("Invalid handle")));
        return;
      }
      const entry = options.files.get(h.path)!;
      const end = position + len;
      if (end > entry.content.length) {
        const grown = Buffer.alloc(end);
        entry.content.copy(grown, 0);
        entry.content = grown;
      }
      buf.copy(entry.content, position, off, off + len);
      queueMicrotask(() => cb(null));
    },
    chmod(path: string, mode: number, cb: (err?: Error | null) => void) {
      const entry = options.files.get(path);
      if (!entry) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return;
      }
      entry.mode = (entry.mode & 0o170000) | (mode & 0o7777);
      queueMicrotask(() => cb(null));
    },
    // Standard SFTPv3 rename MUST fail when destination already exists!
    rename(src: string, dst: string, cb: (err?: Error | null) => void) {
      if (unlinkedAny && options.failRenameAfterUnlinkError) {
        queueMicrotask(() => cb(options.failRenameAfterUnlinkError));
        return;
      }
      const entry = options.files.get(src);
      if (!entry) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return;
      }
      if (options.files.has(dst)) {
        queueMicrotask(() => cb(Object.assign(new Error("Failure"), { code: 4 })));
        return;
      }
      options.files.delete(src);
      options.files.set(dst, entry);
      queueMicrotask(() => cb(null));
    },
    ext_openssh_rename(src: string, dst: string, cb: (err?: Error | null) => void) {
      options.onPosixRename?.();
      if (options.supportPosixRename === false) {
        throw new Error("Server does not support this extended request");
      }
      const entry = options.files.get(src);
      if (!entry) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return true;
      }
      if (options.posixRenameFailsWhenDstExists && options.files.has(dst)) {
        queueMicrotask(() =>
          cb(Object.assign(new Error('sftp: "Failure" (SSH_FX_FAILURE)'), { code: 4 })),
        );
        return true;
      }
      options.files.delete(src);
      options.files.set(dst, entry);
      queueMicrotask(() => cb(null));
      return true;
    },
    unlink(path: string, cb: (err?: Error | null) => void) {
      if (options.failUnlinkError && !path.includes(".ssh-mcp-tmp.")) {
        queueMicrotask(() =>
          cb(
            Object.assign(new Error(options.failUnlinkError!.message), {
              code: options.failUnlinkError!.code,
            }),
          ),
        );
        return;
      }
      if (!options.files.has(path)) {
        queueMicrotask(() => cb(Object.assign(new Error("No such file"), { code: 2 })));
        return;
      }
      options.files.delete(path);
      if (!path.includes(".ssh-mcp-tmp.")) {
        unlinkedAny = true;
      }
      queueMicrotask(() => cb(null));
    },
    close(handle: Buffer, cb: (err?: Error | null) => void) {
      handles.delete(handle.toString("hex"));
      queueMicrotask(() => cb(null));
    },
  } as unknown as SFTPWrapper;

  return { sftp, openHandles: () => handles.size };
}

function makeMockPooledConnection(opts: {
  withSftp?: SshRemoteClient["withSftp"];
  adapterSpy: PooledConnection["adapter"];
  platform?: "unix" | "windows";
}): PooledConnection {
  const platform = opts.platform ?? "unix";
  const client: SshRemoteClient = {
    options: { target: "test-host" },
    transport: "ssh2",
    reusesConnection: true,
    isConnected: () => true,
    connect: async () => {},
    run: vi.fn(),
    runChecked: vi.fn(),
    withSftp: opts.withSftp,
    dispose: async () => {},
  };
  return {
    key: "test-host",
    parsed: { raw: "test-host", destination: "test-host", host: "test-host" },
    policy: {
      readOnly: false,
      transport: "ssh2",
      shell: platform === "windows" ? "powershell" : "bash",
      connectTimeoutSeconds: 10,
    },
    client,
    adapter: opts.adapterSpy,
    environment: {
      platform,
      shell: platform === "windows" ? "powershell" : "bash",
      home: platform === "windows" ? "C:\\Users\\test" : "/root",
    },
    warnings: [],
    connectedAt: Date.now(),
    lastUsedAt: Date.now(),
    policyGeneration: 1,
    sshConfigTreeStamp: "stamp",
    policyConnectionDigest: "digest",
    activeOps: 0,
  };
}

describe("SFTP-first file operations (ssh_read / ssh_write / ssh_edit)", () => {
  it("reads concurrent files, /proc 0-stat pseudo-files, growing logs, dynamic mid-read shrunk multi-chunk logs, and rejects special devices", async () => {
    const readmeText = Array.from(
      { length: 325 },
      (_, i) => `Line ${String(i + 1).padStart(3, "0")}: FunASR Nano deployment guide`,
    ).join("\n") + "\n";
    const readmeBuf = Buffer.from(readmeText, "utf8");
    const procCpuBuf = Buffer.from("processor\t: 0\nmodel name\t: Test CPU\n", "utf8");
    const growingBuf = Buffer.from("initial-line-1\nappended-after-stat-line-2\n", "utf8");

    // Multi-chunk 120 KiB file that dynamically gets rewritten to 5 KiB mid-parallel-read!
    const oldMultiChunkBuf = Buffer.alloc(120 * 1024, "O");
    const rewrittenSmallBuf = Buffer.from("fresh-after-atomic-truncate\n".repeat(150), "utf8");

    const files = new Map<string, InMemorySftpEntry>([
      ["/app", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
      ["/app/README.md", { content: readmeBuf, mode: 0o100644 }],
      ["/app/empty.log", { content: Buffer.alloc(0), mode: 0o100644 }],
      ["/proc/cpuinfo", { content: procCpuBuf, mode: 0o100444, reportedStatSize: 0 }],
      ["/app/growing.log", { content: growingBuf, mode: 0o100644, reportedStatSize: 15 }],
      ["/app/dynamic-rewrite.log", { content: oldMultiChunkBuf, mode: 0o100644, mtime: 100 }],
      // Character device (/dev/zero: S_IFCHR 0o020666) MUST fail closed without falling back to `cat`!
      ["/dev/zero", { content: Buffer.alloc(0), mode: 0o020666 }],
    ]);

    let mutatedDuringParallelRead = false;
    const memSftp = createInMemorySftp({
      files,
      maxReadSliceBytes: 700,
      onRead: (path, position) => {
        // Trigger O_TRUNC rewrite AFTER Worker 0 reads chunk 0 and when Worker 1 starts reading chunk 1!
        if (path === "/app/dynamic-rewrite.log" && position >= 32_768 && !mutatedDuringParallelRead) {
          mutatedDuringParallelRead = true;
          files.set("/app/dynamic-rewrite.log", {
            content: rewrittenSmallBuf,
            mode: 0o100644,
            mtime: 200,
          });
        }
      },
    });
    const adapterSpy = {
      stat: vi.fn(),
      readFileRaw: vi.fn(),
      writeFileAtomic: vi.fn(),
    } as unknown as PooledConnection["adapter"];

    const conn = makeMockPooledConnection({
      withSftp: async (fn) => fn(memSftp.sftp),
      adapterSpy,
    });

    const [r1, r2, r3, r4, rEmpty, rProc, rGrow, rDynamic] = await Promise.all([
      readRemoteFile(conn, { path: "/app/README.md" }),
      readRemoteFile(conn, { path: "/app/README.md" }),
      readRemoteFile(conn, { path: "/app/README.md" }),
      readRemoteFile(conn, { path: "/app/README.md" }),
      readRemoteFile(conn, { path: "/app/empty.log" }),
      readRemoteFile(conn, { path: "/proc/cpuinfo" }),
      readRemoteFile(conn, { path: "/app/growing.log" }),
      readRemoteFile(conn, { path: "/app/dynamic-rewrite.log" }),
    ]);

    for (const r of [r1, r2, r3, r4]) {
      expect(r.sizeBytes).toBe(readmeBuf.length);
      expect(r.totalLines).toBe(325);
      expect(r.sha256).toBe(createHash("sha256").update(readmeBuf).digest("hex"));
    }
    expect(rEmpty.sizeBytes).toBe(0);
    expect(rProc.sizeBytes).toBe(procCpuBuf.length);
    expect(rGrow.sizeBytes).toBe(growingBuf.length);

    // Must return the clean 100% consistent sequential re-read of rewrittenSmallBuf (NOT a 32 KiB torn prefix of oldMultiChunkBuf!)
    expect(mutatedDuringParallelRead).toBe(true);
    expect(rDynamic.sizeBytes).toBe(rewrittenSmallBuf.length);
    expect(rDynamic.sha256).toBe(createHash("sha256").update(rewrittenSmallBuf).digest("hex"));

    // /dev/zero character device MUST reject directly without touching shell adapter!
    await expect(readRemoteFile(conn, { path: "/dev/zero" })).rejects.toThrow(
      /is not a regular file/,
    );

    expect(memSftp.openHandles()).toBe(0);
    expect(adapterSpy.stat).not.toHaveBeenCalled();
    expect(adapterSpy.readFileRaw).not.toHaveBeenCalled();
  });

  it("preserves symlinks on ssh_edit, restores mode despite umask, never deletes dst when tmp is missing in sftpAtomicRename, cleans up aborted open, and caches AutoFallbackSshClient sftpUnsupported", async () => {
    const pool = new ConnectionPool();
    try {
      const files = new Map<string, InMemorySftpEntry>([
        ["/etc", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        ["/etc/sites-available", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        ["/etc/sites-enabled", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        [
          "/etc/sites-available/app.conf",
          { content: Buffer.from("workers=2\r\ntimeout=30\r\n", "utf8"), mode: 0o100640 },
        ],
        [
          "/etc/sites-enabled/app.conf",
          {
            content: Buffer.alloc(0),
            mode: 0o120777,
            symlinkTarget: "/etc/sites-available/app.conf",
          },
        ],
        [
          "/etc/dangling.conf",
          { content: Buffer.alloc(0), mode: 0o120777, danglingSymlink: true },
        ],
      ]);
      // Simulate umask 0077 + non-OpenSSH SFTPv3 server (supportPosixRename: false)
      const memSftp = createInMemorySftp({
        files,
        umask: 0o077,
        supportPosixRename: false,
      });
      const adapterSpy = {
        stat: vi.fn(),
        readFileRaw: vi.fn(async () => Buffer.from("fallback-content\n", "utf8")),
        writeFileAtomic: vi.fn(async () => ({ created: true })),
      } as unknown as PooledConnection["adapter"];

      const conn = makeMockPooledConnection({
        withSftp: async (fn) => fn(memSftp.sftp),
        adapterSpy,
      });

      // 1. Dangling symlink blocks overwrite=false
      await expect(
        writeRemoteFile(pool, conn, {
          path: "/etc/dangling.conf",
          content: "should-not-clobber\n",
          overwrite: false,
        }),
      ).rejects.toThrow(/already exists/);

      // 2. ssh_edit on symlink `/etc/sites-enabled/app.conf` updates `/etc/sites-available/app.conf`,
      // preserves the symlink entry intact, and preserves 0640 permissions despite 0077 umask!
      const editRes = await editRemoteFile(pool, conn, {
        path: "/etc/sites-enabled/app.conf",
        edits: [{ old_text: "workers=2", new_text: "workers=8" }],
      });
      expect(editRes.changed).toBe(true);
      expect(files.get("/etc/sites-enabled/app.conf")?.symlinkTarget).toBe(
        "/etc/sites-available/app.conf",
      );
      const targetEntry = files.get("/etc/sites-available/app.conf")!;
      expect(targetEntry.content.toString("utf8")).toBe("workers=8\r\ntimeout=30\r\n");
      expect(targetEntry.mode & 0o7777).toBe(0o640);

      // 3. CRITICAL: sftpAtomicRename MUST NOT delete existing destination if tmpSftp does not exist!
      const posixSftp = createInMemorySftp({ files, supportPosixRename: true });
      await expect(
        sftpAtomicRename(
          posixSftp.sftp,
          "/etc/sites-available/.missing.tmp",
          "/etc/sites-available/app.conf",
          true,
        ),
      ).rejects.toThrow(/No such file/i);
      expect(files.has("/etc/sites-available/app.conf")).toBe(true);

      await expect(
        sftpAtomicRename(
          memSftp.sftp,
          "/etc/sites-available/.missing.tmp",
          "/etc/sites-available/app.conf",
          true,
        ),
      ).rejects.toThrow(/No such file/i);
      expect(files.has("/etc/sites-available/app.conf")).toBe(true);

      // 4. Aborting while SFTP `open` is in flight cleans up the newly created remote temp file!
      const slowOpenSftp = createInMemorySftp({ files, delayOpenWriteMs: 120 });
      const slowConn = makeMockPooledConnection({
        withSftp: async (fn) => fn(slowOpenSftp.sftp),
        adapterSpy,
      });
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 30);
      await expect(
        writeRemoteFile(
          pool,
          slowConn,
          { path: "/etc/aborted-open.conf", content: "temp-test", overwrite: true },
          ac.signal,
        ),
      ).rejects.toThrow(/aborted/i);
      await new Promise((r) => setTimeout(r, 160));
      expect([...files.keys()].filter((k) => k.includes(".ssh-mcp-tmp."))).toEqual([]);

      // 5. AutoFallbackSshClient (fallen back to OpenSSH CLI) caches sftpUnsupported=true on first call!
      const autoTransport = createSshTransport(
        { target: "root@10.0.0.9" },
        {
          preference: "auto",
          createSsh2: () => ({
            options: { target: "root@10.0.0.9" },
            transport: "ssh2",
            reusesConnection: true,
            isConnected: () => false,
            connect: async () => {
              throw new Ssh2CompatibilityError("CertificateFile unsupported", ["CertificateFile"]);
            },
            run: vi.fn(),
            runChecked: vi.fn(),
            dispose: async () => {},
          }),
          createOpenSsh: () => ({
            options: { target: "root@10.0.0.9" },
            transport: "openssh",
            reusesConnection: false,
            isConnected: () => true,
            connect: async () => {},
            run: vi.fn(),
            runChecked: vi.fn(),
            dispose: async () => {},
          }),
        },
      );
      await autoTransport.connect();
      expect(autoTransport.transport).toBe("openssh");
      const withSftpSpy = vi.spyOn(autoTransport, "withSftp");

      const autoConn: PooledConnection = {
        ...makeMockPooledConnection({
          adapterSpy: {
            ...adapterSpy,
            stat: vi.fn(async () => ({ exists: true, type: "file" as const, size: 17 })),
          } as unknown as PooledConnection["adapter"],
        }),
        client: autoTransport,
      };

      await readRemoteFile(autoConn, { path: "/etc/fallback.txt" });
      await readRemoteFile(autoConn, { path: "/etc/fallback.txt" });
      expect(autoConn.sftpUnsupported).toBe(true);
      expect(withSftpSpy).toHaveBeenCalledTimes(1);

      // 6. editRemoteFile enforces 32 MiB OOM guard on adapter fallback too!
      const bigFallbackConn = makeMockPooledConnection({
        withSftp: undefined,
        adapterSpy: {
          ...adapterSpy,
          stat: vi.fn(async () => ({
            exists: true,
            type: "file" as const,
            size: 40 * 1024 * 1024,
          })),
        } as unknown as PooledConnection["adapter"],
      });
      await expect(
        editRemoteFile(pool, bigFallbackConn, {
          path: "/etc/huge.log",
          edits: [{ old_text: "a", new_text: "b" }],
        }),
      ).rejects.toThrow(/too large for in-memory text editing/);

      // 7. Windows UNC paths bypass SFTP cleanly to WindowsAdapter while C:\ root files use SFTP `/C:/...`
      const winFiles = new Map<string, InMemorySftpEntry>([
        ["/C:/", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        ["/C:/boot.ini", { content: Buffer.from("timeout=5\r\n", "utf8"), mode: 0o100644 }],
      ]);
      const winSftp = createInMemorySftp({ files: winFiles });
      const winAdapterStat = vi.fn(async () => ({ exists: true, type: "file" as const, size: 9 }));
      const winAdapterRead = vi.fn(async () => Buffer.from("unc=ok\r\n", "utf8"));
      const winConn = makeMockPooledConnection({
        platform: "windows",
        withSftp: async (fn) => fn(winSftp.sftp),
        adapterSpy: {
          ...adapterSpy,
          stat: winAdapterStat,
          readFileRaw: winAdapterRead,
        } as unknown as PooledConnection["adapter"],
      });

      const rootWinRead = await readRemoteFile(winConn, { path: "C:\\boot.ini" });
      expect(rootWinRead.content).toContain("timeout=5");
      expect(winAdapterStat).not.toHaveBeenCalled();

      const uncRead = await readRemoteFile(winConn, { path: "\\\\fileserver\\share\\cfg.ini" });
      expect(uncRead.content).toContain("unc=ok");
      expect(winAdapterStat).toHaveBeenCalledTimes(1);
    } finally {
      await pool.dispose();
    }
  });

  it("falls back cleanly when Go SFTP proxy advertises posix-rename@openssh.com but returns SSH_FX_FAILURE on overwrite, and preserves temp file if post-unlink rename fails", async () => {
    const pool = new ConnectionPool();
    try {
      const files = new Map<string, InMemorySftpEntry>([
        ["/app", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        [
          "/app/serve_realtime_ws.py",
          { content: Buffer.from("print('v1')\n", "utf8"), mode: 0o100755 },
        ],
      ]);

      let posixRenameAttempts = 0;
      const goProxySftp = createInMemorySftp({
        files,
        posixRenameFailsWhenDstExists: true,
        onPosixRename: () => {
          posixRenameAttempts++;
        },
      });
      const adapterSpy = {
        stat: vi.fn(),
        readFileRaw: vi.fn(),
        writeFileAtomic: vi.fn(),
      } as unknown as PooledConnection["adapter"];

      const conn = makeMockPooledConnection({
        withSftp: async (fn) => fn(goProxySftp.sftp),
        adapterSpy,
      });

      // 1. Overwriting existing file via ssh_write succeeds despite posix-rename SSH_FX_FAILURE!
      const w1 = await writeRemoteFile(pool, conn, {
        path: "/app/serve_realtime_ws.py",
        content: "print('v2-overwritten')\n",
        overwrite: true,
      });
      expect(w1.created).toBe(false);
      expect(files.get("/app/serve_realtime_ws.py")?.content.toString("utf8")).toBe(
        "print('v2-overwritten')\n",
      );
      // Preserves executable 0755 mode and leaves no temp artifacts
      expect((files.get("/app/serve_realtime_ws.py")!.mode & 0o7777)).toBe(0o755);
      expect([...files.keys()].filter((k) => k.includes(".ssh-mcp-tmp."))).toEqual([]);
      expect(posixRenameAttempts).toBe(1);

      // 2. Subsequent overwrite on the same SFTPWrapper instance (e.g. batch directory upload) skips doomed posix-rename (cached per SFTPWrapper)!
      const e1 = await editRemoteFile(pool, conn, {
        path: "/app/serve_realtime_ws.py",
        edits: [{ old_text: "v2-overwritten", new_text: "v3-edited" }],
      });
      expect(e1.changed).toBe(true);
      expect(files.get("/app/serve_realtime_ws.py")?.content.toString("utf8")).toBe(
        "print('v3-edited')\n",
      );
      expect(posixRenameAttempts).toBe(1);

      // 3. If unlink(dst) fails (e.g. locked file / EACCES), dst stays untouched and tmp IS cleaned up
      const lockedFiles = new Map<string, InMemorySftpEntry>([
        ["/app", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        ["/app/locked.py", { content: Buffer.from("original-safe\n", "utf8"), mode: 0o100644 }],
      ]);
      const lockedSftp = createInMemorySftp({
        files: lockedFiles,
        posixRenameFailsWhenDstExists: true,
        failUnlinkError: { message: "Permission denied", code: 3 },
      });
      const lockedConn = makeMockPooledConnection({
        withSftp: async (fn) => fn(lockedSftp.sftp),
        adapterSpy,
      });
      await expect(
        writeRemoteFile(pool, lockedConn, {
          path: "/app/locked.py",
          content: "should-not-replace\n",
          overwrite: true,
        }),
      ).rejects.toThrow(/SFTP operation 'unlink' failed: Permission denied/);
      expect(lockedFiles.get("/app/locked.py")?.content.toString("utf8")).toBe("original-safe\n");
      expect([...lockedFiles.keys()].filter((k) => k.includes(".ssh-mcp-tmp."))).toEqual([]);

      // 4. Zero-data-loss safeguard: if unlink(dst) succeeded and final rename(tmp, dst) fails,
      // tmp MUST NOT be unlinked and its preserved path MUST be reported as REMOTE_ERROR!
      const disasterFiles = new Map<string, InMemorySftpEntry>([
        ["/app", { content: Buffer.alloc(0), mode: 0o040755, isDir: true }],
        ["/app/critical.py", { content: Buffer.from("old-v1\n", "utf8"), mode: 0o100644 }],
      ]);
      const disasterSftp = createInMemorySftp({
        files: disasterFiles,
        posixRenameFailsWhenDstExists: true,
        failRenameAfterUnlinkError: Object.assign(new Error("Failure"), { code: 4 }),
      });
      const cleanupExecSpy = vi.fn(async () => ({
        stdout: Buffer.alloc(0),
        stderr: Buffer.alloc(0),
        exitCode: 0,
      }));
      const disasterConn = makeMockPooledConnection({
        withSftp: async (fn) => fn(disasterSftp.sftp),
        adapterSpy,
      });
      disasterConn.client.run = cleanupExecSpy;

      let caughtErr: unknown;
      try {
        await writeRemoteFile(pool, disasterConn, {
          path: "/app/critical.py",
          content: "precious-new-v2\n",
          overwrite: true,
        });
      } catch (err) {
        caughtErr = err;
      }
      expect(caughtErr).toBeInstanceOf(Error);
      expect(classifyError(caughtErr)).toBe("REMOTE_ERROR");
      const preservedKeys = [...disasterFiles.keys()].filter((k) => k.includes(".ssh-mcp-tmp."));
      expect(preservedKeys).toHaveLength(1);
      expect((caughtErr as Error).message).toContain(preservedKeys[0]!);
      expect(disasterFiles.get(preservedKeys[0]!)?.content.toString("utf8")).toBe(
        "precious-new-v2\n",
      );
      expect(cleanupExecSpy).not.toHaveBeenCalled();
    } finally {
      await pool.dispose();
    }
  });
});

describe.skipIf(!HAS_POSIX_SH)(
  "UnixAdapter stdout/stdin truncation defense (SSH-2.0-Go race regression)",
  () => {
    it("recovers transparently when first exec call truncates at 1024 or 0 bytes and drain-hold retry succeeds", async () => {
      const dir = makeTmpDir();
      const posixDir = toPosixPath(dir);
      const readmeWin = join(dir, "README.md");
      const readmePosix = `${posixDir}/README.md`;
      const payload = Buffer.from(
        Array.from({ length: 325 }, (_, i) => `row-${i + 1}-${"x".repeat(24)}`).join("\n") + "\n",
        "utf8",
      );
      writeFileSync(readmeWin, payload);
      writeFileSync(join(dir, "other.txt"), "NEEDLE_LINE=1\n");

      let currentFault: FaultRule | undefined;
      const { executor } = createFaultInjectingPosixExecutor(() => currentFault);
      const adapter = new UnixAdapter(executor, "sh");

      currentFault = {
        remaining: 2,
        truncateStdoutBytes: 1024,
        recoverWhenDrainHoldPresent: true,
      };
      const raw = await adapter.readFileRaw(readmePosix);
      expect(raw.length).toBe(payload.length);
      expect(raw.equals(payload)).toBe(true);

      currentFault = {
        remaining: 2,
        truncateStdoutBytes: 0,
        recoverWhenDrainHoldPresent: true,
      };
      const st = await adapter.stat(readmePosix);
      expect(st.exists).toBe(true);
      expect(st.size).toBe(payload.length);

      currentFault = {
        remaining: 2,
        truncateStdoutBytes: 12,
        recoverWhenDrainHoldPresent: true,
      };
      const listed = await adapter.listDirectory(posixDir);
      expect(listed.entries.map((e) => e.name).sort()).toEqual(["README.md", "other.txt"]);

      currentFault = {
        remaining: 2,
        truncateStdoutBytes: 0,
        recoverWhenDrainHoldPresent: true,
      };
      const matches = await adapter.grep(posixDir, "NEEDLE_LINE", { limit: 10, literal: true });
      expect(matches).toHaveLength(1);
    });

    it("fails closed on persistent 1024-byte / 0-byte truncation (including readFileLines -> REMOTE_ERROR) and NEVER corrupts files during ssh_edit or partial stdin write", async () => {
      const dir = makeTmpDir();
      const posixDir = toPosixPath(dir);
      const targetWin = join(dir, "important.conf");
      const targetPosix = `${posixDir}/important.conf`;
      const originalText =
        "header_key=old_value\n"
        + Array.from({ length: 300 }, (_, i) => `config_item_${i}=${"v".repeat(30)}`).join("\n")
        + "\n";
      writeFileSync(targetWin, originalText, "utf8");

      let currentFault: FaultRule | undefined = {
        remaining: Infinity,
        truncateStdoutBytes: 1024,
      };
      const { executor } = createFaultInjectingPosixExecutor(() => currentFault);
      const adapter = new UnixAdapter(executor, "sh");
      const pool = new ConnectionPool();

      try {
        const conn = makeMockPooledConnection({
          withSftp: undefined,
          adapterSpy: adapter,
        });

        const origStat = adapter.stat.bind(adapter);
        vi.spyOn(adapter, "stat").mockImplementation(async (p, sig) => {
          const prev = currentFault;
          currentFault = undefined;
          try {
            return await origStat(p, sig);
          } finally {
            currentFault = prev;
          }
        });

        // 1. ssh_read fails closed instead of reporting Size: 1024 bytes
        await expect(readRemoteFile(conn, { path: targetPosix })).rejects.toThrow(
          /Remote stdout stream was truncated before EOF/,
        );

        // 2. readFileLines truncation reports Remote control output was truncated (REMOTE_ERROR, not MCP_INTERNAL_ERROR)
        await expect(adapter.readFileLines(targetPosix, 1, 50)).rejects.toThrow(
          /Remote control output was truncated before completion/,
        );

        // 3. CRITICAL: ssh_edit WITHOUT expectedSha256 MUST abort before writing and leave file untouched!
        await expect(
          editRemoteFile(pool, conn, {
            path: targetPosix,
            edits: [{ old_text: "header_key=old_value", new_text: "header_key=new_value" }],
          }),
        ).rejects.toThrow(/Remote stdout stream was truncated before EOF/);
        expect(readFileSync(targetWin, "utf8")).toBe(originalText);

        // 4. Partial stdin payload during writeFileAtomic MUST abort (exit 74) without overwriting file!
        currentFault = { remaining: 1, truncateStdinBytes: 512 };
        await expect(
          adapter.writeFileAtomic(targetPosix, Buffer.alloc(4096, "A"), { overwrite: true }),
        ).rejects.toThrow(/Incomplete stdin payload/);
        expect(readFileSync(targetWin, "utf8")).toBe(originalText);
      } finally {
        await pool.dispose();
      }
    });
  },
);

describe.skipIf(!IS_WIN)(
  "WindowsAdapter stdout/stdin truncation defense",
  () => {
    it("recovers from stdout truncation across readFileRaw/stat/listDirectory/grep and rejects partial stdin writes", async () => {
      const dir = makeTmpDir();
      const targetWin = join(dir, "readme.txt");
      const content = Array.from({ length: 120 }, (_, i) => `win-line-${i + 1}-${"z".repeat(20)}`).join("\r\n") + "\r\n";
      writeFileSync(targetWin, content, "utf8");

      let currentFault: FaultRule | undefined = {
        remaining: 1,
        truncateStdoutBytes: 1024,
        recoverWhenDrainHoldPresent: true,
      };
      const { executor } = createFaultInjectingPowerShellExecutor(() => currentFault);
      const adapter = new WindowsAdapter(executor, "powershell");

      const recovered = await adapter.readFileRaw(targetWin);
      expect(recovered.toString("utf8")).toBe(content);

      currentFault = {
        remaining: 1,
        truncateStdoutBytes: 0,
        recoverWhenDrainHoldPresent: true,
      };
      const st = await adapter.stat(targetWin);
      expect(st.exists).toBe(true);
      expect(st.size).toBe(Buffer.byteLength(content, "utf8"));

      currentFault = {
        remaining: 1,
        truncateStdoutBytes: 10,
        recoverWhenDrainHoldPresent: true,
      };
      const listed = await adapter.listDirectory(dir);
      expect(listed.entries.map((e) => e.name)).toContain("readme.txt");

      // Gzipped >6000-char EncodedCommand loader in grep also recovers via Start-Sleep drain hold!
      currentFault = {
        remaining: 1,
        truncateStdoutBytes: 0,
        recoverWhenDrainHoldPresent: true,
      };
      const grepped = await adapter.grep(dir, "win-line-1-", { limit: 5, literal: true });
      expect(grepped).toHaveLength(1);

      // Partial stdin write in WindowsAdapter.writeFileAtomic aborts without clobbering existing file!
      currentFault = {
        remaining: 1,
        truncateStdinBytes: 128,
      };
      await expect(
        adapter.writeFileAtomic(targetWin, Buffer.alloc(2048, "W"), { overwrite: true }),
      ).rejects.toThrow(/stdin closed before declared file payload was received/);
      expect(readFileSync(targetWin, "utf8")).toBe(content);

      currentFault = {
        remaining: Infinity,
        truncateStdoutBytes: 1024,
      };
      await expect(adapter.readFileRaw(targetWin)).rejects.toThrow(
        /Remote stdout stream was truncated before EOF/,
      );
    }, 35_000);

    it("executes >20KB PowerShell scripts with zero stdin (both SFTP-staged & chunk-staged) and preserves mixed Format-Table + Get-Content output", async () => {
      const dir = makeTmpDir();
      const logFile = join(dir, "easyconnect.log");
      writeFileSync(logFile, "line1: init\r\nline2: 奇安信_深信服_TARGET_HIT\r\nline3: done\r\n", "utf8");

      let currentFault: FaultRule | undefined;
      const { executor, callCount, lastCommand, sawNonEmptyStdin, stagedFilesSeen } =
        createFaultInjectingPowerShellExecutor(() => currentFault);
      const adapter = new WindowsAdapter(executor, "powershell");

      // 0. Medium >3.5KB realistic diagnostic PowerShell script (well past the old ~1.7KB wall!)
      // fits in a SINGLE 1-RTT inline `-EncodedCommand` (zero staging, zero stdin)
      const mediumCmd = [
        "$ProgressPreference = 'SilentlyContinue'",
        "$ErrorActionPreference = 'Continue'",
        ...Array.from(
          { length: 16 },
          (_, i) =>
            `try { $probe_${i} = [IO.Path]::Combine($PWD.Path, 'section_${i}', 'diagnostic_check.log'); if (Test-Path -LiteralPath $probe_${i}) { Get-Item -LiteralPath $probe_${i} | Select-Object Name, Length, LastWriteTime } } catch { Write-Output "ERR_${i}: $_" }`,
        ),
        `Write-Output "MEDIUM_INLINE_OK=$($probe_0 -ne $null)_$($probe_15 -ne $null)"`,
      ].join("\n");
      expect(mediumCmd.length).toBeGreaterThan(3_800);
      const callsBeforeMed = callCount();
      const medRes = await adapter.exec(mediumCmd, dir, { timeoutSeconds: 30 });
      expect(callCount() - callsBeforeMed).toBe(1);
      expect(sawNonEmptyStdin()).toBe(false);
      expect(medRes.exitCode).toBe(0);
      expect(medRes.stdout).toContain("MEDIUM_INLINE_OK=True_True");

      // 1. Reproduce & far exceed req-f96e2a (~30KB diverse PowerShell script + Unicode + native exit code + child stdin EOF + scope check)
      // WITHOUT sending a single byte over SSH `exec` stdin!
      const filler = Array.from(
        { length: 650 },
        (_, i) => `$entry_${i} = "诊断项_${i}_${(i * 65537).toString(36)}_${(i * 104729).toString(16)}_sangfor_qax";`,
      ).join("\n");
      const hugeCommand = [
        filler,
        // Verify wrapper internals ($utf8, $statePath, $controlDirectory, $targetCwd, $commandExitCode) never pollute user scope!
        `Write-Output "SCOPE_CLEAN=$($null -eq $__p)_$($null -eq $__fs)_$($null -eq $utf8)_$($null -eq $statePath)_$($null -eq $controlDirectory)_$($null -eq $targetCwd)"`,
        `Write-Output "UNICODE_OK=$entry_0|$entry_649|奇安信|深信服"`,
        `& findstr.exe "nonexistent_stdin_probe"`,
        `Write-Output "CHILD_STDIN_EOF_RC=$LASTEXITCODE"`,
        `cmd.exe /c "exit 23"`,
      ].join("\n");
      expect(hugeCommand.length).toBeGreaterThan(30_000);

      const execRes = await adapter.exec(hugeCommand, dir, { timeoutSeconds: 30 });
      expect(sawNonEmptyStdin()).toBe(false);
      expect(lastCommand().length).toBeLessThan(4_000);
      expect(lastCommand().length).toBeLessThan(MAX_ENCODED_POWERSHELL_CHARS);
      expect(execRes.exitCode).toBe(23);
      expect(execRes.stderr).toBe("");
      expect(execRes.stdout).toContain("SCOPE_CLEAN=True_True_True_True_True_True");
      expect(execRes.stdout).toContain("奇安信|深信服");
      expect(execRes.stdout).toContain("CHILD_STDIN_EOF_RC=1");

      // Verify zero leftover `ssh-mcp-ps-*.gz` staged files produced by this test
      // (scoped to tracked tokens so parallel Vitest workers like live-ssh-e2e.test.ts staging in %TEMP% never race)
      expect(stagedFilesSeen().length).toBeGreaterThanOrEqual(1);
      expect(stagedFilesSeen().filter((n) => existsSync(join(tmpdir(), n)))).toEqual([]);

      // 1b. Exercise real cmd.exe /d /s /c DefaultShell launch path with `stdio: ["ignore", ...]` (strictly ZERO stdin!)
      const cmdPlan = buildPowerShellExecution("powershell", `${filler}\nWrite-Output "VIA_CMD_EXE_OK"`);
      expect(cmdPlan.input).toBeUndefined();
      expect(cmdPlan.command.length).toBeLessThan(4_000);
      expect(cmdPlan.stagedFileName).toBeDefined();
      const runViaCmd = (cmdLine: string) =>
        new Promise<SshRunResult>((resolvePromise, reject) => {
          const child = spawn("cmd.exe", ["/d", "/s", "/c", cmdLine], {
            stdio: ["ignore", "pipe", "pipe"],
            windowsHide: true,
          });
          const out: Buffer[] = [];
          const err: Buffer[] = [];
          child.stdout.on("data", (d: Buffer) => out.push(d));
          child.stderr.on("data", (d: Buffer) => err.push(d));
          child.on("error", reject);
          child.on("close", (code) =>
            resolvePromise({
              stdout: Buffer.concat(out),
              stderr: Buffer.concat(err),
              exitCode: code,
            }),
          );
        });
      const viaCmdRes = await runPowerShellPlan(
        {
          run: (c) => runViaCmd(c),
          runChecked: async (c) => {
            const r = await runViaCmd(c);
            if (r.exitCode !== 0) throw new Error(r.stderr.toString("utf8"));
            return r;
          },
        },
        cmdPlan,
      );
      expect(viaCmdRes.exitCode).toBe(0);
      expect(viaCmdRes.stderr.toString("utf8")).toBe("");
      expect(viaCmdRes.stdout.toString("utf8")).toContain("VIA_CMD_EXE_OK");
      expect(existsSync(join(tmpdir(), cmdPlan.stagedFileName!))).toBe(false);

      // 2. Missing/vanished staged script on unchecked ssh_exec MUST fail closed as REMOTE_ERROR (never fake exitCode 74!)
      currentFault = {
        remaining: 1,
        removeStagedScript: true,
      };
      let caughtErr: unknown;
      try {
        await adapter.exec(hugeCommand, dir, { timeoutSeconds: 30 });
      } catch (err) {
        caughtErr = err;
      }
      expect(caughtErr).toBeInstanceOf(Error);
      expect((caughtErr as Error).message).toMatch(
        /Missing staged PowerShell control script/,
      );
      expect(classifyError(caughtErr)).toBe("REMOTE_ERROR");

      // 2b. Corrupted `.gz` staged script also fails closed as REMOTE_ERROR (never fake exitCode 1!)
      currentFault = {
        remaining: 1,
        corruptStagedScript: true,
      };
      let corruptErr: unknown;
      try {
        await adapter.exec(hugeCommand, dir, { timeoutSeconds: 30 });
      } catch (err) {
        corruptErr = err;
      }
      expect(corruptErr).toBeInstanceOf(Error);
      expect((corruptErr as Error).message).toMatch(
        /Failed to load staged PowerShell control script/,
      );
      expect(classifyError(corruptErr)).toBe("REMOTE_ERROR");
      expect(stagedFilesSeen().length).toBeGreaterThanOrEqual(3);
      expect(stagedFilesSeen().filter((n) => existsSync(join(tmpdir(), n)))).toEqual([]);

      // Whereas a user script genuinely exiting 74 still returns exitCode=74 normally
      const userExit74 = `${filler}\nWrite-Output "USER_74"\nexit 74`;
      const res74 = await adapter.exec(userExit74, dir, { timeoutSeconds: 30 });
      expect(res74.exitCode).toBe(74);
      expect(res74.stdout).toContain("USER_74");

      // 3. Large >4KB multi-branch regex in WindowsAdapter.grep overflows into staged script & still recovers from stdout truncation
      const branches = Array.from(
        { length: 220 },
        (_, i) => `unmatched_branch_${i}_${(i * 9973).toString(36)}_${(i * 104729).toString(16)}`,
      );
      branches.push("奇安信_深信服_TARGET_HIT");
      const longPattern = branches.join("|");
      expect(longPattern.length).toBeGreaterThan(5_000);

      currentFault = {
        remaining: 1,
        truncateStdoutBytes: 0,
        recoverWhenDrainHoldPresent: true,
      };
      const matches = await adapter.grep(dir, longPattern, {
        limit: 20,
        glob: "*.log",
      });
      expect(sawNonEmptyStdin()).toBe(false);
      expect(matches).toHaveLength(1);
      expect(matches[0]?.lineNumber).toBe(2);
      expect(matches[0]?.line).toContain("奇安信_深信服_TARGET_HIT");

      // 4. Mixed unformatted table objects (<=4-property Select-Object) + Get-Content stream + explicit `exit`
      // Regression for req-34e4fe / req-0214b7 where `ExitException` dropped Out-Default's buffered Format-Table + Get-Content output!
      const mixedCmdNormal = [
        "[pscustomobject]@{ Id = 101; Name = 'TiWorker'; WS_MB = 128.5 }",
        "[pscustomobject]@{ Id = 202; Name = 'TrustedInstaller'; WS_MB = 14.2 }",
        `Get-Content -LiteralPath '${logFile.replace(/'/g, "''")}' -Tail 2 -Encoding UTF8`,
      ].join("\n");
      const mixedRes1 = await adapter.exec(mixedCmdNormal, dir, { timeoutSeconds: 20 });
      expect(mixedRes1.exitCode).toBe(0);
      expect(mixedRes1.stdout).toContain("TiWorker");
      expect(mixedRes1.stdout).toContain("TrustedInstaller");
      expect(mixedRes1.stdout).toContain("line2: 奇安信_深信服_TARGET_HIT");
      expect(mixedRes1.stdout).toContain("line3: done");

      const mixedResWithExit = await adapter.exec(`${mixedCmdNormal}\nexit 42`, dir, {
        timeoutSeconds: 20,
      });
      expect(mixedResWithExit.exitCode).toBe(42);
      expect(mixedResWithExit.stdout).toContain("TiWorker");
      expect(mixedResWithExit.stdout).toContain("line3: done");

      // 5. Explicit binary `existingInput` alongside oversized script passes straight through to script's OpenStandardInput
      const binaryBytes = Buffer.from(
        Array.from({ length: 32_768 }, (_, i) => (i * 73 + 19) & 0xff),
      );
      const expectedSha = createHash("sha256").update(binaryBytes).digest("hex");
      const withPayloadScript = [
        filler,
        "$in = [Console]::OpenStandardInput()",
        `$rem = ${binaryBytes.length}`,
        "$ms = New-Object IO.MemoryStream",
        "$buf = New-Object byte[] 8192",
        "while ($rem -gt 0) {",
        "  $r = $in.Read($buf, 0, [Math]::Min($buf.Length, $rem))",
        "  if ($r -le 0) { throw 'unexpected EOF on binary payload' }",
        "  $ms.Write($buf, 0, $r)",
        "  $rem -= $r",
        "}",
        "$sha = [Security.Cryptography.SHA256]::Create()",
        "[Console]::Out.Write(([BitConverter]::ToString($sha.ComputeHash($ms.ToArray()))).Replace('-', '').ToLowerInvariant())",
      ].join("\n");
      const withPayloadPlan = buildPowerShellExecution("powershell", withPayloadScript, binaryBytes);
      const withPayloadRes = await runPowerShellPlan(executor, withPayloadPlan, {}, { checked: true });
      expect(withPayloadRes.stdout.toString("utf8").trim()).toBe(expectedSha);

      // 6. SFTP-staged execution fault injection:
      //    (a) Stalled SFTP write + AbortSignal aborts immediately (<250ms) WITHOUT running 3s remote taskkill poll or deadlocking on close/unlink!
      //    (b) Dropped SFTP channel mid-stage surfaces as REMOTE_ERROR (NOT TRANSPORT_LOST_IN_FLIGHT, since user command never launched!)
      let mainDispatchedAfterAbort = false;
      let sawStalledWrite = false;
      const stallAc = new AbortController();
      const stalledSftpExecutor: SshRemoteClient = {
        options: { target: "win-sftp" },
        transport: "ssh2",
        reusesConnection: true,
        isConnected: () => true,
        connect: async () => {},
        dispose: async () => {},
        withSftp: async (fn) => {
          const stalledWrapper = {
            outgoing: { state: "open" },
            incoming: { state: "open" },
            readable: true,
            once: () => stalledWrapper,
            removeListener: () => stalledWrapper,
            open: (_p: string, _f: number, _m: number, cb: (e: null, h: Buffer) => void) => {
              cb(null, Buffer.from([1, 2, 3, 4]));
            },
            write: () => {
              // Simulate hung SFTP write that never invokes callback, then trigger abort in-flight
              sawStalledWrite = true;
              setTimeout(() => stallAc.abort(), 20);
            },
            close: () => {
              // Simulate hung SFTP close that never invokes callback
            },
            unlink: () => {
              // Simulate hung SFTP unlink that never invokes callback
            },
          } as unknown as SFTPWrapper;
          return fn(stalledWrapper);
        },
        run: async (c, opts) => {
          if (!opts?.controlPriority) mainDispatchedAfterAbort = true;
          return executor.run(c, opts);
        },
        runChecked: async (c, opts) => executor.runChecked(c, opts),
      };
      const sftpAdapter = new WindowsAdapter(stalledSftpExecutor, "powershell");
      await sftpAdapter.inspectEnvironment();
      expect(sftpAdapter.tempDirectory).toBeTruthy();
      mainDispatchedAfterAbort = false;

      const tAbort0 = Date.now();
      await expect(
        sftpAdapter.exec(hugeCommand, dir, { signal: stallAc.signal, timeoutSeconds: 30 }),
      ).rejects.toThrow("aborted");
      expect(sawStalledWrite).toBe(true);
      expect(Date.now() - tAbort0).toBeLessThan(2_500);
      expect(mainDispatchedAfterAbort).toBe(false);

      // Dropped SFTP channel mid-stage -> REMOTE_ERROR (never false TRANSPORT_LOST_IN_FLIGHT)
      const droppedPlan = buildPowerShellExecution("powershell", `${filler}\nWrite-Output 'NEVER'`);
      const droppedSftpClient: Partial<SshRemoteClient> & SshExecutor = {
        isConnected: () => false,
        withSftp: async (fn) => {
          const closedWrapper = {
            outgoing: { state: "closed" },
            incoming: { state: "closed" },
            readable: false,
          } as unknown as SFTPWrapper;
          return fn(closedWrapper);
        },
        run: vi.fn(),
        runChecked: vi.fn(),
      };
      let dropStageErr: unknown;
      try {
        await runPowerShellPlan(
          droppedSftpClient,
          droppedPlan,
          { timeoutSeconds: 10 },
          { checked: true, remoteTempDir: "C:\\Users\\test\\AppData\\Local\\Temp" },
        );
      } catch (e) {
        dropStageErr = e;
      }
      expect(dropStageErr).toBeInstanceOf(Error);
      expect(classifyError(dropStageErr)).toBe("REMOTE_ERROR");
      expect(droppedSftpClient.run).not.toHaveBeenCalled();
    }, 45_000);
  },
);
