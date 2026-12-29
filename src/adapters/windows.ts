import { randomBytes } from "node:crypto";
import { gzipSync } from "node:zlib";
import { win32 } from "node:path";
import ssh2, { type SFTPWrapper } from "ssh2";
import { isFullyQualifiedWindowsPath } from "../config/target.js";
import {
  runSftpRpc,
  sftpIsOpen,
  sftpUnlinkQuiet,
  toSftpPath,
} from "../ops/transfer.js";
import {
  InFlightTransportError,
  SftpUnavailableError,
  Ssh2ConnectionError,
  type SshExecutor,
  type SshRemoteClient,
  type SshRunCompletion,
  type SshRunOptions,
  type SshRunResult,
} from "../transport/types.js";
import type {
  RemoteAdapter,
  RemoteDirEntry,
  RemoteEnvironment,
  RemoteExecOptions,
  RemoteExecResult,
  RemoteFindEntry,
  RemoteGrepMatch,
  RemoteGrepOptions,
  RemoteReadLinesResult,
  RemoteShell,
  RemoteStatResult,
  RemoteWriteOptions,
} from "./types.js";

const WINDOWS_SHELL_COMPLETION_GRACE_MS = 100;
const WINDOWS_SHELL_COMPLETION_PREFIX = "SSH_MCP_WIN_DONE";
const MAX_TRUNCATION_RETRY_ATTEMPTS = 3;
const GZIP_POWERSHELL_THRESHOLD_CHARS = 6_000;
export const MAX_ENCODED_POWERSHELL_CHARS = 7_500;
const STAGE_CHUNK_BASE64_CHARS = 1_900;
const MAX_FALLBACK_STAGE_CHUNKS = 256;
const SFTP_STAGE_CHUNK_BYTES = 65_536;
const SFTP_STAGE_RPC_TIMEOUT_MS = 15_000;
const { OPEN_MODE } = ssh2.utils.sftp;

export interface PowerShellExecutionPlan {
  command: string;
  input?: string | Buffer;
  /** Zero-stdin inline `-EncodedCommand` chunks used to stage oversized scripts when SFTP is unavailable. */
  stageCommands?: string[];
  /** Ephemeral file name under `%TEMP%` when the control script is staged out-of-band. */
  stagedFileName?: string;
  /** Gzip-compressed UTF-8 control script bytes written to `stagedFileName`. */
  stagedGzipBytes?: Buffer;
  /** Zero-stdin inline `-EncodedCommand` to unlink `stagedFileName` on aborted staging. */
  cleanupCommand?: string;
}

class TruncatedControlOutputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TruncatedControlOutputError";
  }
}

function buildEofSentinel(token: string): Buffer {
  return Buffer.from(`\u001eSSH_MCP_EOF\u001f${token}\u001e`, "utf8");
}

function stripTrailingEofSentinel(stdout: Buffer, sentinel: Buffer): Buffer | undefined {
  if (stdout.length < sentinel.length) return undefined;
  const payloadEnd = stdout.length - sentinel.length;
  if (!stdout.subarray(payloadEnd).equals(sentinel)) return undefined;
  return stdout.subarray(0, payloadEnd);
}

function powerShellExecutable(shell: RemoteShell): string {
  if (shell === "pwsh") return "pwsh.exe";
  if (shell === "powershell") return "powershell.exe";
  throw new Error(`Unsupported Windows remote shell: ${shell}`);
}

export function encodePowerShell(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

function tryEncodeInlinePowerShell(script: string): string | undefined {
  // Each UTF-16 code unit expands by 8/3 in UTF-16LE Base64; skip the throwaway
  // uncompressed allocation when script length is guaranteed to exceed the Gzip threshold.
  let encoded =
    script.length * 8 <= GZIP_POWERSHELL_THRESHOLD_CHARS * 3
      ? encodePowerShell(script)
      : undefined;
  if (encoded === undefined || encoded.length > GZIP_POWERSHELL_THRESHOLD_CHARS) {
    const compressed = gzipSync(Buffer.from(script, "utf8"), { level: 9 }).toString("base64");
    const loader = [
      "$ProgressPreference='SilentlyContinue'",
      `$__d=[Convert]::FromBase64String('${compressed}')`,
      "$__m=New-Object IO.MemoryStream(,$__d)",
      "$__g=New-Object IO.Compression.GzipStream($__m,[IO.Compression.CompressionMode]::Decompress)",
      "$__r=New-Object IO.StreamReader($__g,[Text.Encoding]::UTF8)",
      "try{$__src=$__r.ReadToEnd()}finally{$__r.Dispose();$__g.Dispose();$__m.Dispose()}",
      "Remove-Variable __d,__m,__g,__r -ErrorAction SilentlyContinue",
      "&([ScriptBlock]::Create(($__src,(Remove-Variable __src -ErrorAction SilentlyContinue))[0]))",
    ].join(";");
    encoded = encodePowerShell(loader);
  }
  return encoded.length <= MAX_ENCODED_POWERSHELL_CHARS ? encoded : undefined;
}

export function buildPowerShellInvocation(
  shell: RemoteShell,
  script: string,
): string {
  const encoded = tryEncodeInlinePowerShell(script);
  if (encoded === undefined) {
    throw new Error("PowerShell control script exceeds Windows command-line limit");
  }
  return `${powerShellExecutable(shell)} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
}

export function buildPowerShellExecution(
  shell: RemoteShell,
  script: string,
  existingInput?: string | Buffer,
): PowerShellExecutionPlan {
  const exe = powerShellExecutable(shell);
  const inlineEncoded = tryEncodeInlinePowerShell(script);
  if (inlineEncoded !== undefined) {
    return {
      command: `${exe} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${inlineEncoded}`,
      ...(existingInput !== undefined ? { input: existingInput } : {}),
    };
  }

  // Oversized scripts MUST NOT bootstrap via non-PTY `exec` stdin (`[Console]::OpenStandardInput()`):
  // Win32-OpenSSH (v9.5 / v10.4) `sshd-session.exe` has an overlapped stdin-pipe deadlock under
  // multi-channel concurrency or >16 KiB payloads that wedges both PowerShell and the SSH session.
  // Instead, compress once and stage out-of-band to %TEMP% via SFTP (1 RTT) or zero-stdin inline
  // chunks, then self-delete the staged file immediately before executing line 1 of the script.
  const stagedGzipBytes = gzipSync(Buffer.from(script, "utf8"), { level: 9 });
  const stageToken = randomBytes(12).toString("hex");
  const stagedFileName = `ssh-mcp-ps-${stageToken}.gz`;
  const gzipBase64 = stagedGzipBytes.toString("base64");

  const stageCommands: string[] = [];
  for (let offset = 0; offset < gzipBase64.length; offset += STAGE_CHUNK_BASE64_CHARS) {
    const slice = gzipBase64.slice(offset, offset + STAGE_CHUNK_BASE64_CHARS);
    const chunkScript =
      offset === 0
        ? [
            "$ProgressPreference='SilentlyContinue'",
            "$ErrorActionPreference='Stop'",
            `$__p=Join-Path ([IO.Path]::GetTempPath()) '${stagedFileName}'`,
            `$__b=[Convert]::FromBase64String('${slice}')`,
            "[IO.File]::WriteAllBytes($__p,$__b)",
          ].join(";")
        : [
            "$ProgressPreference='SilentlyContinue'",
            "$ErrorActionPreference='Stop'",
            `$__p=Join-Path ([IO.Path]::GetTempPath()) '${stagedFileName}'`,
            `$__b=[Convert]::FromBase64String('${slice}')`,
            "for($__a=0;$__a -lt 4;$__a++){try{$__fs=[IO.File]::Open($__p,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read);break}catch{if($__a -eq 3){throw};Start-Sleep -Milliseconds 30}}",
            "try{$__fs.Write($__b,0,$__b.Length)}finally{$__fs.Dispose()}",
          ].join(";");
    const encodedChunk = encodePowerShell(chunkScript);
    if (encodedChunk.length > MAX_ENCODED_POWERSHELL_CHARS) {
      throw new Error("PowerShell staging chunk exceeds Windows command-line limit");
    }
    stageCommands.push(`${exe} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${encodedChunk}`);
  }

  const deleteRetryLoop =
    "for($__a=0;$__a -lt 4;$__a++){try{[IO.File]::Delete($__p);break}catch{Start-Sleep -Milliseconds 25}}";

  const cleanupScript = [
    "$ProgressPreference='SilentlyContinue'",
    `$__p=Join-Path ([IO.Path]::GetTempPath()) '${stagedFileName}'`,
    deleteRetryLoop,
  ].join(";");
  const cleanupCommand = `${exe} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${encodePowerShell(cleanupScript)}`;

  const loader = [
    "$ProgressPreference='SilentlyContinue'",
    "$ErrorActionPreference='Stop'",
    `$__p=Join-Path ([IO.Path]::GetTempPath()) '${stagedFileName}'`,
    `if(-not [IO.File]::Exists($__p)){[Console]::Error.WriteLine('Missing staged PowerShell control script [${stagedFileName}]');[Console]::Error.Flush();Start-Sleep -Milliseconds 50;exit 74}`,
    `try{$__fs=$null;for($__a=0;$__a -lt 4;$__a++){try{$__fs=[IO.File]::Open($__p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]'ReadWrite,Delete');break}catch{if($__a -eq 3){throw};Start-Sleep -Milliseconds 30}};try{$__g=New-Object IO.Compression.GzipStream($__fs,[IO.Compression.CompressionMode]::Decompress);$__r=New-Object IO.StreamReader($__g,[Text.Encoding]::UTF8);try{$__src=$__r.ReadToEnd()}finally{$__r.Dispose();$__g.Dispose()}}finally{if($null -ne $__fs){$__fs.Dispose()}}}catch{[Console]::Error.WriteLine("Failed to load staged PowerShell control script [${stagedFileName}]: $($_.Exception.Message)");[Console]::Error.Flush();Start-Sleep -Milliseconds 50;exit 74}finally{${deleteRetryLoop}}`,
    "Remove-Variable __p,__fs,__a,__g,__r -ErrorAction SilentlyContinue",
    "&([ScriptBlock]::Create(($__src,(Remove-Variable __src -ErrorAction SilentlyContinue))[0]))",
  ].join(";");
  const encodedLoader = encodePowerShell(loader);
  if (encodedLoader.length > MAX_ENCODED_POWERSHELL_CHARS) {
    throw new Error("PowerShell control script exceeds Windows command-line limit");
  }

  return {
    command: `${exe} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${encodedLoader}`,
    ...(existingInput !== undefined ? { input: existingInput } : {}),
    stageCommands,
    stagedFileName,
    stagedGzipBytes,
    cleanupCommand,
  };
}

export function utf8BytesExpression(value: string): string {
  const encoded = Buffer.from(value, "utf8").toString("base64");
  return `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}'))`;
}

function hasUnsafeSingleQuoteLiteralChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x09 || code === 0x0a) continue;
    if (code === 0x0d) {
      // Standalone CR (not CRLF) is normalized to LF by PowerShell's script tokenizer;
      // fall back to exact UTF-8 Base64 bytes if standalone CR is present.
      if (value.charCodeAt(i + 1) !== 0x0a) return true;
      continue;
    }
    if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
      return true;
    }
    // Reject unpaired UTF-16 surrogates
    if (code >= 0xd800 && code <= 0xdbff) {
      const low = value.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Emit a raw compressible PowerShell single-quoted string literal when `value` contains no
 * unsafe control characters or lone CR/surrogates, preserving Gzip compressibility so ~5-8 KB
 * scripts fit inside a single 1-RTT `-EncodedCommand`. Escapes all 5 single-quote characters
 * recognized by PowerShell's lexer (`'`, `\u2018`..`\u201b`).
 */
export function powerShellTextExpression(value: string): string {
  if (hasUnsafeSingleQuoteLiteralChars(value)) {
    return utf8BytesExpression(value);
  }
  return `'${value.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

async function sftpCloseHandleQuiet(sftp: SFTPWrapper, handle: Buffer): Promise<void> {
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

async function writeStagedFileViaSftp(
  sftp: SFTPWrapper,
  sftpPath: string,
  content: Buffer,
  options: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<void> {
  const { signal, timeoutMs = SFTP_STAGE_RPC_TIMEOUT_MS } = options;
  if (signal?.aborted) throw new Error("aborted");

  const handle = await runSftpRpc<Buffer>(
    sftp,
    "open",
    (cb) =>
      sftp.open(
        sftpPath,
        OPEN_MODE.CREAT | OPEN_MODE.TRUNC | OPEN_MODE.WRITE,
        0o600,
        cb,
      ),
    { timeoutMs, signal },
  );

  let closed = false;
  const closeOnce = async () => {
    if (closed) return;
    closed = true;
    await sftpCloseHandleQuiet(sftp, handle);
  };

  try {
    for (let offset = 0; offset < content.length; offset += SFTP_STAGE_CHUNK_BYTES) {
      if (signal?.aborted) throw new Error("aborted");
      const len = Math.min(SFTP_STAGE_CHUNK_BYTES, content.length - offset);
      await runSftpRpc<void>(
        sftp,
        "write",
        (cb) => sftp.write(handle, content, offset, len, offset, (err) => cb(err)),
        { timeoutMs, signal },
      );
    }
    await closeOnce();
  } catch (err) {
    await closeOnce();
    if (!signal?.aborted && sftpIsOpen(sftp)) {
      await sftpUnlinkQuiet(sftp, sftpPath);
    }
    throw err;
  }
}

export interface RunPowerShellPlanContext {
  checked?: boolean;
  remoteTempDir?: string;
  sftpDisabled?: boolean;
  onSftpUnavailable?: () => void;
  onSftpTempPathUnusable?: () => void;
  stageSignal?: AbortSignal;
}

export async function runPowerShellPlan(
  executor: SshExecutor,
  plan: PowerShellExecutionPlan,
  runOptions: SshRunOptions = {},
  context: RunPowerShellPlanContext = {},
): Promise<SshRunResult> {
  const checked = context.checked === true;
  if (context.stageSignal?.aborted || runOptions.signal?.aborted) {
    throw new Error("aborted");
  }

  // When a direct caller (e.g. BackgroundJobManager) passes `timeoutSeconds` without an external
  // `stageSignal` supervisor, enforce a single total deadline across staging + final execution.
  const totalDeadlineAt =
    context.stageSignal === undefined && runOptions.timeoutSeconds !== undefined
      ? Date.now() + runOptions.timeoutSeconds * 1_000
      : undefined;
  let deadlineAc: AbortController | undefined;
  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  let deadlineExpired = false;
  const onCallerAbort = () => deadlineAc?.abort();

  if (totalDeadlineAt !== undefined) {
    deadlineAc = new AbortController();
    const budgetMs = Math.max(1, totalDeadlineAt - Date.now());
    deadlineTimer = setTimeout(() => {
      deadlineExpired = true;
      deadlineAc?.abort();
    }, budgetMs);
    deadlineTimer.unref?.();
    runOptions.signal?.addEventListener("abort", onCallerAbort, { once: true });
    if (runOptions.signal?.aborted) deadlineAc.abort();
  }

  const effectiveStageSignal = context.stageSignal ?? deadlineAc?.signal ?? runOptions.signal;
  const remainingSeconds = (fallbackSeconds: number): number => {
    if (totalDeadlineAt === undefined) return fallbackSeconds;
    const remMs = totalDeadlineAt - Date.now();
    if (remMs <= 0) {
      deadlineExpired = true;
      throw new Error(`timeout:${runOptions.timeoutSeconds}`);
    }
    return Math.max(0.25, remMs / 1_000);
  };

  const verifyStagedBootstrap = (res: SshRunResult): SshRunResult => {
    if (plan.stagedFileName) {
      const stderrText = res.stderr.toString("utf8");
      for (const prefix of [
        `Missing staged PowerShell control script [${plan.stagedFileName}]`,
        `Failed to load staged PowerShell control script [${plan.stagedFileName}]`,
      ]) {
        if (stderrText.includes(prefix)) {
          const line =
            stderrText
              .split(/\r?\n/)
              .find((l) => l.includes(prefix))
              ?.trim() ?? prefix;
          throw new Error(line);
        }
      }
    }
    return res;
  };

  let stagedViaSftpPath: string | undefined;
  let stagedOnRemote = false;
  const clientMaybe = executor as Partial<SshRemoteClient>;

  try {
    if (plan.stagedFileName && plan.stagedGzipBytes) {
      const canTrySftp =
        !context.sftpDisabled
        && typeof clientMaybe.withSftp === "function"
        && Boolean(context.remoteTempDir)
        && !context.remoteTempDir!.startsWith("\\\\");

      if (canTrySftp) {
        const targetSftpPath = toSftpPath(
          "windows",
          win32.join(context.remoteTempDir!, plan.stagedFileName),
        );
        try {
          const rpcTimeoutMs = Math.min(
            SFTP_STAGE_RPC_TIMEOUT_MS,
            Math.max(1_000, Math.floor(remainingSeconds(15) * 1_000)),
          );
          await clientMaybe.withSftp!(
            (sftp) =>
              writeStagedFileViaSftp(sftp, targetSftpPath, plan.stagedGzipBytes!, {
                signal: effectiveStageSignal,
                timeoutMs: rpcTimeoutMs,
              }),
            effectiveStageSignal,
          );
          stagedViaSftpPath = targetSftpPath;
          stagedOnRemote = true;
        } catch (err) {
          if (deadlineExpired && !runOptions.signal?.aborted) {
            throw new Error(`timeout:${runOptions.timeoutSeconds}`);
          }
          if (
            effectiveStageSignal?.aborted
            || /^aborted$/i.test(err instanceof Error ? err.message : String(err))
          ) {
            throw new Error("aborted");
          }
          // Because staging occurs BEFORE `plan.command` is dispatched, a dropped connection here
          // never started the user's command; surface as connection loss rather than IN_FLIGHT.
          if (err instanceof InFlightTransportError) {
            throw new Ssh2ConnectionError(
              `SSH connection dropped before command execution (while staging PowerShell script): ${err.message}`,
              { cause: err },
            );
          }
          if (err instanceof SftpUnavailableError) {
            context.onSftpUnavailable?.();
          } else {
            const code = (err as { code?: unknown })?.code;
            if (code === 2 || code === 3) {
              // NO_SUCH_FILE / PERMISSION_DENIED (e.g. chrooted SFTP root where %TEMP% is inaccessible)
              context.onSftpTempPathUnusable?.();
            }
          }
          // Fall through to zero-stdin inline `-EncodedCommand` staging chunks.
        }
      }

      if (!stagedOnRemote) {
        const chunks = plan.stageCommands ?? [];
        if (chunks.length > MAX_FALLBACK_STAGE_CHUNKS) {
          throw new Error(
            `Oversized PowerShell script exceeds non-SFTP staging limit (${chunks.length} chunks > ${MAX_FALLBACK_STAGE_CHUNKS})`,
          );
        }
        try {
          for (let i = 0; i < chunks.length; i++) {
            if (effectiveStageSignal?.aborted) throw new Error("aborted");
            await executor.runChecked(chunks[i]!, {
              timeoutSeconds: Math.min(20, remainingSeconds(20)),
              signal: effectiveStageSignal,
            });
            stagedOnRemote = true;
          }
        } catch (stageErr) {
          if (
            stagedOnRemote
            && plan.cleanupCommand
            && !(stageErr instanceof InFlightTransportError)
            && clientMaybe.isConnected?.() !== false
          ) {
            await executor
              .run(plan.cleanupCommand, {
                timeoutSeconds: 5,
                captureOutput: false,
                controlPriority: true,
              })
              .catch(() => undefined);
          }
          if (deadlineExpired && !runOptions.signal?.aborted) {
            throw new Error(`timeout:${runOptions.timeoutSeconds}`);
          }
          if (stageErr instanceof InFlightTransportError) {
            throw new Ssh2ConnectionError(
              `SSH connection dropped before command execution (while staging PowerShell script): ${stageErr.message}`,
              { cause: stageErr },
            );
          }
          throw stageErr;
        }
      }
    }

    if (effectiveStageSignal?.aborted || runOptions.signal?.aborted) {
      throw new Error("aborted");
    }

    const finalRunOptions: SshRunOptions = {
      ...runOptions,
      ...(totalDeadlineAt !== undefined
        ? {
            timeoutSeconds: remainingSeconds(runOptions.timeoutSeconds!),
            signal: deadlineAc?.signal,
          }
        : {}),
      ...(plan.input !== undefined ? { input: plan.input } : {}),
    };

    const res = checked
      ? await executor.runChecked(plan.command, finalRunOptions)
      : await executor.run(plan.command, finalRunOptions);
    return verifyStagedBootstrap(res);
  } catch (execErr) {
    // Normally the remote loader deletes `stagedFileName` before executing line 1 of the script,
    // even if the script later throws or is killed on timeout. Clean up best-effort in case the
    // channel failed or aborted before PowerShell even started reading the staged file.
    if (
      stagedOnRemote
      && !(execErr instanceof InFlightTransportError)
      && clientMaybe.isConnected?.() !== false
    ) {
      if (stagedViaSftpPath && typeof clientMaybe.withSftp === "function") {
        const unlinkAc = new AbortController();
        const unlinkGuard = setTimeout(() => unlinkAc.abort(), 3_000);
        unlinkGuard.unref?.();
        await clientMaybe
          .withSftp((sftp) => sftpUnlinkQuiet(sftp, stagedViaSftpPath!), unlinkAc.signal)
          .catch(() => undefined)
          .finally(() => clearTimeout(unlinkGuard));
      } else if (plan.cleanupCommand) {
        await executor
          .run(plan.cleanupCommand, {
            timeoutSeconds: 5,
            captureOutput: false,
            controlPriority: true,
          })
          .catch(() => undefined);
      }
    }
    if (deadlineExpired && !runOptions.signal?.aborted) {
      throw new Error(`timeout:${runOptions.timeoutSeconds}`);
    }
    throw execErr;
  } finally {
    if (deadlineTimer) clearTimeout(deadlineTimer);
    runOptions.signal?.removeEventListener("abort", onCallerAbort);
  }
}

function decodeUtf8Base64(value: string): string {
  return Buffer.from(value, "base64").toString("utf8");
}

function normalizeWildcardGlob(rawGlob: string): { primary: string; zeroDir: string } {
  if (!rawGlob.trim()) return { primary: "", zeroDir: "" };
  let g = rawGlob.replace(/\\/g, "/");
  while (g.startsWith("./")) g = g.slice(2);
  while (g.startsWith("**/")) g = g.slice(3);
  if (!g || g === "**") return { primary: "*", zeroDir: "*" };
  const zeroDir = g.replace(/\/\*\*\//g, "/");
  return { primary: g, zeroDir };
}

function wrappedPowerShellScript(body: string): string {
  return `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$__mcp_utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $__mcp_utf8
[Console]::OutputEncoding = $__mcp_utf8
$OutputEncoding = $__mcp_utf8
Remove-Variable __mcp_utf8 -ErrorAction SilentlyContinue
if (Get-Variable -Name PSStyle -ErrorAction SilentlyContinue) { $PSStyle.OutputRendering = 'PlainText' }
try {
${body}
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
`;
}

function parseFrame(text: string, prefix: string): string | undefined {
  const marker = `\u001e${prefix}\u001f`;
  const start = text.lastIndexOf(marker);
  const end = start === -1 ? -1 : text.indexOf("\u001e", start + marker.length);
  return start === -1 || end === -1 ? undefined : text.slice(start + marker.length, end);
}

function validateWindowsPath(label: string, value: string): string {
  if (
    !value
    || !isFullyQualifiedWindowsPath(value)
    || value.startsWith("\\\\?\\")
    || value.startsWith("\\\\.\\")
    || /[\0\r\n\u001e\u001f]/.test(value)
  ) {
    throw new Error(`SSH returned an invalid remote Windows ${label}: ${JSON.stringify(value)}`);
  }
  return win32.normalize(value);
}

interface PowerShellHooks {
  before?: string;
  finally?: string;
}

function applyHooks(body: string, hooks?: PowerShellHooks): string {
  return hooks?.finally !== undefined
    ? `${hooks.before ?? ""}\ntry {\n${body}\n} finally {\n${hooks.finally}\n}`
    : `${hooks?.before ?? ""}\n${body}`;
}

function controlDirName(token: string): string {
  return `ssh-mcp-win-${token}`;
}

function buildProcessControlHooks(token: string): PowerShellHooks {
  const dir = controlDirName(token);
  return {
    before: `
$__mcp_ctrlDir = Join-Path ([IO.Path]::GetTempPath()) '${dir}'
$__mcp_statePath = Join-Path $__mcp_ctrlDir 'state'
[IO.Directory]::CreateDirectory($__mcp_ctrlDir) | Out-Null
$__mcp_ctrlUtf8 = New-Object Text.UTF8Encoding($false)
$__mcp_startedAt = (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
[IO.File]::WriteAllText($__mcp_statePath, ("$PID $__mcp_startedAt"), $__mcp_ctrlUtf8)
Remove-Variable __mcp_statePath,__mcp_ctrlUtf8,__mcp_startedAt -ErrorAction SilentlyContinue
`,
    finally: `
Remove-Item -LiteralPath $__mcp_ctrlDir -Recurse -Force -ErrorAction SilentlyContinue
`,
  };
}

function buildProcessTreeKillCommand(shell: RemoteShell, token: string): string {
  const dir = controlDirName(token);
  const controller = `
$ErrorActionPreference = 'Stop'
$controlDirectory = Join-Path ([IO.Path]::GetTempPath()) '${dir}'
$statePath = Join-Path $controlDirectory 'state'
for ($attempt = 0; $attempt -lt 30 -and -not [IO.File]::Exists($statePath); $attempt++) {
  Start-Sleep -Milliseconds 100
}
if (-not [IO.File]::Exists($statePath)) { exit 75 }
$rootParts = [IO.File]::ReadAllText($statePath).Trim() -split ' '
$rootProcessId = 0
$rootStartedAt = [long]0
if ($rootParts.Count -ne 2 -or -not [int]::TryParse($rootParts[0], [ref]$rootProcessId) -or $rootProcessId -le 0 -or -not [long]::TryParse($rootParts[1], [ref]$rootStartedAt)) { exit 76 }
$rootProcess = Get-Process -Id $rootProcessId -ErrorAction SilentlyContinue
if ($null -eq $rootProcess -or $rootProcess.StartTime.ToUniversalTime().Ticks -ne $rootStartedAt) {
  Remove-Item -LiteralPath $controlDirectory -Recurse -Force -ErrorAction SilentlyContinue
  exit 77
}
& taskkill.exe /PID $rootProcessId /T /F 2>$null | Out-Null
$exitCode = $LASTEXITCODE
if ($exitCode -eq 0) {
  Remove-Item -LiteralPath $controlDirectory -Recurse -Force -ErrorAction SilentlyContinue
}
exit $exitCode
`;
  return buildPowerShellInvocation(shell, controller);
}

function buildShellCompletion(token: string): SshRunCompletion {
  return {
    startMarker: Buffer.from(`\u001e${WINDOWS_SHELL_COMPLETION_PREFIX}\u001f${token}\u001f`, "utf8"),
    endMarker: Buffer.from("\u001e", "utf8"),
    graceMs: WINDOWS_SHELL_COMPLETION_GRACE_MS,
  };
}

function buildShellCompletionScript(token: string): string {
  return `
$__mcp_compCode = $(if ($__mcp_completed) { [string]$__mcp_exitCode } else { '?' })
$__mcp_compFrame = ([char]30 + '${WINDOWS_SHELL_COMPLETION_PREFIX}' + [char]31 + '${token}' + [char]31 + $__mcp_compCode + [char]30)
$__mcp_compBytes = [Text.Encoding]::UTF8.GetBytes($__mcp_compFrame)
$__mcp_compStream = [Console]::OpenStandardError()
$__mcp_compStream.Write($__mcp_compBytes, 0, $__mcp_compBytes.Length)
$__mcp_compStream.Flush()
`;
}

export class WindowsAdapter implements RemoteAdapter {
  readonly platform = "windows" as const;
  private remoteTempDir?: string;
  private sftpStageDisabled = false;

  constructor(
    private readonly executor: SshExecutor,
    readonly shell: "pwsh" | "powershell",
  ) {}

  get tempDirectory(): string | undefined {
    return this.remoteTempDir;
  }

  private async runControlledPowerShell(
    buildPlan: (hooks?: PowerShellHooks) => PowerShellExecutionPlan,
    options: SshRunOptions,
    checked: boolean,
  ): Promise<SshRunResult> {
    const { signal, timeoutSeconds, input: _originalInput, ...restRunOptions } = options;
    if (signal?.aborted) throw new Error("aborted");

    const planContext: RunPowerShellPlanContext = {
      checked,
      remoteTempDir: this.remoteTempDir,
      sftpDisabled: this.sftpStageDisabled,
      onSftpUnavailable: () => {
        this.sftpStageDisabled = true;
      },
      onSftpTempPathUnusable: () => {
        this.sftpStageDisabled = true;
      },
    };

    const controlled = signal !== undefined || timeoutSeconds !== undefined;
    if (!controlled) {
      const plan = buildPlan();
      return runPowerShellPlan(this.executor, plan, restRunOptions, planContext);
    }

    const token = randomBytes(12).toString("hex");
    const preExecController = new AbortController();
    const transportController = new AbortController();
    const plan = buildPlan(buildProcessControlHooks(token));
    let mainDispatched = false;
    let stopReason: "aborted" | "timeout" | undefined;
    let stopPromise: Promise<void> | undefined;
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;

    const requestStop = (reason: "aborted" | "timeout") => {
      if (stopReason) return;
      stopReason = reason;
      preExecController.abort();
      if (!mainDispatched) {
        // Still staging or queued for a channel slot: abort immediately without polling remote
        // `$statePath` for 3s so the cancelled command can never launch after cleanup gives up.
        transportController.abort();
        return;
      }
      const killAc = new AbortController();
      const killGuard = setTimeout(() => killAc.abort(), 4_500);
      killGuard.unref?.();
      stopPromise = this.executor
        .run(buildProcessTreeKillCommand(this.shell, token), {
          timeoutSeconds: 4,
          captureOutput: false,
          signal: killAc.signal,
          controlPriority: true,
        })
        .then(() => undefined)
        .catch(() => undefined)
        .finally(() => {
          clearTimeout(killGuard);
          transportController.abort();
        });
    };
    const onAbort = () => requestStop("aborted");

    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
    if (timeoutSeconds !== undefined) {
      timeoutHandle = setTimeout(() => requestStop("timeout"), timeoutSeconds * 1_000);
      timeoutHandle.unref?.();
    }

    let result: SshRunResult | undefined;
    let runError: unknown;
    try {
      result = await runPowerShellPlan(
        this.executor,
        plan,
        {
          ...restRunOptions,
          signal: transportController.signal,
          onDispatched: () => {
            mainDispatched = true;
          },
        },
        {
          ...planContext,
          stageSignal: preExecController.signal,
        },
      );
    } catch (error) {
      runError = error;
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      signal?.removeEventListener("abort", onAbort);
      if (stopPromise) await stopPromise;
    }

    if (stopReason === "aborted") throw new Error("aborted");
    if (stopReason === "timeout") {
      throw new Error(`Command timed out after ${timeoutSeconds}s (remote process tree terminated)`);
    }
    if (runError) throw runError;
    if (!result) throw new Error("SSH command ended without a result");
    return result;
  }

  private runScript(script: string, options: SshRunOptions = {}, checked = true): Promise<SshRunResult> {
    return this.runControlledPowerShell(
      (hooks) =>
        buildPowerShellExecution(
          this.shell,
          wrappedPowerShellScript(applyHooks(script, hooks)),
          options.input,
        ),
      options,
      checked,
    );
  }

  private async runFramedScript<T>(
    label: string,
    script: string,
    options: SshRunOptions,
    parse: (payload: Buffer) => T,
    onFinalTruncationError?: (lastRawBytes: number) => Error,
  ): Promise<T> {
    let lastRawBytes = 0;
    for (let attempt = 1; attempt <= MAX_TRUNCATION_RETRY_ATTEMPTS; attempt++) {
      if (options.signal?.aborted) throw new Error("aborted");
      const token = randomBytes(12).toString("hex");
      const sentinel = buildEofSentinel(token);
      const drainHold = attempt > 1 ? "\nStart-Sleep -Milliseconds 50" : "";
      const framedBody = `
& {
${script}
}
[Console]::Out.Flush()
$__e = [Text.Encoding]::UTF8.GetBytes(([char]30 + 'SSH_MCP_EOF' + [char]31 + '${token}' + [char]30))
$__o = [Console]::OpenStandardOutput()
$__o.Write($__e, 0, $__e.Length)
$__o.Flush()${drainHold}
`;
      const res = await this.runScript(framedBody, options, true);
      const stripped = stripTrailingEofSentinel(res.stdout, sentinel);
      if (stripped === undefined) {
        lastRawBytes = res.stdout.length;
        continue;
      }
      try {
        return parse(stripped);
      } catch (err) {
        if (err instanceof TruncatedControlOutputError) {
          lastRawBytes = stripped.length;
          continue;
        }
        throw err;
      }
    }
    if (onFinalTruncationError) {
      throw onFinalTruncationError(lastRawBytes);
    }
    throw new Error(
      `Remote control output was truncated before completion (${label}, received ${lastRawBytes} bytes without EOF frame)`,
    );
  }

  async inspectEnvironment(): Promise<RemoteEnvironment> {
    for (let attempt = 1; attempt <= MAX_TRUNCATION_RETRY_ATTEMPTS; attempt++) {
      const drainHold = attempt > 1 ? "\nStart-Sleep -Milliseconds 50" : "";
      const body = `
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'PowerShell is not running on Windows' }
$homePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
$tempPath = [IO.Path]::GetTempPath()
$frame = ([char]30 + 'SSH_MCP_WIN_ENV' + [char]31 + $homePath + "\`t" + $tempPath + [char]30)
$bytes = [Text.Encoding]::UTF8.GetBytes($frame)
$stdout = [Console]::OpenStandardOutput()
$stdout.Write($bytes, 0, $bytes.Length)
$stdout.Flush()${drainHold}
`;
      const probe = await this.executor.runChecked(
        buildPowerShellInvocation(this.shell, wrappedPowerShellScript(body)),
        { timeoutSeconds: 15 },
      );
      const payload = parseFrame(probe.stdout.toString("utf8"), "SSH_MCP_WIN_ENV");
      if (payload) {
        const [homeRaw, tempRaw] = payload.split("\t", 2);
        const home = validateWindowsPath("HOME", homeRaw ?? "");
        if (tempRaw) {
          try {
            this.remoteTempDir = validateWindowsPath("TEMP", tempRaw);
          } catch {
            this.remoteTempDir = undefined;
          }
        }
        return {
          platform: this.platform,
          shell: this.shell,
          home,
        };
      }
    }
    throw new Error("Could not determine remote Windows user profile directory");
  }

  async stat(remotePath: string, signal?: AbortSignal): Promise<RemoteStatResult> {
    return this.runFramedScript(
      `stat ${remotePath}`,
      `
$p = ${utf8BytesExpression(remotePath)}
if ([IO.File]::Exists($p)) {
  $fi = [IO.FileInfo]::new($p)
  $ms = [DateTimeOffset]::new($fi.LastWriteTimeUtc).ToUnixTimeMilliseconds()
  [Console]::Out.WriteLine("file\`t$($fi.Length)\`t$ms")
} elseif ([IO.Directory]::Exists($p)) {
  $di = [IO.DirectoryInfo]::new($p)
  $ms = [DateTimeOffset]::new($di.LastWriteTimeUtc).ToUnixTimeMilliseconds()
  [Console]::Out.WriteLine("directory\`t0\`t$ms")
} else {
  [Console]::Out.WriteLine("missing\`t0\`t")
}
`,
      { signal, timeoutSeconds: 15 },
      (payload) => {
        const [kind, sizeStr, mtimeStr] = payload.toString("utf8").trim().split("\t");
        if (!kind) {
          throw new TruncatedControlOutputError("empty stat output");
        }
        if (kind === "missing") {
          return { exists: false, type: "missing", size: 0 };
        }
        if (kind !== "file" && kind !== "directory" && kind !== "other") {
          throw new TruncatedControlOutputError(`unexpected stat kind: ${kind}`);
        }
        const mtimeMs = mtimeStr ? Number(mtimeStr) : NaN;
        return {
          exists: true,
          type: kind,
          size: Number(sizeStr) || 0,
          mtimeMs: Number.isFinite(mtimeMs) ? mtimeMs : undefined,
        };
      },
    );
  }

  async sha256(remotePath: string, signal?: AbortSignal): Promise<string> {
    return this.runFramedScript(
      `sha256 ${remotePath}`,
      `
$p = ${utf8BytesExpression(remotePath)}
if (-not [IO.File]::Exists($p)) { throw "File not found: $p" }
$sha = [Security.Cryptography.SHA256]::Create()
$fs = [IO.File]::OpenRead($p)
try {
  $hash = $sha.ComputeHash($fs)
  $hex = ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
  [Console]::Out.WriteLine($hex)
} finally {
  $fs.Dispose()
  $sha.Dispose()
}
`,
      { signal, timeoutSeconds: 180 },
      (payload) => {
        const hex = payload.toString("utf8").trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(hex)) {
          throw new Error(`Invalid SHA-256 output from remote Windows host: ${JSON.stringify(hex)}`);
        }
        return hex;
      },
    );
  }

  async readFileRaw(remotePath: string, signal?: AbortSignal): Promise<Buffer> {
    return this.runFramedScript(
      `read ${remotePath}`,
      `
$p = ${utf8BytesExpression(remotePath)}
if ([IO.Directory]::Exists($p)) { throw "Path is a directory: $p" }
if (-not [IO.File]::Exists($p)) { throw "File not found: $p" }
$fs = [IO.File]::OpenRead($p)
$stdout = [Console]::OpenStandardOutput()
try {
  $buf = New-Object byte[] 65536
  while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
    $stdout.Write($buf, 0, $n)
  }
  $stdout.Flush()
} finally {
  $fs.Dispose()
}
`,
      { signal, timeoutSeconds: 120 },
      (payload) => Buffer.from(payload),
      (lastRawBytes) =>
        new Error(
          `Remote stdout stream was truncated before EOF while reading ${remotePath} (received ${lastRawBytes} bytes without completion frame)`,
        ),
    );
  }

  async readFileLines(
    remotePath: string,
    startLine: number,
    endLine: number,
    signal?: AbortSignal,
  ): Promise<RemoteReadLinesResult> {
    const s = Math.max(1, Math.floor(startLine));
    const e = Math.max(s, Math.floor(endLine));
    return this.runFramedScript(
      `readFileLines ${remotePath}`,
      `
$p = ${utf8BytesExpression(remotePath)}
if ([IO.Directory]::Exists($p)) { throw "Path is a directory: $p" }
if (-not [IO.File]::Exists($p)) { throw "File not found: $p" }
$total = 0
foreach ($line in [IO.File]::ReadLines($p)) {
  $total += 1
  if ($total -ge ${s} -and $total -le ${e}) {
    [Console]::Out.WriteLine($line)
  }
}
[Console]::Out.Flush()
$frame = ([char]30 + 'SSH_MCP_LINES' + [char]31 + $total + [char]30)
$bytes = [Text.Encoding]::UTF8.GetBytes($frame)
$stdout = [Console]::OpenStandardOutput()
$stdout.Write($bytes, 0, $bytes.Length)
$stdout.Flush()
`,
      { signal, timeoutSeconds: 60 },
      (payloadBuf) => {
        const full = payloadBuf.toString("utf8");
        const marker = "\u001eSSH_MCP_LINES\u001f";
        const idx = full.lastIndexOf(marker);
        if (idx === -1) {
          throw new TruncatedControlOutputError("missing SSH_MCP_LINES frame");
        }
        const parsedCount = parseFrame(full.slice(idx), "SSH_MCP_LINES");
        if (parsedCount === undefined) {
          throw new TruncatedControlOutputError("incomplete SSH_MCP_LINES frame");
        }
        const totalLines = Number(parsedCount);
        if (!Number.isInteger(totalLines) || totalLines < 0) {
          throw new Error("Invalid total line count returned by remote Windows host");
        }
        return {
          text: full.slice(0, idx),
          totalLines,
          startLine: totalLines === 0 ? 0 : Math.min(s, totalLines),
          endLine: totalLines === 0 ? 0 : Math.min(e, totalLines),
        };
      },
    );
  }

  async writeFileAtomic(
    remotePath: string,
    content: Buffer,
    options: RemoteWriteOptions = {},
    signal?: AbortSignal,
  ): Promise<{ created: boolean }> {
    const token = randomBytes(8).toString("hex");
    const overwrite = options.overwrite === true ? "$true" : "$false";
    const createDirs = options.createDirs !== false ? "$true" : "$false";

    const res = await this.runScript(`
$dst = ${utf8BytesExpression(remotePath)}
if ([IO.Directory]::Exists($dst)) { throw "Target path is a directory: $dst" }
$existed = [IO.File]::Exists($dst)
if ($existed -and -not ${overwrite}) {
  throw "File already exists: $dst (pass overwrite=true to replace)"
}
$parent = [IO.Path]::GetDirectoryName($dst)
if ($parent -and -not [IO.Directory]::Exists($parent)) {
  if (${createDirs}) {
    [void][IO.Directory]::CreateDirectory($parent)
  } else {
    throw "Parent directory does not exist: $parent"
  }
}
$name = [IO.Path]::GetFileName($dst)
$tmp = Join-Path $parent (".$name.ssh-mcp-tmp.${token}")
$remaining = [long]${content.length}
$inputStream = [Console]::OpenStandardInput()
$out = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
$committed = $false
try {
  $buffer = New-Object byte[] 65536
  while ($remaining -gt 0) {
    $count = [int][Math]::Min([long]$buffer.Length, $remaining)
    $read = $inputStream.Read($buffer, 0, $count)
    if ($read -le 0) { throw "stdin closed before declared file payload was received" }
    $out.Write($buffer, 0, $read)
    $remaining -= $read
  }
  $out.Flush($true)
  $out.Dispose()
  if ($existed) {
    [IO.File]::Replace($tmp, $dst, [NullString]::Value, $true)
  } else {
    [IO.File]::Move($tmp, $dst)
  }
  $committed = $true
  if ($existed) { [Console]::Out.Write('REPLACED') } else { [Console]::Out.Write('CREATED') }
} finally {
  try { $out.Dispose() } catch {}
  if (-not $committed -and [IO.File]::Exists($tmp)) {
    try { [IO.File]::Delete($tmp) } catch {}
  }
}
`, { input: content, signal, timeoutSeconds: 120 });

    return { created: res.stdout.toString("utf8").trim() === "CREATED" };
  }

  async mkdir(remotePath: string, signal?: AbortSignal): Promise<void> {
    await this.runScript(`
$p = ${utf8BytesExpression(remotePath)}
[void][IO.Directory]::CreateDirectory($p)
`, { signal, timeoutSeconds: 15 });
  }

  async listDirectory(
    remotePath: string,
    options: { showHidden?: boolean; maxEntries?: number } = {},
    signal?: AbortSignal,
  ): Promise<{ entries: RemoteDirEntry[]; truncated: boolean }> {
    const showHidden = options.showHidden !== false ? "$true" : "$false";
    const maxEntries = Math.max(1, Math.min(5_000, options.maxEntries ?? 500));

    return this.runFramedScript(
      `listDirectory ${remotePath}`,
      `
$p = ${utf8BytesExpression(remotePath)}
if (-not [IO.Directory]::Exists($p)) {
  if ([IO.File]::Exists($p)) { throw "Not a directory: $p" }
  throw "Path not found: $p"
}
$di = [IO.DirectoryInfo]::new($p)
$count = 0
$truncated = 0
foreach ($entry in $di.EnumerateFileSystemInfos()) {
  $hidden = (($entry.Attributes -band [IO.FileAttributes]::Hidden) -ne 0) -or $entry.Name.StartsWith('.')
  if ($hidden -and -not ${showHidden}) { continue }
  if ($count -ge ${maxEntries}) { $truncated = 1; break }
  $isDir = ($entry.Attributes -band [IO.FileAttributes]::Directory) -ne 0
  $isLink = ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
  $kind = $(if ($isLink) { 'symlink' } elseif ($isDir) { 'directory' } else { 'file' })
  $size = $(if ($isDir) { 0 } else { ([IO.FileInfo]$entry).Length })
  $mtime = $entry.LastWriteTimeUtc.ToString('o')
  $encName = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($entry.Name))
  [Console]::Out.WriteLine("$kind\`t$encName\`t$size\`t$mtime")
  $count += 1
}
[Console]::Out.WriteLine("__TRUNC__\`t$truncated")
`,
      { signal, timeoutSeconds: 30 },
      (payload) => {
        const entries: RemoteDirEntry[] = [];
        let truncated = false;
        let sawTruncMarker = false;
        for (const line of payload.toString("utf8").split(/\r?\n/)) {
          if (!line) continue;
          if (line.startsWith("__TRUNC__\t")) {
            sawTruncMarker = true;
            truncated = line.split("\t")[1] === "1";
            break;
          }
          const [kind, encName, sizeStr, mtime] = line.split("\t");
          if (!kind || !encName) continue;
          entries.push({
            name: decodeUtf8Base64(encName),
            type:
              kind === "file" || kind === "directory" || kind === "symlink" ? kind : "other",
            size: Number(sizeStr) || 0,
            mtime: mtime || undefined,
          });
        }
        if (!sawTruncMarker) {
          throw new TruncatedControlOutputError("missing __TRUNC__ directory listing footer");
        }
        entries.sort((a, b) => {
          if (a.type === "directory" && b.type !== "directory") return -1;
          if (a.type !== "directory" && b.type === "directory") return 1;
          return a.name.localeCompare(b.name);
        });
        return { entries, truncated };
      },
    );
  }

  async findEntries(
    remotePath: string,
    pattern: string,
    limit: number,
    signal?: AbortSignal,
  ): Promise<RemoteFindEntry[]> {
    const safeLimit = Math.max(1, Math.min(2_000, limit));
    const normalizedGlob = normalizeWildcardGlob(pattern);
    return this.runFramedScript(
      `findEntries ${remotePath}`,
      `
$root = [IO.Path]::GetFullPath(${utf8BytesExpression(remotePath)})
if (-not [IO.Directory]::Exists($root)) { throw "Directory not found: $root" }
$pattern = ${utf8BytesExpression(normalizedGlob.primary)}
$zeroPattern = ${utf8BytesExpression(normalizedGlob.zeroDir)}
$matchPath = $pattern.Contains('/')
$matcher = New-Object System.Management.Automation.WildcardPattern($pattern, [System.Management.Automation.WildcardOptions]::IgnoreCase)
$zeroMatcher = $(if ($zeroPattern -ne $pattern) { New-Object System.Management.Automation.WildcardPattern($zeroPattern, [System.Management.Automation.WildcardOptions]::IgnoreCase) } else { $null })
$stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
$stack.Push([IO.DirectoryInfo]::new($root))
$count = 0
while ($stack.Count -gt 0 -and $count -lt ${safeLimit}) {
  $directory = $stack.Pop()
  try { $entries = $directory.EnumerateFileSystemInfos() } catch { continue }
  foreach ($entry in $entries) {
    $isDirectory = ($entry.Attributes -band [IO.FileAttributes]::Directory) -ne 0
    if ($isDirectory -and ($entry.Name -eq '.git' -or $entry.Name -eq 'node_modules')) { continue }
    $relative = $entry.FullName.Substring($root.Length).TrimStart('\\', '/').Replace('\\', '/')
    $target = $(if ($matchPath) { $relative } else { $entry.Name })
    if ($matcher.IsMatch($target) -or ($null -ne $zeroMatcher -and $zeroMatcher.IsMatch($relative))) {
      $kind = $(if ($isDirectory) { 'D' } else { 'F' })
      $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($relative))
      [Console]::Out.WriteLine("$kind\`t$encoded")
      $count += 1
      if ($count -ge ${safeLimit}) { break }
    }
    if ($isDirectory -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
      $stack.Push([IO.DirectoryInfo]$entry)
    }
  }
}
`,
      { signal, timeoutSeconds: 45 },
      (payload) => {
        const entries: RemoteFindEntry[] = [];
        for (const line of payload.toString("utf8").split(/\r?\n/)) {
          if (!line) continue;
          const [kind, encoded] = line.split("\t", 2);
          if (!encoded) continue;
          entries.push({
            path: decodeUtf8Base64(encoded).replace(/\\/g, "/"),
            isDirectory: kind === "D",
          });
        }
        return entries;
      },
    );
  }

  async grep(
    remotePath: string,
    pattern: string,
    options: RemoteGrepOptions,
    signal?: AbortSignal,
  ): Promise<RemoteGrepMatch[]> {
    const safeLimit = Math.max(1, Math.min(2_000, options.limit));
    const normalizedGlob = options.glob
      ? normalizeWildcardGlob(options.glob)
      : { primary: "", zeroDir: "" };
    return this.runFramedScript(
      `grep ${remotePath}`,
      `
$root = [IO.Path]::GetFullPath(${utf8BytesExpression(remotePath)})
if (-not [IO.Directory]::Exists($root) -and -not [IO.File]::Exists($root)) { throw "Path not found: $root" }
$pattern = ${powerShellTextExpression(pattern)}
$regexPattern = $(if (${options.literal ? "$true" : "$false"}) { [Regex]::Escape($pattern) } else { $pattern })
$regexOptions = [Text.RegularExpressions.RegexOptions]::CultureInvariant
if (${options.ignoreCase ? "$true" : "$false"}) { $regexOptions = $regexOptions -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase }
$regex = [Regex]::new($regexPattern, $regexOptions)
$glob = ${utf8BytesExpression(normalizedGlob.primary)}
$zeroGlob = ${utf8BytesExpression(normalizedGlob.zeroDir)}
$matchPath = $glob.Contains('/')
$globMatcher = $(if ($glob) { New-Object System.Management.Automation.WildcardPattern($glob, [System.Management.Automation.WildcardOptions]::IgnoreCase) } else { $null })
$zeroGlobMatcher = $(if ($glob -and $zeroGlob -ne $glob) { New-Object System.Management.Automation.WildcardPattern($zeroGlob, [System.Management.Automation.WildcardOptions]::IgnoreCase) } else { $null })
$files = New-Object 'System.Collections.Generic.Stack[System.IO.FileInfo]'
if ([IO.File]::Exists($root)) {
  $files.Push([IO.FileInfo]::new($root))
  $searchRoot = [IO.Path]::GetDirectoryName($root)
} else {
  $searchRoot = $root
  $directories = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
  $directories.Push([IO.DirectoryInfo]::new($root))
  while ($directories.Count -gt 0) {
    $directory = $directories.Pop()
    try { $entries = $directory.EnumerateFileSystemInfos() } catch { continue }
    foreach ($entry in $entries) {
      $isDirectory = ($entry.Attributes -band [IO.FileAttributes]::Directory) -ne 0
      if ($isDirectory) {
        if ($entry.Name -eq '.git' -or $entry.Name -eq 'node_modules') { continue }
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $directories.Push([IO.DirectoryInfo]$entry) }
      } else {
        $files.Push([IO.FileInfo]$entry)
      }
    }
  }
}
$count = 0
while ($files.Count -gt 0 -and $count -lt ${safeLimit}) {
  $file = $files.Pop()
  $relative = $file.FullName.Substring($searchRoot.Length).TrimStart('\\', '/').Replace('\\', '/')
  $target = $(if ($matchPath) { $relative } else { $file.Name })
  if ($null -ne $globMatcher -and -not ($globMatcher.IsMatch($target) -or ($null -ne $zeroGlobMatcher -and $zeroGlobMatcher.IsMatch($relative)))) { continue }
  $lineNumber = 0
  try {
    foreach ($text in [IO.File]::ReadLines($file.FullName)) {
      $lineNumber += 1
      if ($text.IndexOf([char]0) -ge 0) { break }
      if ($regex.IsMatch($text)) {
        $encodedPath = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($relative))
        $encodedFullPath = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($file.FullName))
        $encodedText = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
        [Console]::Out.WriteLine("$encodedPath\`t$lineNumber\`t$encodedText\`t$encodedFullPath")
        $count += 1
        if ($count -ge ${safeLimit}) { break }
      }
    }
  } catch { continue }
}
`,
      { signal, timeoutSeconds: 60 },
      (payload) => {
        const matches: RemoteGrepMatch[] = [];
        for (const line of payload.toString("utf8").split(/\r?\n/)) {
          if (!line) continue;
          const [encodedPath, rawLineNumber, encodedText, encodedFullPath] = line.split("\t", 4);
          if (!encodedPath || !encodedText || !encodedFullPath) continue;
          const lineNumber = Number(rawLineNumber);
          if (!Number.isInteger(lineNumber) || lineNumber < 1) continue;
          matches.push({
            path: decodeUtf8Base64(encodedPath).replace(/\\/g, "/"),
            fullPath: decodeUtf8Base64(encodedFullPath),
            lineNumber,
            line: decodeUtf8Base64(encodedText),
          });
        }
        return matches;
      },
    );
  }

  async exec(
    command: string,
    cwd: string,
    options: RemoteExecOptions = {},
  ): Promise<RemoteExecResult> {
    const selectedShell: "pwsh" | "powershell" =
      options.shellOverride === "pwsh" || options.shellOverride === "powershell"
        ? options.shellOverride
        : this.shell;
    const timeoutSeconds = options.timeoutSeconds ?? 60;
    const maxOutputBytes = Math.max(1_024, options.maxOutputBytes ?? 256 * 1024);
    const completionToken = randomBytes(16).toString("hex");

    const buildBody = (hooks?: PowerShellHooks) => {
      // Pipe the user scriptblock through an explicit steppable `Out-Default` pipeline and
      // call `.End()` inside `finally` BEFORE emitting the stderr completion frame or executing
      // `exit $commandExitCode`. Otherwise, top-level `exit` throws PowerShell's `ExitException`
      // without calling `Out-Default.EndProcessing()`, discarding buffered implicit `Format-Table`
      // rows (<=4-column `Select-Object` output) AND any trailing `Get-Content` strings queued
      // behind that open formatting group.
      const commandBody = `
$__mcp_exitCode = 0
$__mcp_completed = $false
$__mcp_outPipe = $null
try {
  $__mcp_cwd = ${utf8BytesExpression(cwd)}
  if (-not [IO.Directory]::Exists($__mcp_cwd)) {
    throw "Remote cwd does not exist or is inaccessible: $__mcp_cwd"
  }
  Set-Location -LiteralPath $__mcp_cwd
  Remove-Variable __mcp_cwd -ErrorAction SilentlyContinue
  $global:LASTEXITCODE = 0
  $__mcp_cmd = ${powerShellTextExpression(command)}
  $__mcp_outPipe = { Out-Default }.GetSteppablePipeline()
  $__mcp_outPipe.Begin($true)
  & ([ScriptBlock]::Create(($__mcp_cmd,(Remove-Variable __mcp_cmd -ErrorAction SilentlyContinue))[0])) | ForEach-Object { [void]$__mcp_outPipe.Process([psobject]$_) }
  if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) {
    $__mcp_exitCode = [int]$global:LASTEXITCODE
  }
  $__mcp_completed = $true
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  $__mcp_exitCode = 1
  $__mcp_completed = $true
} finally {
  if ($null -ne $__mcp_outPipe) {
    try {
      [void]$__mcp_outPipe.End()
    } catch {
      [Console]::Error.WriteLine($_.Exception.Message)
      if ($__mcp_exitCode -eq 0) { $__mcp_exitCode = 1 }
    }
    Remove-Variable __mcp_outPipe -ErrorAction SilentlyContinue
  }
  [Console]::Out.Flush()
}
if ($__mcp_completed) { exit $__mcp_exitCode }
`;
      const effectiveHooks: PowerShellHooks = {
        before: hooks?.before,
        finally: `${hooks?.finally ?? ""}\n${buildShellCompletionScript(completionToken)}`,
      };
      return buildPowerShellExecution(
        selectedShell,
        wrappedPowerShellScript(applyHooks(commandBody, effectiveHooks)),
      );
    };

    const result = await this.runControlledPowerShell(
      buildBody,
      {
        timeoutSeconds,
        maxOutputBytes,
        signal: options.signal,
        completion: buildShellCompletion(completionToken),
      },
      false,
    );

    return {
      stdout: result.stdout.toString("utf8"),
      stderr: result.stderr.toString("utf8"),
      exitCode: result.exitCode,
      stdoutTruncated: Boolean(result.stdoutTruncated),
      stderrTruncated: Boolean(result.stderrTruncated),
    };
  }
}
