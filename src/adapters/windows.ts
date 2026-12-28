import { randomBytes } from "node:crypto";
import { gzipSync } from "node:zlib";
import { win32 } from "node:path";
import { isFullyQualifiedWindowsPath } from "../config/target.js";
import type {
  SshExecutor,
  SshRunCompletion,
  SshRunOptions,
  SshRunResult,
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

export interface PowerShellExecutionPlan {
  command: string;
  input?: string | Buffer;
  stdinBootstrapToken?: string;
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
    const compressed = gzipSync(Buffer.from(script, "utf8")).toString("base64");
    const loader = [
      "$ProgressPreference='SilentlyContinue'",
      `$__data=[Convert]::FromBase64String('${compressed}')`,
      "$__in=New-Object IO.MemoryStream(,$__data)",
      "$__gzip=New-Object IO.Compression.GzipStream($__in,[IO.Compression.CompressionMode]::Decompress)",
      "$__reader=New-Object IO.StreamReader($__gzip,[Text.Encoding]::UTF8)",
      "try{$__src=$__reader.ReadToEnd()}finally{$__reader.Dispose();$__gzip.Dispose();$__in.Dispose()}",
      "Remove-Variable __data,__in,__gzip,__reader -ErrorAction SilentlyContinue",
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

  const scriptBytes = Buffer.from(script, "utf8");
  const bootToken = randomBytes(8).toString("hex");
  const loader = [
    "$ProgressPreference='SilentlyContinue'",
    "$ErrorActionPreference='Stop'",
    "$__s=[Console]::OpenStandardInput()",
    `$__b=New-Object byte[] ${scriptBytes.length}`,
    "$__o=0",
    `while($__o -lt ${scriptBytes.length}){$__n=$__s.Read($__b,$__o,${scriptBytes.length}-$__o);if($__n -le 0){[Console]::Error.WriteLine("Incomplete stdin payload for PowerShell control script [${bootToken}]: expected ${scriptBytes.length} bytes, received $__o");[Console]::Error.Flush();Start-Sleep -Milliseconds 50;exit 74};$__o+=$__n}`,
    "$__src=[Text.Encoding]::UTF8.GetString($__b)",
    "Remove-Variable __s,__b,__o,__n -ErrorAction SilentlyContinue",
    "&([ScriptBlock]::Create(($__src,(Remove-Variable __src -ErrorAction SilentlyContinue))[0]))",
  ].join(";");
  const encodedLoader = encodePowerShell(loader);
  if (encodedLoader.length > MAX_ENCODED_POWERSHELL_CHARS) {
    throw new Error("PowerShell control script exceeds Windows command-line limit");
  }

  const existingBuffer =
    existingInput === undefined
      ? undefined
      : Buffer.isBuffer(existingInput)
        ? existingInput
        : Buffer.from(existingInput, "utf8");
  const combinedInput =
    existingBuffer && existingBuffer.length > 0
      ? Buffer.concat([scriptBytes, existingBuffer])
      : scriptBytes;

  return {
    command: `${exe} -NoLogo -NoProfile -NonInteractive -EncodedCommand ${encodedLoader}`,
    input: combinedInput,
    stdinBootstrapToken: bootToken,
  };
}

export function utf8BytesExpression(value: string): string {
  const encoded = Buffer.from(value, "utf8").toString("base64");
  return `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}'))`;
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
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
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
$controlDirectory = Join-Path ([IO.Path]::GetTempPath()) '${dir}'
$statePath = Join-Path $controlDirectory 'state'
[IO.Directory]::CreateDirectory($controlDirectory) | Out-Null
$controlUtf8 = New-Object Text.UTF8Encoding($false)
$rootStartedAt = (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
[IO.File]::WriteAllText($statePath, ("$PID $rootStartedAt"), $controlUtf8)
`,
    finally: `
Remove-Item -LiteralPath $controlDirectory -Recurse -Force -ErrorAction SilentlyContinue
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
$completionExitCode = $(if ($commandCompleted) { [string]$commandExitCode } else { '?' })
$completionFrame = ([char]30 + '${WINDOWS_SHELL_COMPLETION_PREFIX}' + [char]31 + '${token}' + [char]31 + $completionExitCode + [char]30)
$completionBytes = [Text.Encoding]::UTF8.GetBytes($completionFrame)
$completionStream = [Console]::OpenStandardError()
$completionStream.Write($completionBytes, 0, $completionBytes.Length)
$completionStream.Flush()
`;
}

export class WindowsAdapter implements RemoteAdapter {
  readonly platform = "windows" as const;

  constructor(
    private readonly executor: SshExecutor,
    readonly shell: "pwsh" | "powershell",
  ) {}

  private async runControlledPowerShell(
    buildPlan: (hooks?: PowerShellHooks) => PowerShellExecutionPlan,
    options: SshRunOptions,
    checked: boolean,
  ): Promise<SshRunResult> {
    const { signal, timeoutSeconds, input: _originalInput, ...restRunOptions } = options;
    if (signal?.aborted) throw new Error("aborted");

    const verifyStdinBootstrap = (res: SshRunResult, bootToken?: string): SshRunResult => {
      if (bootToken) {
        const stderrText = res.stderr.toString("utf8");
        const marker = `Incomplete stdin payload for PowerShell control script [${bootToken}]`;
        if (stderrText.includes(marker)) {
          const line =
            stderrText
              .split(/\r?\n/)
              .find((l) => l.includes(marker))
              ?.trim() ?? marker;
          throw new Error(line);
        }
      }
      return res;
    };

    const controlled = signal !== undefined || timeoutSeconds !== undefined;
    if (!controlled) {
      const plan = buildPlan();
      const runOptions: SshRunOptions = {
        ...restRunOptions,
        ...(plan.input !== undefined ? { input: plan.input } : {}),
      };
      const res = checked
        ? await this.executor.runChecked(plan.command, runOptions)
        : await this.executor.run(plan.command, runOptions);
      return verifyStdinBootstrap(res, plan.stdinBootstrapToken);
    }

    const token = randomBytes(12).toString("hex");
    const transportController = new AbortController();
    const plan = buildPlan(buildProcessControlHooks(token));
    const runOptions: SshRunOptions = {
      ...restRunOptions,
      ...(plan.input !== undefined ? { input: plan.input } : {}),
    };
    let stopReason: "aborted" | "timeout" | undefined;
    let stopPromise: Promise<void> | undefined;
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;

    const requestStop = (reason: "aborted" | "timeout") => {
      if (stopReason) return;
      stopReason = reason;
      const killAc = new AbortController();
      const killGuard = setTimeout(() => killAc.abort(), 4_500);
      killGuard.unref?.();
      stopPromise = this.executor
        .run(buildProcessTreeKillCommand(this.shell, token), {
          timeoutSeconds: 4,
          captureOutput: false,
          signal: killAc.signal,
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
      result = checked
        ? await this.executor.runChecked(plan.command, {
            ...runOptions,
            signal: transportController.signal,
          })
        : await this.executor.run(plan.command, {
            ...runOptions,
            signal: transportController.signal,
          });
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
    return verifyStdinBootstrap(result, plan.stdinBootstrapToken);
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
$frame = ([char]30 + 'SSH_MCP_WIN_ENV' + [char]31 + $homePath + [char]30)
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
        return {
          platform: this.platform,
          shell: this.shell,
          home: validateWindowsPath("HOME", payload),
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
$pattern = ${utf8BytesExpression(pattern)}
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
      const commandBody = `
$commandExitCode = 0
$commandCompleted = $false
try {
  $targetCwd = ${utf8BytesExpression(cwd)}
  if (-not [IO.Directory]::Exists($targetCwd)) {
    throw "Remote cwd does not exist or is inaccessible: $targetCwd"
  }
  Set-Location -LiteralPath $targetCwd
  $global:LASTEXITCODE = 0
  $cmd = ${utf8BytesExpression(command)}
  & ([ScriptBlock]::Create($cmd))
  if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) {
    $commandExitCode = [int]$global:LASTEXITCODE
  }
  $commandCompleted = $true
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  $commandExitCode = 1
  $commandCompleted = $true
}
if ($commandCompleted) { exit $commandExitCode }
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
