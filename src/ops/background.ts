import { randomBytes } from "node:crypto";
import type { RemotePlatform, RemoteShell } from "../adapters/types.js";
import { buildUnixShellExecution } from "../adapters/unix.js";
import {
  buildPowerShellExecution,
  encodePowerShell,
  powerShellTextExpression,
  runPowerShellPlan,
  utf8BytesExpression,
  WindowsAdapter,
} from "../adapters/windows.js";
import { resolveExplicitRemotePath, shellQuote } from "../config/target.js";
import type { ConnectionPool, PooledConnection } from "../transport/pool.js";

export type BackgroundSignal = "TERM" | "KILL" | "INT" | "HUP" | "USR1" | "USR2";

export interface BackgroundJobRecord {
  jobId: string;
  target: string;
  label?: string;
  platform: RemotePlatform;
  shell: RemoteShell;
  cwd: string;
  command: string;
  pid: number;
  controlDir: string;
  logPath: string;
  startedAt: string;
}

export interface BackgroundStartInput {
  target: string;
  command: string;
  cwd: string;
  shell?: RemoteShell;
  label?: string;
}

export interface BackgroundStatusResult {
  jobId: string;
  target: string;
  label?: string;
  platform: RemotePlatform;
  cwd: string;
  command: string;
  pid: number;
  startedAt: string;
  running: boolean;
  exitCode: number | null;
  logPath: string;
  logSizeBytes: number;
  nextByteOffset: number;
  output: string;
}

export interface BackgroundKillResult {
  jobId: string;
  target: string;
  signal: BackgroundSignal;
  delivered: boolean;
  alreadyExited: boolean;
  cleanedUp: boolean;
}

export class BackgroundJobManager {
  private readonly jobs = new Map<string, BackgroundJobRecord>();

  getRecord(jobId: string): BackgroundJobRecord | undefined {
    return this.jobs.get(jobId);
  }

  listRecords(targetFilter?: string): BackgroundJobRecord[] {
    const list = [...this.jobs.values()];
    return targetFilter ? list.filter((j) => j.target === targetFilter) : list;
  }

  async start(
    pool: ConnectionPool,
    input: BackgroundStartInput,
    options: { signal?: AbortSignal; onConnection?: (conn: PooledConnection) => void } = {},
  ): Promise<BackgroundJobRecord> {
    if (options.signal?.aborted) throw new Error("aborted");
    const conn = await pool.acquire({ target: input.target });
    options.onConnection?.(conn);
    pool.assertWritable(conn, "ssh_bg_start");
    const cwd = resolveExplicitRemotePath(
      conn.environment.platform,
      input.cwd,
      conn.environment.home,
      "cwd",
    );
    const jobId = `bg-${randomBytes(6).toString("hex")}`;
    const startedAt = new Date().toISOString();

    if (conn.environment.platform === "unix") {
      const shell =
        input.shell === "bash" || input.shell === "zsh" || input.shell === "sh"
          ? input.shell
          : conn.environment.shell;

      const script = `
cwd=${shellQuote(cwd)}
[ -d "$cwd" ] || { printf 'Remote cwd does not exist: %s\\n' "$cwd" >&2; exit 66; }
dir="\${TMPDIR:-/tmp}/ssh-mcp-bg-${jobId}"
umask 077
mkdir -m 700 "$dir" || exit 70
log="$dir/output.log"
state="$dir/state"
exit_file="$dir/exit_code"
runner="$dir/run.sh"
cat > "$runner" <<'__SSH_MCP_BG_EOF__'
#!/bin/sh
dir=$1
cwd=$2
shell_bin=$3
cmd=$4
cd -- "$cwd" || { printf 'Failed to cd to %s\n' "$cwd" >> "$dir/output.log"; printf '66\n' > "$dir/exit_code"; exit 66; }
pgid=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]')
if [ "$pgid" = "$$" ]; then mode=group; target=$pgid; else mode=tree; target=$$; fi
printf '%s %s %s\n' "$mode" "$target" "$$" > "$dir/state.tmp" && mv -f "$dir/state.tmp" "$dir/state"
"$shell_bin" -c "$cmd" >> "$dir/output.log" 2>&1
rc=$?
printf '%s\n' "$rc" > "$dir/exit_code.tmp" && mv -f "$dir/exit_code.tmp" "$dir/exit_code"
exit "$rc"
__SSH_MCP_BG_EOF__
chmod 700 "$runner"
: > "$log"
bg_cmd=${shellQuote(input.command)}
if command -v setsid >/dev/null 2>&1; then
  setsid "$runner" "$dir" "$cwd" ${shellQuote(shell)} "$bg_cmd" </dev/null >/dev/null 2>&1 &
else
  nohup "$runner" "$dir" "$cwd" ${shellQuote(shell)} "$bg_cmd" </dev/null >/dev/null 2>&1 &
fi
bg_pid=$!
attempt=0
while [ ! -r "$state" ] && [ ! -r "$exit_file" ] && [ "$attempt" -lt 40 ]; do
  attempt=$((attempt + 1))
  sleep 0.05
done
printf '%s\\t%s\\t%s\\n' "$bg_pid" "$dir" "$log"
`;
      const unixLaunchPlan = buildUnixShellExecution(`exec sh -c ${shellQuote(script)}`);
      const res = await conn.client.runChecked(unixLaunchPlan.command, {
        ...(unixLaunchPlan.input !== undefined ? { input: unixLaunchPlan.input } : {}),
        timeoutSeconds: 20,
        signal: options.signal,
      });
      const [pidStr, controlDir, logPath] = res.stdout.toString("utf8").trim().split("\t");
      const pid = Number(pidStr);
      if (!Number.isInteger(pid) || !controlDir || !logPath) {
        throw new Error(`Unexpected Unix background launch response: ${res.stdout.toString("utf8")}`);
      }
      const record: BackgroundJobRecord = {
        jobId,
        target: conn.parsed.raw,
        label: input.label,
        platform: "unix",
        shell,
        cwd,
        command: input.command,
        pid,
        controlDir,
        logPath,
        startedAt,
      };
      this.jobs.set(jobId, record);
      return record;
    }

    // Windows detached PowerShell background job
    const shell: "pwsh" | "powershell" =
      input.shell === "pwsh" || input.shell === "powershell"
        ? input.shell
        : conn.environment.shell === "pwsh"
          ? "pwsh"
          : "powershell";
    const psExe = shell === "pwsh" ? "pwsh.exe" : "powershell.exe";
    const runnerScript = [
      "$ErrorActionPreference = 'Continue'",
      "$ProgressPreference = 'SilentlyContinue'",
      "$__utf8 = New-Object System.Text.UTF8Encoding($false)",
      "[Console]::OutputEncoding = $__utf8",
      "$OutputEncoding = $__utf8",
      `$__dir = Join-Path ([IO.Path]::GetTempPath()) 'ssh-mcp-bg-${jobId}'`,
      "$__logPath = Join-Path $__dir 'output.log'",
      "$__exitPath = Join-Path $__dir 'exit_code'",
      "$__commandPath = Join-Path $__dir 'command.ps1'",
      `Set-Location -LiteralPath (${utf8BytesExpression(cwd)})`,
      "$global:LASTEXITCODE = 0",
      "$__rc = 0",
      "$__fs = [IO.File]::Open($__logPath, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)",
      "$__sw = New-Object IO.StreamWriter($__fs, $__utf8)",
      "$__sw.AutoFlush = $true",
      "$__writeRecord = {",
      "  param($__item)",
      "  if ($null -eq $__item) { return }",
      "  if ($__item -is [string]) { $__sw.WriteLine($__item) }",
      "  elseif ($__item -is [System.Management.Automation.ErrorRecord] -and $__item.Exception -is [System.Management.Automation.RemoteException]) { $__sw.WriteLine($__item.Exception.Message) }",
      "  else { $__sw.WriteLine((($__item | Out-String).TrimEnd([char]13, [char]10))) }",
      "}",
      "try {",
      "  try {",
      "    & $__commandPath *>&1 | ForEach-Object { & $__writeRecord $_ }",
      "  } catch [System.Management.Automation.PSSecurityException] {",
      "    $__cmd = [IO.File]::ReadAllText($__commandPath, $__utf8)",
      "    & ([ScriptBlock]::Create($__cmd)) *>&1 | ForEach-Object { & $__writeRecord $_ }",
      "  }",
      "  if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { $__rc = [int]$global:LASTEXITCODE }",
      "} catch {",
      "  $__sw.WriteLine($_.Exception.Message)",
      "  $__rc = 1",
      "} finally {",
      "  try { $__sw.Dispose() } catch {}",
      "  try { $__fs.Dispose() } catch {}",
      "  if (-not [IO.File]::Exists($__exitPath)) {",
      "    [IO.File]::WriteAllText($__exitPath, [string]$__rc, $__utf8)",
      "  }",
      "}",
      "exit $__rc",
    ].join("\n");
    const encodedRunner = encodePowerShell(runnerScript);

    const launcherScript = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$cwd = ${utf8BytesExpression(cwd)}
if (-not [IO.Directory]::Exists($cwd)) { throw "Remote cwd does not exist: $cwd" }
$dir = Join-Path ([IO.Path]::GetTempPath()) 'ssh-mcp-bg-${jobId}'
[IO.Directory]::CreateDirectory($dir) | Out-Null
$logPath = Join-Path $dir 'output.log'
$statePath = Join-Path $dir 'state'
$commandPath = Join-Path $dir 'command.ps1'
[IO.File]::WriteAllText($logPath, '', $utf8)
[IO.File]::WriteAllText($commandPath, (${powerShellTextExpression(input.command)}), $utf8Bom)
$proc = Start-Process -FilePath '${psExe}' -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','${encodedRunner}') -WorkingDirectory $cwd -WindowStyle Hidden -PassThru
$startedTicks = $proc.StartTime.ToUniversalTime().Ticks
[IO.File]::WriteAllText($statePath, "$($proc.Id) $startedTicks", $utf8)
[Console]::Out.WriteLine("$($proc.Id)\`t$dir\`t$logPath")
`;
    const launchPlan = buildPowerShellExecution(shell, launcherScript);
    const res = await runPowerShellPlan(
      conn.client,
      launchPlan,
      {
        timeoutSeconds: 20,
        signal: options.signal,
      },
      {
        checked: true,
        remoteTempDir:
          conn.adapter instanceof WindowsAdapter ? conn.adapter.tempDirectory : undefined,
        sftpDisabled: conn.sftpUnsupported === true,
        onSftpUnavailable: () => {
          conn.sftpUnsupported = true;
        },
      },
    );
    const [pidStr, controlDir, logPath] = res.stdout.toString("utf8").trim().split("\t");
    const pid = Number(pidStr);
    if (!Number.isInteger(pid) || !controlDir || !logPath) {
      throw new Error(`Unexpected Windows background launch response: ${res.stdout.toString("utf8")}`);
    }
    const record: BackgroundJobRecord = {
      jobId,
      target: conn.parsed.raw,
      label: input.label,
      platform: "windows",
      shell,
      cwd,
      command: input.command,
      pid,
      controlDir,
      logPath,
      startedAt,
    };
    this.jobs.set(jobId, record);
    return record;
  }

  async status(
    pool: ConnectionPool,
    jobId: string,
    options: {
      tailLines?: number;
      byteOffset?: number;
      maxBytes?: number;
      signal?: AbortSignal;
      onConnection?: (conn: PooledConnection) => void;
    } = {},
  ): Promise<BackgroundStatusResult> {
    if (options.signal?.aborted) throw new Error("aborted");
    const record = this.jobs.get(jobId);
    if (!record) {
      throw new Error(`Unknown background job_id: ${jobId}`);
    }
    const conn = await pool.acquire({ target: record.target });
    options.onConnection?.(conn);
    const maxBytes = Math.max(1_024, Math.min(256 * 1024, options.maxBytes ?? 64 * 1024));

    if (record.platform === "unix") {
      const byteOffset = options.byteOffset !== undefined ? Math.max(0, Math.floor(options.byteOffset)) : -1;
      const tailLines = Math.max(1, Math.min(2_000, options.tailLines ?? 200));

      const script = `
dir=${shellQuote(record.controlDir)}
state="$dir/state"
exit_file="$dir/exit_code"
log="$dir/output.log"
running=0
exit_code=""
if [ -r "$exit_file" ]; then
  IFS= read -r exit_code < "$exit_file" || true
  running=0
elif [ -r "$state" ]; then
  IFS=' ' read -r mode target root < "$state" || true
  if [ -n "$root" ] && kill -0 "$root" 2>/dev/null; then
    pstat=$(ps -o stat= -p "$root" 2>/dev/null | tr -d '[:space:]')
    case "$pstat" in Z*|z*) running=0 ;; *) running=1 ;; esac
  fi
fi
log_size=0
if [ -f "$log" ]; then
  log_size=$(wc -c < "$log" | tr -d '[:space:]')
fi
printf '%s\\t%s\\t%s\\036' "$running" "$exit_code" "\${log_size:-0}"
if [ -f "$log" ]; then
  if [ ${byteOffset} -ge 0 ]; then
    tail -c +$((${byteOffset} + 1)) "$log" | head -c ${maxBytes}
  else
    tail -n ${tailLines} "$log" | tail -c ${maxBytes}
  fi
fi
`;
      const res = await conn.client.runChecked(`exec sh -c ${shellQuote(script)}`, {
        timeoutSeconds: 20,
        signal: options.signal,
      });
      const raw = res.stdout.toString("utf8");
      const sep = raw.indexOf("\u001e");
      if (sep === -1) throw new Error("Could not parse Unix background job status");
      const [runStr, exitStr, sizeStr] = raw.slice(0, sep).split("\t");
      const output = raw.slice(sep + 1);
      const logSizeBytes = Number(sizeStr) || 0;
      const nextByteOffset =
        byteOffset >= 0
          ? Math.min(logSizeBytes, byteOffset + Buffer.byteLength(output, "utf8"))
          : logSizeBytes;

      return {
        jobId: record.jobId,
        target: record.target,
        label: record.label,
        platform: record.platform,
        cwd: record.cwd,
        command: record.command,
        pid: record.pid,
        startedAt: record.startedAt,
        running: runStr === "1",
        exitCode: exitStr !== undefined && exitStr !== "" && /^-?\d+$/.test(exitStr) ? Number(exitStr) : null,
        logPath: record.logPath,
        logSizeBytes,
        nextByteOffset,
        output,
      };
    }

    // Windows background job status
    const byteOffset = options.byteOffset !== undefined ? Math.max(0, Math.floor(options.byteOffset)) : -1;
    const tailLines = Math.max(1, Math.min(2_000, options.tailLines ?? 200));
    const psScript = `
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8
$dir = ${utf8BytesExpression(record.controlDir)}
$statePath = Join-Path $dir 'state'
$exitPath = Join-Path $dir 'exit_code'
$logPath = Join-Path $dir 'output.log'
$running = '0'
$exitCode = ''
if ([IO.File]::Exists($exitPath)) {
  $exitCode = [IO.File]::ReadAllText($exitPath).Trim()
} elseif ([IO.File]::Exists($statePath)) {
  $parts = [IO.File]::ReadAllText($statePath).Trim() -split ' '
  $pidVal = 0; $ticks = [long]0
  if ($parts.Count -eq 2 -and [int]::TryParse($parts[0], [ref]$pidVal) -and [long]::TryParse($parts[1], [ref]$ticks)) {
    $p = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
    if ($null -ne $p -and -not $p.HasExited -and $p.StartTime.ToUniversalTime().Ticks -eq $ticks) {
      $running = '1'
    }
  }
}
$logSize = [long]0
$outBytes = New-Object byte[] 0
if ([IO.File]::Exists($logPath)) {
  $fs = [IO.File]::Open($logPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  try {
    $logSize = $fs.Length
    if (${byteOffset} -ge 0) {
      $pos = [Math]::Min($logSize, [long]${byteOffset})
      $fs.Seek($pos, [IO.SeekOrigin]::Begin) | Out-Null
      $toRead = [int][Math]::Min([long]${maxBytes}, $logSize - $pos)
      if ($toRead -gt 0) {
        $outBytes = New-Object byte[] $toRead
        [void]$fs.Read($outBytes, 0, $toRead)
      }
    } else {
      $startPos = [Math]::Max([long]0, $logSize - [long]${maxBytes})
      $fs.Seek($startPos, [IO.SeekOrigin]::Begin) | Out-Null
      $toRead = [int]($logSize - $startPos)
      if ($toRead -gt 0) {
        $buf = New-Object byte[] $toRead
        [void]$fs.Read($buf, 0, $toRead)
        $txt = $utf8.GetString($buf)
        $lines = $txt -split "\`r?\`n"
        if ($lines.Length -gt ${tailLines}) {
          $lines = $lines[($lines.Length - ${tailLines})..($lines.Length - 1)]
        }
        $outBytes = $utf8.GetBytes(($lines -join "\`n"))
      }
    }
  } finally {
    $fs.Dispose()
  }
}
$header = "$running\`t$exitCode\`t$logSize" + [char]30
$stdout = [Console]::OpenStandardOutput()
$hBytes = $utf8.GetBytes($header)
$stdout.Write($hBytes, 0, $hBytes.Length)
if ($outBytes.Length -gt 0) { $stdout.Write($outBytes, 0, $outBytes.Length) }
`;
    const statusPlan = buildPowerShellExecution(record.shell, psScript);
    const res = await runPowerShellPlan(
      conn.client,
      statusPlan,
      {
        timeoutSeconds: 20,
        signal: options.signal,
      },
      {
        checked: true,
        remoteTempDir:
          conn.adapter instanceof WindowsAdapter ? conn.adapter.tempDirectory : undefined,
        sftpDisabled: conn.sftpUnsupported === true,
        onSftpUnavailable: () => {
          conn.sftpUnsupported = true;
        },
      },
    );
    const raw = res.stdout.toString("utf8");
    const sep = raw.indexOf("\u001e");
    if (sep === -1) throw new Error("Could not parse Windows background job status");
    const [runStr, exitStr, sizeStr] = raw.slice(0, sep).split("\t");
    const output = raw.slice(sep + 1);
    const logSizeBytes = Number(sizeStr) || 0;
    const nextByteOffset =
      byteOffset >= 0
        ? Math.min(logSizeBytes, byteOffset + Buffer.byteLength(output, "utf8"))
        : logSizeBytes;

    return {
      jobId: record.jobId,
      target: record.target,
      label: record.label,
      platform: record.platform,
      cwd: record.cwd,
      command: record.command,
      pid: record.pid,
      startedAt: record.startedAt,
      running: runStr === "1",
      exitCode: exitStr !== undefined && exitStr !== "" && /^-?\d+$/.test(exitStr) ? Number(exitStr) : null,
      logPath: record.logPath,
      logSizeBytes,
      nextByteOffset,
      output,
    };
  }

  async kill(
    pool: ConnectionPool,
    jobId: string,
    options: {
      signal?: BackgroundSignal;
      cleanup?: boolean;
      abortSignal?: AbortSignal;
      onConnection?: (conn: PooledConnection) => void;
    } = {},
  ): Promise<BackgroundKillResult> {
    if (options.abortSignal?.aborted) throw new Error("aborted");
    const record = this.jobs.get(jobId);
    if (!record) {
      throw new Error(`Unknown background job_id: ${jobId}`);
    }
    const conn = await pool.acquire({ target: record.target });
    options.onConnection?.(conn);
    pool.assertWritable(conn, "ssh_bg_kill");
    const sig: BackgroundSignal = options.signal ?? "TERM";
    const cleanup = options.cleanup !== false;

    if (record.platform === "unix") {
      const script = `
dir=${shellQuote(record.controlDir)}
state="$dir/state"
sig=${sig}
cleanup_flag=${cleanup ? "1" : "0"}
delivered=0
already_exited=0
if [ -r "$state" ]; then
  IFS=' ' read -r mode target root < "$state" || true
  if [ -n "$root" ] && kill -0 "$root" 2>/dev/null; then
    ok=1
    if [ "$mode" = group ] && [ -n "$target" ]; then
      kill -s "$sig" -- "-$target" 2>/dev/null && ok=0 || :
    fi
    if [ "$ok" -ne 0 ]; then
      descs=$(ps -e -o pid= -o ppid= 2>/dev/null | awk -v r="$root" '{p[$1]=$2} END{for(k in p){c=k;h=0;while((c in p)&&c!=r&&c!=1&&h<1000){c=p[c];h++} if(c==r&&k!=r) print k}}')
      [ -n "$descs" ] && kill -s "$sig" $descs 2>/dev/null && ok=0 || :
      kill -s "$sig" "$root" 2>/dev/null && ok=0 || :
    fi
    [ "$ok" -eq 0 ] && delivered=1
  else
    already_exited=1
  fi
else
  already_exited=1
fi
cleaned=0
if [ "$cleanup_flag" = "1" ]; then
  rm -rf -- "$dir" 2>/dev/null && cleaned=1 || true
fi
printf '%s\\t%s\\t%s\\n' "$delivered" "$already_exited" "$cleaned"
`;
      const res = await conn.client.runChecked(`exec sh -c ${shellQuote(script)}`, {
        timeoutSeconds: 15,
        signal: options.abortSignal,
      });
      const [delStr, exitedStr, cleanedStr] = res.stdout.toString("utf8").trim().split("\t");
      const cleanedUp = cleanedStr === "1";
      if (cleanedUp) this.jobs.delete(jobId);
      return {
        jobId,
        target: record.target,
        signal: sig,
        delivered: delStr === "1",
        alreadyExited: exitedStr === "1",
        cleanedUp,
      };
    }

    if (sig !== "TERM" && sig !== "KILL") {
      throw new Error(`Windows background jobs only support TERM or KILL signals (got ${sig})`);
    }
    const psScript = `
$ErrorActionPreference = 'Stop'
$dir = ${utf8BytesExpression(record.controlDir)}
$statePath = Join-Path $dir 'state'
$delivered = 0
$alreadyExited = 0
if ([IO.File]::Exists($statePath)) {
  $parts = [IO.File]::ReadAllText($statePath).Trim() -split ' '
  $pidVal = 0; $ticks = [long]0
  if ($parts.Count -eq 2 -and [int]::TryParse($parts[0], [ref]$pidVal) -and [long]::TryParse($parts[1], [ref]$ticks)) {
    $p = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
    if ($null -ne $p -and -not $p.HasExited -and $p.StartTime.ToUniversalTime().Ticks -eq $ticks) {
      & taskkill.exe /PID $pidVal /T /F 2>$null | Out-Null
      if ($LASTEXITCODE -eq 0) { $delivered = 1 }
    } else {
      $alreadyExited = 1
    }
  } else {
    $alreadyExited = 1
  }
} else {
  $alreadyExited = 1
}
$cleaned = 0
if (${cleanup ? "$true" : "$false"}) {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
  if (-not [IO.Directory]::Exists($dir)) { $cleaned = 1 }
}
[Console]::Out.WriteLine("$delivered\`t$alreadyExited\`t$cleaned")
`;
    const killPlan = buildPowerShellExecution(record.shell, psScript);
    const res = await runPowerShellPlan(
      conn.client,
      killPlan,
      {
        timeoutSeconds: 15,
        signal: options.abortSignal,
      },
      {
        checked: true,
        remoteTempDir:
          conn.adapter instanceof WindowsAdapter ? conn.adapter.tempDirectory : undefined,
        sftpDisabled: conn.sftpUnsupported === true,
        onSftpUnavailable: () => {
          conn.sftpUnsupported = true;
        },
      },
    );
    const [delStr, exitedStr, cleanedStr] = res.stdout.toString("utf8").trim().split("\t");
    const cleanedUp = cleanedStr === "1";
    if (cleanedUp) this.jobs.delete(jobId);
    return {
      jobId,
      target: record.target,
      signal: sig,
      delivered: delStr === "1",
      alreadyExited: exitedStr === "1",
      cleanedUp,
    };
  }
}
