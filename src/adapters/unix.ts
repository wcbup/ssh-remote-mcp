import { randomBytes } from "node:crypto";
import { posix } from "node:path";
import { shellQuote } from "../config/target.js";
import type { SshExecutor, SshRunOptions, SshRunResult } from "../transport/types.js";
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
  RemoteStatResult,
  RemoteWriteOptions,
} from "./types.js";

const ENV_START = "\u001eSSH_MCP_UNIX_ENV\u001f";
const LINES_START = "\u001eSSH_MCP_LINES\u001f";
const FRAME_END = "\u001e";
const MAX_TRUNCATION_RETRY_ATTEMPTS = 3;
export const MAX_INLINE_UNIX_COMMAND_BYTES = 16_000;

export type UnixUserShell = "bash" | "zsh" | "sh";

export interface UnixShellExecutionPlan {
  command: string;
  input?: string | Buffer;
  stdinBootstrapToken?: string;
}

export function buildUnixShellExecution(
  wireCommand: string,
  existingInput?: string | Buffer,
): UnixShellExecutionPlan {
  if (
    existingInput !== undefined
    || Buffer.byteLength(wireCommand, "utf8") <= MAX_INLINE_UNIX_COMMAND_BYTES
  ) {
    return {
      command: wireCommand,
      ...(existingInput !== undefined ? { input: existingInput } : {}),
    };
  }

  const scriptBytes = Buffer.from(wireCommand, "utf8");
  const bootToken = randomBytes(8).toString("hex");
  const loader = [
    "__mcp_in=$(cat && printf X) || exit 74",
    "__mcp_in=${__mcp_in%X}",
    '__mcp_len=$(printf \'%s\' "$__mcp_in" | wc -c | tr -d \'[:space:]\')',
    `if [ "$__mcp_len" != "${scriptBytes.length}" ]; then printf 'Incomplete stdin payload for Unix control script [${bootToken}]: expected ${scriptBytes.length} bytes, received %s\\n' "\${__mcp_len:-0}" >&2; sleep 0.05 2>/dev/null || :; exit 74; fi`,
    'exec sh -c "$__mcp_in"',
  ].join("; ");

  return {
    command: `exec sh -c ${shellQuote(loader)}`,
    input: scriptBytes,
    stdinBootstrapToken: bootToken,
  };
}

function verifyUnixStdinBootstrap(res: SshRunResult, bootToken?: string): SshRunResult {
  if (bootToken) {
    const stderrText = res.stderr.toString("utf8");
    const marker = `Incomplete stdin payload for Unix control script [${bootToken}]`;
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

function validateUnixPath(label: string, value: string): string {
  if (!value || !value.startsWith("/") || /[\0\r\n\u001e\u001f]/.test(value)) {
    throw new Error(`SSH returned an invalid remote ${label}: ${JSON.stringify(value)}`);
  }
  return posix.normalize(value);
}

function parseFrame(text: string, prefix: string): string | undefined {
  const start = text.lastIndexOf(prefix);
  const end = start === -1 ? -1 : text.indexOf(FRAME_END, start + prefix.length);
  return start === -1 || end === -1 ? undefined : text.slice(start + prefix.length, end);
}

function splitNul(buffer: Buffer): string[] {
  const values = buffer.toString("utf8").split("\0");
  if (values.at(-1) === "") values.pop();
  return values;
}

function normalizeRgGlob(rawGlob: string): string {
  const clean = rawGlob.replace(/\\/g, "/");
  if (clean === "./" || clean === "**/") return "**";
  return rawGlob;
}

function normalizeFallbackGlob(rawGlob: string): { primary: string; zeroDir: string } {
  if (!rawGlob.trim()) return { primary: "", zeroDir: "" };
  let g = rawGlob.replace(/\\/g, "/");
  while (g.startsWith("./")) g = g.slice(2);
  while (g.startsWith("**/")) g = g.slice(3);
  if (!g || g === "**") return { primary: "*", zeroDir: "*" };
  const zeroDir = g.replace(/\/\*\*\//g, "/");
  return { primary: g, zeroDir };
}

function buildUnixExecCleanupCommand(token: string): string {
  const dir = `ssh-mcp-exec-${token}`;
  const script = `
control_dir="\${TMPDIR:-/tmp}/${dir}"
state="$control_dir/state"
cleanup() { rm -f "$state" "$state.tmp"; rmdir "$control_dir" 2>/dev/null || :; }
attempt=0
while [ ! -r "$state" ] && [ "$attempt" -lt 20 ]; do
  attempt=$((attempt + 1))
  sleep 0.05
done
[ -r "$state" ] || exit 0
IFS=' ' read -r mode target root < "$state" || exit 0
case "$target:$root" in *[!0-9:]*|:*|*:) exit 0 ;; esac
descendants_of() {
  ps -e -o pid= -o ppid= 2>/dev/null | awk -v root="$1" '
    { parent[$1] = $2 }
    END {
      for (pid in parent) {
        c = pid; hops = 0
        while ((c in parent) && c != root && c != 1 && hops < 1000) { c = parent[c]; hops++ }
        if (c == root && pid != root) print pid
      }
    }'
}
still_alive() {
  if [ "$mode" = group ]; then
    kill -0 -- "-$target" 2>/dev/null && return 0
  fi
  kill -0 "$root" 2>/dev/null && return 0
  [ -n "$(descendants_of "$root")" ] && return 0
  return 1
}
send_sig() {
  sig="$1"
  descs=$(descendants_of "$root")
  if [ "$mode" = group ]; then
    kill -s "$sig" -- "-$target" 2>/dev/null || :
  fi
  if [ -n "$descs" ]; then
    kill -s "$sig" $descs 2>/dev/null || :
  fi
  kill -s "$sig" "$root" 2>/dev/null || :
}
send_sig TERM
sleep 0.3
if still_alive; then
  send_sig KILL
fi
cleanup
exit 0
`;
  return `sh -c ${shellQuote(script)}`;
}

export class UnixAdapter implements RemoteAdapter {
  readonly platform = "unix" as const;
  readonly shell: UnixUserShell;

  constructor(
    private readonly executor: SshExecutor,
    shell: UnixUserShell = "bash",
  ) {
    this.shell = shell;
  }

  private runControl(script: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    const plan = buildUnixShellExecution(`exec sh -c ${shellQuote(script)}`, options.input);
    return this.executor.runChecked(plan.command, {
      ...options,
      ...(plan.input !== undefined ? { input: plan.input } : {}),
    });
  }

  /**
   * Execute an idempotent, read-only control script with an explicit trailing random EOF frame.
   * Detects premature stdout channel teardown on Go/K8s SSH bastion proxies (`exit-status: 0` +
   * `CHANNEL_CLOSE` sent before stdout pipe finishes draining) and retries up to 2 times with a
   * brief post-flush drain hold before failing closed.
   */
  private async runFramedControl<T>(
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
      const drainHold = attempt > 1 ? "\nsleep 0.05 2>/dev/null || sleep 1" : "";
      const framedScript =
        `(\n${script}\n)\n`
        + `__mcp_rc=$?\n`
        + `[ "$__mcp_rc" -eq 0 ] || exit "$__mcp_rc"\n`
        + `printf '\\036SSH_MCP_EOF\\037%s\\036' '${token}'`
        + drainHold;

      const res = await this.runControl(framedScript, options);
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
    const required = this.shell;
    for (let attempt = 1; attempt <= MAX_TRUNCATION_RETRY_ATTEMPTS; attempt++) {
      const drainHold = attempt > 1 ? "; sleep 0.05 2>/dev/null || sleep 1" : "";
      const result = await this.executor.runChecked(
        `command -v ${required} >/dev/null 2>&1 || { printf 'Remote ${required} is required\\n' >&2; exit 127; }; `
          + `printf '\\036SSH_MCP_UNIX_ENV\\037%s\\036' "\${HOME:-$(pwd -P)}"`
          + drainHold,
        { timeoutSeconds: 15 },
      );
      const payload = parseFrame(result.stdout.toString("utf8"), ENV_START);
      if (payload) {
        return {
          platform: this.platform,
          shell: this.shell,
          home: validateUnixPath("HOME", payload),
        };
      }
    }
    throw new Error("Could not determine remote Unix HOME directory");
  }

  async stat(remotePath: string, signal?: AbortSignal): Promise<RemoteStatResult> {
    const p = shellQuote(remotePath);
    return this.runFramedControl(
      `stat ${remotePath}`,
      `
p=${p}
if [ ! -e "$p" ] && [ ! -L "$p" ]; then
  printf 'missing\\t0\\t\\t\\n'
  exit 0
fi
if [ -L "$p" ]; then
  if [ -d "$p" ]; then kind=directory
  elif [ -f "$p" ]; then kind=file
  else kind=symlink
  fi
elif [ -d "$p" ]; then kind=directory
elif [ -f "$p" ]; then kind=file
else kind=other
fi
size=0; mode=''; mtime=''
if info=$(stat -L -c '%s %a %Y' "$p" 2>/dev/null); then
  set -- $info; size="$1"; mode="$2"; mtime="$3"
elif info=$(stat -L -f '%z %Lp %m' "$p" 2>/dev/null); then
  set -- $info; size="$1"; mode="$2"; mtime="$3"
elif [ "$kind" = file ]; then
  size=$(wc -c < "$p" 2>/dev/null | tr -d '[:space:]')
fi
printf '%s\\t%s\\t%s\\t%s\\n' "$kind" "\${size:-0}" "$mode" "$mtime"
`,
      { signal, timeoutSeconds: 15 },
      (payload) => {
        const line = payload.toString("utf8").trim();
        const [kind, sizeStr, modeStr, mtimeStr] = line.split("\t");
        if (!kind) {
          throw new TruncatedControlOutputError("empty stat output");
        }
        if (kind === "missing") {
          return { exists: false, type: "missing", size: 0 };
        }
        if (kind !== "file" && kind !== "directory" && kind !== "symlink" && kind !== "other") {
          throw new TruncatedControlOutputError(`unexpected stat kind: ${kind}`);
        }
        const size = Number(sizeStr) || 0;
        const mode = modeStr && /^[0-7]{3,4}$/.test(modeStr) ? parseInt(modeStr, 8) : undefined;
        const mtimeSec = mtimeStr ? Number(mtimeStr) : NaN;
        return {
          exists: true,
          type: kind,
          size,
          mode,
          mtimeMs: Number.isFinite(mtimeSec) ? mtimeSec * 1_000 : undefined,
        };
      },
    );
  }

  async sha256(remotePath: string, signal?: AbortSignal): Promise<string> {
    const p = shellQuote(remotePath);
    return this.runFramedControl(
      `sha256 ${remotePath}`,
      `
p=${p}
[ -f "$p" ] || { printf 'File not found: %s\\n' "$p" >&2; exit 1; }
[ -r "$p" ] || { printf 'Permission denied: %s\\n' "$p" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  out=$(sha256sum -- "$p") || exit $?
  set -- $out
  printf '%s\\n' "$1"
elif command -v shasum >/dev/null 2>&1; then
  out=$(shasum -a 256 -- "$p") || exit $?
  set -- $out
  printf '%s\\n' "$1"
elif command -v openssl >/dev/null 2>&1; then
  out=$(openssl dgst -sha256 "$p") || exit $?
  printf '%s\\n' "\${out##* }"
elif command -v python3 >/dev/null 2>&1; then
  python3 -c 'import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],"rb");
for c in iter(lambda: f.read(65536), b""): h.update(c)
print(h.hexdigest())' "$p"
else
  printf 'No SHA-256 tool available on remote host\\n' >&2
  exit 127
fi
`,
      { signal, timeoutSeconds: 180 },
      (payload) => {
        const hex = payload.toString("utf8").trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(hex)) {
          throw new Error(`Invalid SHA-256 output from remote host: ${JSON.stringify(hex)}`);
        }
        return hex;
      },
    );
  }

  async readFileRaw(remotePath: string, signal?: AbortSignal): Promise<Buffer> {
    const p = shellQuote(remotePath);
    return this.runFramedControl(
      `read ${remotePath}`,
      `
p=${p}
[ -e "$p" ] || { printf 'File not found: %s\\n' "$p" >&2; exit 1; }
[ ! -d "$p" ] || { printf 'Path is a directory: %s\\n' "$p" >&2; exit 1; }
cat -- "$p"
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
    const p = shellQuote(remotePath);
    const s = Math.max(1, Math.floor(startLine));
    const e = Math.max(s, Math.floor(endLine));
    return this.runFramedControl(
      `readFileLines ${remotePath}`,
      `
p=${p}
[ -e "$p" ] || { printf 'File not found: %s\\n' "$p" >&2; exit 1; }
[ ! -d "$p" ] || { printf 'Path is a directory: %s\\n' "$p" >&2; exit 1; }
awk -v s=${s} -v e=${e} '
  NR >= s && NR <= e { print }
  END { printf "\\036SSH_MCP_LINES\\037%d\\036", NR }
' "$p"
`,
      { signal, timeoutSeconds: 60 },
      (payloadBuf) => {
        const full = payloadBuf.toString("utf8");
        const markerIdx = full.lastIndexOf(LINES_START);
        if (markerIdx === -1) {
          throw new TruncatedControlOutputError("missing SSH_MCP_LINES frame");
        }
        const payload = parseFrame(full.slice(markerIdx), LINES_START);
        if (payload === undefined) {
          throw new TruncatedControlOutputError("incomplete SSH_MCP_LINES frame");
        }
        const totalLines = Number(payload);
        if (!Number.isInteger(totalLines) || totalLines < 0) {
          throw new Error("Invalid total line count returned by remote Unix host");
        }
        const text = full.slice(0, markerIdx);
        const effectiveEnd = totalLines === 0 ? 0 : Math.min(e, totalLines);
        const effectiveStart = totalLines === 0 ? 0 : Math.min(s, totalLines);
        return {
          text,
          totalLines,
          startLine: effectiveStart,
          endLine: effectiveEnd,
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
    const p = shellQuote(remotePath);
    const token = randomBytes(8).toString("hex");
    const overwrite = options.overwrite === true ? "1" : "0";
    const createDirs = options.createDirs !== false ? "1" : "0";
    const followSymlinks = options.followSymlinks === true ? "1" : "0";
    const explicitMode = options.mode !== undefined
      ? (options.mode & 0o7777).toString(8)
      : "";

    const res = await this.executor.run(`exec sh -c ${shellQuote(`
dst=${p}
overwrite=${overwrite}
create_dirs=${createDirs}
follow_symlinks=${followSymlinks}
explicit_mode=${shellQuote(explicitMode)}
if [ "$follow_symlinks" = "1" ] && [ -L "$dst" ]; then
  if resolved=$(readlink -f -- "$dst" 2>/dev/null) && [ -n "$resolved" ]; then
    dst="$resolved"
  fi
fi
if [ -d "$dst" ]; then
  printf 'Target path is a directory: %s\\n' "$dst" >&2
  exit 72
fi
existed=0
if [ -e "$dst" ] || [ -L "$dst" ]; then
  existed=1
  if [ "$overwrite" != "1" ]; then
    printf 'File already exists: %s (pass overwrite=true to replace)\\n' "$dst" >&2
    exit 73
  fi
fi
parent=$(dirname -- "$dst")
if [ ! -d "$parent" ]; then
  if [ "$create_dirs" = "1" ]; then
    mkdir -p -- "$parent" || exit 1
  else
    printf 'Parent directory does not exist: %s\\n' "$parent" >&2
    exit 1
  fi
fi
orig_mode=""
if [ "$existed" = "1" ] && [ -z "$explicit_mode" ]; then
  orig_mode=$(stat -L -c '%a' "$dst" 2>/dev/null || stat -L -f '%Lp' "$dst" 2>/dev/null || true)
fi
base=$(basename -- "$dst")
tmp="$parent/.$base.ssh-mcp-tmp.${token}"
cleanup() { rm -f -- "$tmp"; }
trap 'cleanup' EXIT HUP INT TERM
cat > "$tmp" || exit 1
expected_bytes=${content.length}
actual_bytes=$(wc -c < "$tmp" | tr -d '[:space:]')
if [ "$actual_bytes" != "$expected_bytes" ]; then
  printf 'Incomplete stdin payload for %s: expected %s bytes, received %s\\n' "$dst" "$expected_bytes" "$actual_bytes" >&2
  exit 74
fi
if [ -n "$explicit_mode" ]; then
  chmod "$explicit_mode" "$tmp" || exit 1
elif [ -n "$orig_mode" ]; then
  chmod "$orig_mode" "$tmp" 2>/dev/null || true
fi
mv -f -- "$tmp" "$dst" || exit 1
trap - EXIT HUP INT TERM
if [ "$existed" = "1" ]; then printf 'REPLACED'; else printf 'CREATED'; fi
`)}`, { input: content, signal, timeoutSeconds: 120 });

    if (res.exitCode !== 0) {
      const detail = res.stderr.toString("utf8").trim();
      throw new Error(detail || `Atomic write failed with exit code ${res.exitCode ?? "signal"}`);
    }
    return { created: res.stdout.toString("utf8").trim() === "CREATED" };
  }

  async mkdir(remotePath: string, signal?: AbortSignal): Promise<void> {
    await this.runControl(`mkdir -p -- ${shellQuote(remotePath)}`, {
      signal,
      timeoutSeconds: 15,
    });
  }

  async listDirectory(
    remotePath: string,
    options: { showHidden?: boolean; maxEntries?: number } = {},
    signal?: AbortSignal,
  ): Promise<{ entries: RemoteDirEntry[]; truncated: boolean }> {
    const showHidden = options.showHidden !== false ? "1" : "0";
    const maxEntries = Math.max(1, Math.min(5_000, options.maxEntries ?? 500));
    return this.runFramedControl(
      `listDirectory ${remotePath}`,
      `
root=${shellQuote(remotePath)}
show_hidden=${showHidden}
limit=${maxEntries}
[ -e "$root" ] || { printf 'Path not found: %s\\n' "$root" >&2; exit 1; }
[ -d "$root" ] || { printf 'Not a directory: %s\\n' "$root" >&2; exit 1; }
cd -- "$root" || exit 1
count=0
truncated=0
for entry in .* *; do
  [ -e "$entry" ] || [ -L "$entry" ] || continue
  case "$entry" in .|..) continue ;; esac
  if [ "$show_hidden" != "1" ]; then
    case "$entry" in .*) continue ;; esac
  fi
  if [ "$count" -ge "$limit" ]; then
    truncated=1
    break
  fi
  if [ -L "$entry" ]; then kind=symlink
  elif [ -d "$entry" ]; then kind=directory
  elif [ -f "$entry" ]; then kind=file
  else kind=other
  fi
  size=0; mode=''; mtime=''
  if info=$(stat -c '%s %a %Y' "$entry" 2>/dev/null); then
    set -- $info; size="$1"; mode="$2"; mtime="$3"
  elif info=$(stat -f '%z %Lp %m' "$entry" 2>/dev/null); then
    set -- $info; size="$1"; mode="$2"; mtime="$3"
  fi
  printf '%s\\0%s\\0%s\\0%s\\0%s\\0' "$kind" "$entry" "\${size:-0}" "$mode" "$mtime"
  count=$((count + 1))
done
printf '__TRUNC__\\0%s\\0' "$truncated"
`,
      { signal, timeoutSeconds: 30 },
      (payload) => {
        const fields = splitNul(payload);
        const entries: RemoteDirEntry[] = [];
        let truncated = false;
        let sawTruncMarker = false;
        for (let i = 0; i < fields.length; ) {
          if (fields[i] === "__TRUNC__") {
            sawTruncMarker = i + 1 < fields.length;
            truncated = fields[i + 1] === "1";
            break;
          }
          if (i + 4 >= fields.length) break;
          const kind = fields[i]!;
          const name = fields[i + 1]!;
          const size = Number(fields[i + 2]) || 0;
          const mode = fields[i + 3] || undefined;
          const mtimeSec = fields[i + 4] ? Number(fields[i + 4]) : NaN;
          entries.push({
            name,
            type:
              kind === "file" || kind === "directory" || kind === "symlink" ? kind : "other",
            size,
            mode,
            mtime: Number.isFinite(mtimeSec) ? new Date(mtimeSec * 1_000).toISOString() : undefined,
          });
          i += 5;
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
    const rgPattern = normalizeRgGlob(pattern);
    const fallbackGlob = normalizeFallbackGlob(pattern);
    return this.runFramedControl(
      `findEntries ${remotePath}`,
      `
root=${shellQuote(remotePath)}
rg_pattern=${shellQuote(rgPattern)}
fallback_pattern=${shellQuote(fallbackGlob.primary)}
fallback_zero=${shellQuote(fallbackGlob.zeroDir)}
limit=${safeLimit}
[ -d "$root" ] || { printf 'Directory not found: %s\\n' "$root" >&2; exit 1; }
cd -- "$root" || exit 1
count=0
emit() {
  rel="$1"
  kind=F
  [ -d "$rel" ] && kind=D
  printf '%s\\0%s\\0' "$kind" "$rel"
  count=$((count + 1))
  [ "$count" -ge "$limit" ]
}
if command -v rg >/dev/null 2>&1; then
  rg --files --hidden --no-ignore -0 --glob="$rg_pattern" -g '!.git' -g '!.git/**' -g '!**/.git/**' -g '!node_modules' -g '!node_modules/**' -g '!**/node_modules/**' . | tr '\\0' '\\n' | {
    while IFS= read -r rel; do
      rel="\${rel#./}"
      case "$rel" in .git|.git/*|node_modules|node_modules/*|*/.git|*/.git/*|*/node_modules|*/node_modules/*) continue ;; esac
      emit "$rel" && break
    done
    exit 0
  }
else
  find . -type d \\( -name .git -o -name node_modules \\) -prune -o -print0 | tr '\\0' '\\n' | {
    while IFS= read -r candidate; do
      [ "$candidate" = "." ] && continue
      rel="\${candidate#./}"
      case "$rel" in .git|.git/*|node_modules|node_modules/*|*/.git|*/.git/*|*/node_modules|*/node_modules/*) continue ;; esac
      if [ "$fallback_pattern" != "\${fallback_pattern%/*}" ]; then target="$rel"; else target="\${rel##*/}"; fi
      matched=0
      case "$target" in $fallback_pattern) matched=1 ;; esac
      if [ "$matched" -eq 0 ] && [ "$fallback_zero" != "$fallback_pattern" ]; then
        case "$rel" in $fallback_zero) matched=1 ;; esac
      fi
      if [ "$matched" -eq 1 ]; then emit "$rel" && break; fi
    done
    exit 0
  }
fi
exit 0
`,
      { signal, timeoutSeconds: 45 },
      (payload) => {
        const fields = splitNul(payload);
        const entries: RemoteFindEntry[] = [];
        for (let i = 0; i + 1 < fields.length; i += 2) {
          entries.push({
            path: fields[i + 1]!.replace(/\\/g, "/").replace(/^\.\//, ""),
            isDirectory: fields[i] === "D",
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
    const rgArgs = [
      "--json",
      "--line-number",
      "--color=never",
      "--hidden",
      "--no-ignore",
      "--max-count",
      String(safeLimit),
      ...(options.ignoreCase ? ["--ignore-case"] : []),
      ...(options.literal ? ["--fixed-strings"] : []),
      ...(options.glob ? [`--glob=${normalizeRgGlob(options.glob)}`] : []),
      "--glob",
      "!.git",
      "--glob",
      "!.git/**",
      "--glob",
      "!**/.git/**",
      "--glob",
      "!node_modules",
      "--glob",
      "!node_modules/**",
      "--glob",
      "!**/node_modules/**",
      "--",
      pattern,
    ];
    const quotedRg = rgArgs.map(shellQuote).join(" ");
    const fallbackFlags = [
      ...(options.ignoreCase ? ["-i"] : []),
      options.literal ? "-F" : "-E",
    ].join(" ");
    const fallbackGlob = options.glob
      ? normalizeFallbackGlob(options.glob)
      : { primary: "", zeroDir: "" };
    const grepTmpToken = randomBytes(6).toString("hex");

    return this.runFramedControl(
      `grep ${remotePath}`,
      `
root=${shellQuote(remotePath)}
if [ -d "$root" ]; then
  cd -- "$root" || exit 1
  target=.
  root_kind=D
elif [ -f "$root" ]; then
  cd -- "$(dirname -- "$root")" || exit 1
  target="./$(basename -- "$root")"
  root_kind=F
else
  printf 'Path not found: %s\\n' "$root" >&2
  exit 1
fi
file_candidates() {
  if [ "$target" = "." ]; then
    find . -type d \\( -name .git -o -name node_modules \\) -prune -o -type f -print0
  else
    printf '%s\\0' "$target"
  fi
}
if command -v rg >/dev/null 2>&1; then
  printf 'R%s\\0' "$root_kind"
  status=0
  rg ${quotedRg} "$target" || status=$?
  [ "$status" -eq 0 ] || [ "$status" -eq 1 ] || exit "$status"
else
  printf 'G%s\\0' "$root_kind"
  pattern=${shellQuote(pattern)}
  glob=${shellQuote(fallbackGlob.primary)}
  glob_zero=${shellQuote(fallbackGlob.zeroDir)}
  limit=${safeLimit}
  count=0
  validation=0
  printf '' | grep ${fallbackFlags} -- "$pattern" >/dev/null 2>&1 || validation=$?
  [ "$validation" -eq 0 ] || [ "$validation" -eq 1 ] || { printf 'Invalid grep pattern\\n' >&2; exit 2; }
  tmp="\${TMPDIR:-/tmp}/ssh-mcp-grep.${grepTmpToken}.$$"
  trap 'rm -f "$tmp"' EXIT HUP INT TERM
  file_candidates | tr '\\0' '\\n' | {
    while IFS= read -r file; do
      [ -n "$file" ] || continue
      rel="\${file#./}"
      if [ -n "$glob" ]; then
        if [ "$glob" != "\${glob%/*}" ]; then gtarget="$rel"; else gtarget="\${rel##*/}"; fi
        matched=0
        case "$gtarget" in $glob) matched=1 ;; esac
        if [ "$matched" -eq 0 ] && [ "$glob_zero" != "$glob" ]; then
          case "$rel" in $glob_zero) matched=1 ;; esac
        fi
        [ "$matched" -eq 1 ] || continue
      fi
      rem=$((limit - count))
      [ "$rem" -gt 0 ] || break
      grep -I -n ${fallbackFlags} -- "$pattern" "$file" 2>/dev/null | head -n "$rem" > "$tmp" || true
      if [ -s "$tmp" ]; then
        while IFS= read -r matchline; do
          line="\${matchline%%:*}"
          text="\${matchline#*:}"
          printf '%s\\0%s\\0%s\\0' "$rel" "$line" "$text"
          count=$((count + 1))
          [ "$count" -ge "$limit" ] && break 2
        done < "$tmp"
      fi
    done
    exit 0
  }
  rm -f "$tmp"
fi
exit 0
`,
      { signal, timeoutSeconds: 60 },
      (output) => {
        if (output.length < 3 || output[2] !== 0) {
          throw new TruncatedControlOutputError("missing grep engine header");
        }
        const engine = output[0];
        const isFileRoot = output[1] === 0x46; // 'F'
        const body = output.subarray(3);
        const resolveFull = (rel: string) => {
          const cleanRel = rel.replace(/\\/g, "/").replace(/^\.\//, "");
          if (isFileRoot) {
            return remotePath;
          }
          return posix.resolve(remotePath, cleanRel);
        };

        if (engine === 0x52) {
          // 'R' (ripgrep JSON stream)
          const matches: RemoteGrepMatch[] = [];
          for (const line of body.toString("utf8").split("\n")) {
            if (!line.trim()) continue;
            let event: {
              type?: unknown;
              data?: {
                path?: { text?: unknown };
                line_number?: unknown;
                lines?: { text?: unknown };
              };
            };
            try {
              event = JSON.parse(line) as typeof event;
            } catch {
              continue;
            }
            if (event.type !== "match") continue;
            const rawPath = event.data?.path?.text;
            const lineNumber = event.data?.line_number;
            const lineText = event.data?.lines?.text;
            if (
              typeof rawPath !== "string"
              || typeof lineNumber !== "number"
              || typeof lineText !== "string"
            ) {
              continue;
            }
            const rel = rawPath.replace(/\\/g, "/").replace(/^\.\//, "");
            matches.push({
              path: rel,
              fullPath: resolveFull(rel),
              lineNumber,
              line: lineText.replace(/\r?\n$/, ""),
            });
            if (matches.length >= safeLimit) break;
          }
          return matches;
        }

        const fields = splitNul(body);
        const matches: RemoteGrepMatch[] = [];
        for (let i = 0; i + 2 < fields.length; i += 3) {
          const rel = fields[i]!.replace(/\\/g, "/").replace(/^\.\//, "");
          const lineNumber = Number(fields[i + 1]);
          if (!Number.isInteger(lineNumber) || lineNumber < 1) continue;
          matches.push({
            path: rel,
            fullPath: resolveFull(rel),
            lineNumber,
            line: fields[i + 2]!.replace(/\r$/, ""),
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
    const selectedShell: UnixUserShell =
      options.shellOverride === "bash"
      || options.shellOverride === "zsh"
      || options.shellOverride === "sh"
        ? options.shellOverride
        : this.shell;

    const timeoutSeconds = options.timeoutSeconds ?? 60;
    const maxOutputBytes = Math.max(1_024, options.maxOutputBytes ?? 256 * 1024);

    const innerCommand =
      `cd -- ${shellQuote(cwd)} || { printf 'Remote cwd does not exist or is inaccessible: %s\\n' ${shellQuote(cwd)} >&2; exit 66; }; `
      + `exec ${selectedShell} -c ${shellQuote(command)}`;

    const controlled = options.signal !== undefined || timeoutSeconds !== undefined;
    if (!controlled) {
      const plan = buildUnixShellExecution(innerCommand);
      const result = verifyUnixStdinBootstrap(
        await this.executor.run(plan.command, {
          maxOutputBytes,
          ...(plan.input !== undefined ? { input: plan.input } : {}),
        }),
        plan.stdinBootstrapToken,
      );
      return {
        stdout: result.stdout.toString("utf8"),
        stderr: result.stderr.toString("utf8"),
        exitCode: result.exitCode,
        stdoutTruncated: Boolean(result.stdoutTruncated),
        stderrTruncated: Boolean(result.stderrTruncated),
      };
    }

    const token = randomBytes(12).toString("hex");
    const controlDir = `ssh-mcp-exec-${token}`;
    const supervisor = [
      `control_dir="\${TMPDIR:-/tmp}/${controlDir}"`,
      'state="$control_dir/state"',
      'cleanup() { rm -f "$state" "$state.tmp"; rmdir "$control_dir" 2>/dev/null || :; }',
      "umask 077",
      'mkdir -m 700 "$control_dir" 2>/dev/null || true',
      "trap 'cleanup' EXIT",
      'pgid=$(ps -o pgid= -p $$ 2>/dev/null | tr -d \'[:space:]\')',
      // Only use process-group signaling when this supervisor owns its own dedicated PGID
      // (established by setsid). Never send -PGID to a shared sshd process group.
      'if [ "$pgid" = "$$" ]; then mode=group; target=$pgid; else mode=tree; target=$$; fi',
      'printf \'%s %s %s\\n\' "$mode" "$target" "$$" > "$state.tmp" 2>/dev/null && mv -f "$state.tmp" "$state" 2>/dev/null || true',
      'sh -c "$1"',
      "status=$?",
      'exit "$status"',
    ].join("\n");
    const wrappedCommand =
      `__mcp_cmd=${shellQuote(innerCommand)}; `
      + `if setsid -w true >/dev/null 2>&1; then `
      + `exec setsid -w sh -c ${shellQuote(supervisor)} sh "$__mcp_cmd"; `
      + `else exec sh -c ${shellQuote(supervisor)} sh "$__mcp_cmd"; fi`;
    const plan = buildUnixShellExecution(wrappedCommand);

    const transportController = new AbortController();
    let mainDispatched = false;
    let stopReason: "aborted" | "timeout" | undefined;
    let stopPromise: Promise<void> | undefined;
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;

    const triggerStop = (reason: "aborted" | "timeout") => {
      if (stopReason) return;
      stopReason = reason;
      if (!mainDispatched) {
        // Still queued for a channel slot; abort immediately without polling remote /tmp state
        // so the cancelled command can never dequeue and launch after cleanup exits.
        transportController.abort();
        return;
      }
      const killAc = new AbortController();
      const killGuard = setTimeout(() => killAc.abort(), 4_500);
      killGuard.unref?.();
      stopPromise = this.executor
        .run(buildUnixExecCleanupCommand(token), {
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

    const onAbort = () => triggerStop("aborted");
    options.signal?.addEventListener("abort", onAbort, { once: true });
    if (options.signal?.aborted) onAbort();

    timeoutHandle = setTimeout(() => triggerStop("timeout"), timeoutSeconds * 1_000);
    timeoutHandle.unref?.();

    let result: SshRunResult | undefined;
    let runError: unknown;
    try {
      result = await this.executor.run(plan.command, {
        ...(plan.input !== undefined ? { input: plan.input } : {}),
        signal: transportController.signal,
        maxOutputBytes,
        onDispatched: () => {
          mainDispatched = true;
        },
      });
    } catch (error) {
      runError = error;
    } finally {
      clearTimeout(timeoutHandle);
      options.signal?.removeEventListener("abort", onAbort);
      if (stopPromise) await stopPromise;
    }

    if (stopReason === "aborted") throw new Error("aborted");
    if (stopReason === "timeout") {
      throw new Error(`Command timed out after ${timeoutSeconds}s (remote process group terminated)`);
    }
    if (runError) throw runError;
    if (!result) throw new Error("SSH command ended without a result");
    verifyUnixStdinBootstrap(result, plan.stdinBootstrapToken);
    return {
      stdout: result.stdout.toString("utf8"),
      stderr: result.stderr.toString("utf8"),
      exitCode: result.exitCode,
      stdoutTruncated: Boolean(result.stdoutTruncated),
      stderrTruncated: Boolean(result.stderrTruncated),
    };
  }
}
