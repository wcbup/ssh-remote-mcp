import { BecomeAuthError } from "../transport/become-client.js";
import {
  InFlightTransportError,
  Ssh2CompatibilityError,
  Ssh2ConnectionError,
  type SshExecutor,
  type SshRunResult,
} from "../transport/types.js";
import type {
  RemoteAdapter,
  RemoteEnvironment,
  RemoteShell,
  SelectAdapterOptions,
} from "./types.js";
import { UnixAdapter } from "./unix.js";
import { WindowsAdapter } from "./windows.js";

export interface SelectedRemote {
  adapter: RemoteAdapter;
  environment: RemoteEnvironment;
  warnings: string[];
}

const SSH_AUTH_FAILURE =
  /authentication (?:failed|failure)|all configured authentication methods failed|no supported authentication methods|unable to authenticate|bad (?:owner or )?permissions|unprotected private key/i;
const SSH_CONN_FAILURE =
  /connection (?:refused|reset|closed|timed out)|no route to host|network is unreachable|could not resolve hostname|name or service not known|host key verification failed|remote host identification has changed|kex_exchange_identification|ssh_exchange_identification|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|ENOTFOUND/i;

class FatalSshProbeError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "FatalSshProbeError";
  }
}

function compactText(value: string, maxLength = 360): string {
  const compact = value.replace(/\s+/g, " ").trim();
  return compact.length > maxLength ? `${compact.slice(0, maxLength)}…` : compact;
}

function isRunResult(value: unknown): value is SshRunResult {
  if (!value || typeof value !== "object") return false;
  const c = value as Partial<SshRunResult>;
  return (
    (typeof c.exitCode === "number" || c.exitCode === null)
    && Buffer.isBuffer(c.stdout)
    && Buffer.isBuffer(c.stderr)
  );
}

function fatalProbeFailure(
  value: unknown,
  allowUnknownExit255 = false,
): Error | undefined {
  if (
    value instanceof FatalSshProbeError
    || value instanceof BecomeAuthError
    || value instanceof Ssh2ConnectionError
    || value instanceof Ssh2CompatibilityError
    || value instanceof InFlightTransportError
  ) {
    return value;
  }

  let message: string;
  let exitCode: number | null | undefined;
  if (isRunResult(value)) {
    const detail = compactText(
      value.stderr.toString("utf8").trim() || value.stdout.toString("utf8").trim(),
    );
    message = `SSH command failed (${value.exitCode ?? "signal"})${detail ? `: ${detail}` : ""}`;
    exitCode = value.exitCode;
  } else {
    message = compactText(value instanceof Error ? value.message : String(value));
  }

  if (SSH_AUTH_FAILURE.test(message) || (/permission denied/i.test(message) && exitCode === 255)) {
    return new FatalSshProbeError(`SSH authentication failed: ${message}`, value);
  }
  if (/^(?:aborted|cancelled)$/i.test(message)) {
    return value instanceof Error ? value : new FatalSshProbeError(message);
  }
  if (SSH_CONN_FAILURE.test(message)) {
    return new FatalSshProbeError(`SSH connection failed: ${message}`, value);
  }
  if (exitCode === 255 && !allowUnknownExit255) {
    return new FatalSshProbeError(`SSH transport failed: ${message}`, value);
  }
  return undefined;
}

async function runUnchecked<T>(
  fn: () => Promise<T>,
  allowUnknownExit255 = false,
): Promise<T | undefined> {
  try {
    return await fn();
  } catch (error) {
    const fatal = fatalProbeFailure(error, allowUnknownExit255);
    if (fatal) throw fatal;
    return undefined;
  }
}

async function probeRemoteHost(
  executor: SshExecutor,
): Promise<{ kind: "unix" | "windows" | "unknown"; loginShell: string }> {
  const result = await runUnchecked(
    () =>
      executor.run(
        `sh -c 'p=$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f7); `
          + `[ -n "$p" ] || p=$(readlink -f /bin/sh 2>/dev/null); `
          + `n="\${p##*/}"; printf "unix:%s" "$n"'`,
        { timeoutSeconds: 10 },
      ),
    true,
  );
  if (!result) return { kind: "unknown", loginShell: "" };
  const fatal = fatalProbeFailure(result, true);
  if (fatal) throw fatal;
  const text = result.stdout.toString("utf8").replace(/\r/g, "").trim();
  const match = /^unix:([^:]*)$/.exec(text);
  if (result.exitCode === 0 && match) {
    return { kind: "unix", loginShell: match[1] ?? "" };
  }
  if (result.exitCode !== 0 && text === "") {
    return { kind: "windows", loginShell: "" };
  }
  return { kind: "unknown", loginShell: "" };
}

async function remoteCommandExists(
  executor: SshExecutor,
  command: string,
): Promise<boolean | undefined> {
  const shProbe = await runUnchecked(
    () =>
      executor.run(
        `sh -c 'command -v ${command} >/dev/null 2>&1 && printf ok || printf no'`,
        { timeoutSeconds: 10 },
      ),
    true,
  );
  if (shProbe) {
    const fatal = fatalProbeFailure(shProbe, true);
    if (fatal) throw fatal;
    if (shProbe.exitCode === 0) {
      return shProbe.stdout.toString("utf8").trim() === "ok";
    }
  }
  const psProbe = await runUnchecked(() =>
    executor.run(
      `powershell -NoProfile -NonInteractive -Command "if (Get-Command '${command}' -ErrorAction SilentlyContinue) { Write-Output ok }"`,
      { timeoutSeconds: 10 },
    ),
  );
  if (psProbe) {
    const fatal = fatalProbeFailure(psProbe);
    if (fatal) throw fatal;
    if (psProbe.exitCode === 0) {
      return psProbe.stdout.toString("utf8").trim() === "ok";
    }
  }
  return undefined;
}

function createAdapter(executor: SshExecutor, shell: RemoteShell): RemoteAdapter {
  if (shell === "bash" || shell === "zsh" || shell === "sh") {
    return new UnixAdapter(executor, shell);
  }
  return new WindowsAdapter(executor, shell);
}

async function candidateShells(
  executor: SshExecutor,
  options: SelectAdapterOptions,
  warnings: string[],
): Promise<RemoteShell[]> {
  if (options.expectedShell) return [options.expectedShell];
  const pref = options.preference ?? "auto";
  if (pref === "auto") {
    const probe = await probeRemoteHost(executor);
    if (probe.kind === "unix" && probe.loginShell === "zsh") {
      return ["zsh", "bash", "sh"];
    }
    if (probe.kind === "windows") {
      return ["pwsh", "powershell"];
    }
    return ["bash", "sh", "pwsh", "powershell"];
  }

  if (pref === "bash" || pref === "zsh") {
    const exists = await remoteCommandExists(executor, pref);
    if (exists === false) {
      warnings.push(`Remote host does not provide ${pref}; falling back to sh`);
      return ["sh"];
    }
    return [pref, "sh"];
  }
  if (pref === "pwsh" || pref === "powershell") {
    const order: RemoteShell[] =
      pref === "pwsh" ? ["pwsh", "powershell"] : ["powershell", "pwsh"];
    const exists = await remoteCommandExists(executor, order[0]!);
    if (exists === false) {
      warnings.push(`Remote host does not provide ${order[0]}; falling back to ${order[1]}`);
      return [order[1]!];
    }
    return order;
  }
  return [pref];
}

export async function selectRemoteAdapter(
  executor: SshExecutor,
  options: SelectAdapterOptions = {},
): Promise<SelectedRemote> {
  const warnings: string[] = [];
  const failures: string[] = [];
  const candidates = await candidateShells(executor, options, warnings);

  for (const shell of candidates) {
    const adapter = createAdapter(executor, shell);
    if (options.expectedPlatform && adapter.platform !== options.expectedPlatform) {
      continue;
    }
    try {
      const environment = await adapter.inspectEnvironment();
      return { adapter, environment, warnings };
    } catch (error) {
      const fatal = fatalProbeFailure(error);
      if (fatal) throw fatal;
      failures.push(`${shell}: ${compactText(error instanceof Error ? error.message : String(error), 200)}`);
    }
  }

  throw new Error(
    "Could not detect a supported remote shell (Unix bash/zsh/sh or Windows pwsh/powershell). "
      + `Probe details: ${failures.join(" | ")}`,
  );
}
