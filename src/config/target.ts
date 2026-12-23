import { homedir } from "node:os";
import { posix, resolve, win32 } from "node:path";

export interface ParsedSshTarget {
  /** Original trimmed target input */
  raw: string;
  /** Destination passed to OpenSSH (user@host or host, without :port) */
  destination: string;
  /** Hostname or alias (without brackets for IPv6) */
  host: string;
  /** Optional explicit username */
  username?: string;
  /** Optional explicit port (1-65535) */
  port?: number;
}

const CONTROL_CHARS = /[\0\r\n]/;
const FRAME_CONTROL_CHARS = /[\0\r\n\u001e\u001f]/;

export function parseSshPort(
  value: unknown,
  description = "SSH port",
): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const normalized = typeof value === "string" ? value.trim() : String(value);
  if (!/^\d+$/.test(normalized)) {
    throw new Error(`${description} must be an integer from 1 to 65535`);
  }
  const port = Number(normalized);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`${description} must be an integer from 1 to 65535`);
  }
  return port;
}

function assertSafeIdentifier(label: string, value: string): void {
  if (!value) throw new Error(`${label} cannot be empty`);
  if (value.startsWith("-")) {
    throw new Error(`${label} cannot start with '-': ${value}`);
  }
  if (/[\s\0\r\n]/.test(value)) {
    throw new Error(`${label} cannot contain whitespace or control characters`);
  }
}

/**
 * Parse a unified SSH target: `[user@]host[:port]` or `[user@][ipv6][:port]`.
 * Rejects inline `:path` suffixes so paths are always passed explicitly via
 * dedicated `path`/`cwd` tool arguments.
 */
export function parseSshTarget(input: string): ParsedSshTarget {
  const raw = input.trim();
  if (!raw) {
    throw new Error("SSH target cannot be empty. Use host, user@host, or user@host:port.");
  }
  if (CONTROL_CHARS.test(raw) || /\s/.test(raw)) {
    throw new Error("SSH target cannot contain whitespace or control characters");
  }

  let username: string | undefined;
  let hostPart = raw;

  const atIndex = raw.lastIndexOf("@");
  if (atIndex !== -1) {
    username = raw.slice(0, atIndex);
    hostPart = raw.slice(atIndex + 1);
    assertSafeIdentifier("SSH username", username);
  }

  let host: string;
  let port: number | undefined;

  if (hostPart.startsWith("[")) {
    const close = hostPart.indexOf("]");
    if (close < 2) {
      throw new Error(`Malformed bracketed IPv6 SSH target: ${JSON.stringify(raw)}`);
    }
    host = hostPart.slice(1, close);
    const suffix = hostPart.slice(close + 1);
    if (suffix) {
      if (!suffix.startsWith(":")) {
        throw new Error(`Unexpected trailing characters in SSH target: ${JSON.stringify(raw)}`);
      }
      const portStr = suffix.slice(1);
      if (!/^\d+$/.test(portStr)) {
        throw new Error(
          `Invalid port in SSH target ${JSON.stringify(raw)}. Do not include remote paths in target; pass paths via path/cwd.`,
        );
      }
      port = parseSshPort(portStr, `SSH port in ${JSON.stringify(raw)}`);
    }
  } else {
    if (hostPart.includes("[") || hostPart.includes("]")) {
      throw new Error(`Malformed bracketed SSH target: ${JSON.stringify(raw)}`);
    }
    const firstColon = hostPart.indexOf(":");
    const lastColon = hostPart.lastIndexOf(":");
    if (firstColon !== -1 && firstColon !== lastColon) {
      if (/[\\/]/.test(hostPart)) {
        throw new Error(
          `Invalid port or inline path in SSH target ${JSON.stringify(raw)}. `
            + "Pass remote directories via explicit path or cwd parameters instead of target:path.",
        );
      }
      throw new Error(
        `IPv6 addresses in SSH target must be enclosed in brackets, e.g. [${hostPart}]:22`,
      );
    }
    if (firstColon !== -1) {
      host = hostPart.slice(0, firstColon);
      const suffix = hostPart.slice(firstColon + 1);
      if (!/^\d+$/.test(suffix)) {
        throw new Error(
          `Invalid port ${JSON.stringify(suffix)} in SSH target ${JSON.stringify(raw)}. `
            + "Pass remote directories via explicit path or cwd parameters instead of target:path.",
        );
      }
      port = parseSshPort(suffix, `SSH port in ${JSON.stringify(raw)}`);
    } else {
      host = hostPart;
    }
  }

  assertSafeIdentifier("SSH host", host);
  if (/[*?,]/.test(host)) {
    throw new Error(
      `Invalid SSH target ${JSON.stringify(raw)}: host cannot contain wildcard or comma characters`,
    );
  }
  const destination = username ? `${username}@${host}` : host;

  return {
    raw,
    destination,
    host,
    username,
    port,
  };
}

/** POSIX single-quoted shell literal. Rejects NUL bytes. */
export function shellQuote(value: string): string {
  if (value.includes("\0")) {
    throw new Error("Shell values cannot contain NUL bytes");
  }
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** Expand local `~` path and resolve against local process cwd. */
export function expandLocalPath(value: string, baseCwd = process.cwd()): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error("Local path cannot be empty");
  if (CONTROL_CHARS.test(trimmed)) {
    throw new Error("Local path cannot contain control characters");
  }
  if (trimmed === "~") return homedir();
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return resolve(homedir(), trimmed.slice(2));
  }
  return resolve(baseCwd, trimmed);
}

/**
 * Validate and normalize an explicit remote Unix path.
 * Requires an absolute path (`/foo`) or home-relative (`~` / `~/foo`).
 * Bare relative paths are rejected to prevent hidden-cwd production mistakes.
 */
export function resolveExplicitUnixPath(
  value: string,
  remoteHome: string,
  label = "remote path",
): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error(`${label} cannot be empty`);
  if (FRAME_CONTROL_CHARS.test(trimmed)) {
    throw new Error(`${label} cannot contain NUL, newline, or control characters`);
  }
  if (trimmed === "~") return posix.normalize(remoteHome);
  if (trimmed.startsWith("~/")) {
    return posix.resolve(remoteHome, trimmed.slice(2));
  }
  if (trimmed.startsWith("~")) {
    throw new Error(`Remote ~user paths are not supported in ${label}: ${value}`);
  }
  if (!trimmed.startsWith("/")) {
    throw new Error(
      `Relative ${label} ${JSON.stringify(value)} is not allowed. `
        + `Use an explicit absolute path (e.g. /srv/app) or ~/...`,
    );
  }
  return posix.normalize(trimmed);
}

export function isFullyQualifiedWindowsPath(value: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(value) || /^\\\\[^\\]/.test(value);
}

/**
 * Validate and normalize an explicit remote Windows path.
 * Requires a drive-qualified path (`C:\...`), UNC path (`\\server\share\...`),
 * or home-relative (`~`, `~\...`, `~/...`).
 */
export function resolveExplicitWindowsPath(
  value: string,
  remoteHome: string,
  label = "remote path",
): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error(`${label} cannot be empty`);
  if (FRAME_CONTROL_CHARS.test(trimmed)) {
    throw new Error(`${label} cannot contain NUL, newline, or control characters`);
  }
  if (trimmed.startsWith("\\\\?\\") || trimmed.startsWith("\\\\.\\")) {
    throw new Error(`Device/extended Windows paths are not supported in ${label}: ${value}`);
  }
  if (trimmed === "~") return win32.normalize(remoteHome);
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return win32.resolve(remoteHome, trimmed.slice(2));
  }
  if (trimmed.startsWith("~")) {
    throw new Error(`Remote ~user paths are not supported in ${label}: ${value}`);
  }
  if (/^[A-Za-z]:[^\\/]/.test(trimmed)) {
    throw new Error(`Drive-relative Windows paths are not supported in ${label}: ${value}`);
  }
  if (!isFullyQualifiedWindowsPath(trimmed)) {
    throw new Error(
      `Relative Windows ${label} ${JSON.stringify(value)} is not allowed. `
        + `Use a drive-qualified path (e.g. C:\\Services\\app), UNC path, or ~\\...`,
    );
  }
  return win32.normalize(trimmed);
}

export function resolveExplicitRemotePath(
  platform: "unix" | "windows",
  value: string,
  remoteHome: string,
  label = "remote path",
): string {
  return platform === "windows"
    ? resolveExplicitWindowsPath(value, remoteHome, label)
    : resolveExplicitUnixPath(value, remoteHome, label);
}
