import { randomBytes } from "node:crypto";
import { BecomeAuthError } from "./transport/become-client.js";
import {
  InFlightTransportError,
  SftpUnavailableError,
  Ssh2CompatibilityError,
  Ssh2ConnectionError,
} from "./transport/types.js";

export type ErrorCategory =
  | "VALIDATION_ERROR"
  | "POLICY_BLOCKED"
  | "CONFLICT"
  | "AUTH_OR_HOSTKEY_ERROR"
  | "TRANSPORT_LOST_IN_FLIGHT"
  | "CANCELLED"
  | "REMOTE_ERROR"
  | "MCP_INTERNAL_ERROR";

export const MCP_REPO_URL = "https://github.com/wcbup/ssh-remote-mcp";

export class McpInternalError extends Error {
  readonly category: ErrorCategory = "MCP_INTERNAL_ERROR";

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "McpInternalError";
  }
}

export function generateRequestId(): string {
  return `req-${randomBytes(3).toString("hex")}`;
}

export function classifyError(error: unknown): ErrorCategory {
  if (error instanceof McpInternalError) return "MCP_INTERNAL_ERROR";
  if (error instanceof InFlightTransportError) return "TRANSPORT_LOST_IN_FLIGHT";
  if (error instanceof BecomeAuthError) return "AUTH_OR_HOSTKEY_ERROR";

  if (
    error instanceof TypeError
    || error instanceof ReferenceError
    || error instanceof RangeError
    || error instanceof URIError
  ) {
    return "MCP_INTERNAL_ERROR";
  }

  const msg = error instanceof Error ? error.message : String(error);

  // Explicit internal bug / protocol-frame / checksum / wrapper-script failures first
  if (
    !/^Could not detect a supported remote shell/i.test(msg)
    && !/(?:Missing|Failed to load) staged PowerShell control script/i.test(msg)
    && (/CHECKSUM_MISMATCH/i.test(msg)
      || /Could not parse|Could not determine|Invalid SHA-256 output|Invalid total line count|Unexpected (?:Unix|Windows) background|SSH command ended without a result|PowerShell control script exceeds Windows command-line limit|PowerShell staging chunk exceeds/i.test(msg)
      || /Exception calling ".*" with ".*" argument|调用“.*”并传入“.*”个参数时发生异常|Cannot find an overload for/i.test(msg))
  ) {
    return "MCP_INTERNAL_ERROR";
  }

  // Policy & access control
  if (/readOnly=true|blocked by denyHosts|not listed in allowHosts/i.test(msg)) {
    return "POLICY_BLOCKED";
  }

  // Conflict / optimistic lock / overwrite=false / edit mismatch
  if (
    /^CONFLICT:/i.test(msg)
    || /already exists|old_text was not found|old_text matched \d+ occurrences/i.test(msg)
  ) {
    return "CONFLICT";
  }

  // Validation / malformed input arguments
  if (
    /SSH target cannot|Invalid SSH target|Invalid port|Invalid SOCKS5|Invalid percent-encoding in SOCKS5|SOCKS5 (?:username|password|destination|host policy)|Invalid become(?: mode|User|Password)?|Invalid .*: (?:credential |password )?value must be a string|password must be a string|Invalid host policy: privilege escalation|password cannot contain newline|Malformed bracketed|IPv6 addresses in SSH target|Relative .* is not allowed|Drive-relative Windows paths|Remote ~user paths|Device\/extended Windows paths|cannot contain (?:whitespace|NUL|control)|Invalid Unix octal mode|edits array must|old_text cannot be empty|Pass recursive=true|Provide the full destination file path|Local path cannot be empty|Refusing to upload symlink directly|only support TERM or KILL|Path traversal segment blocked|Absolute path blocked|Destination escapes local root|Unsafe remote relative path/i.test(
      msg,
    )
  ) {
    return "VALIDATION_ERROR";
  }

  // Auth, host key verification, or local credential configuration
  if (
    error instanceof BecomeAuthError
    || (error instanceof Ssh2ConnectionError && error.isAuthFailure)
    || /known_hosts|@revoked|@cert-authority|host key|authentication (?:failed|failure|is unavailable)|all configured authentication methods failed|requires "becomePassword"|overly permissive permissions|bad (?:owner or )?permissions|unprotected private key|Environment variable .* referenced by .* is not set|Invalid empty env: reference|Failed to parse (?:hosts config|secrets file)|(?:Hosts config|Secrets file) .* (?:must be a JSON object|was not found|was removed after policies were loaded)/i.test(
      msg,
    )
  ) {
    return "AUTH_OR_HOSTKEY_ERROR";
  }

  // Caller / MCP client cancellation (AbortSignal)
  if (
    (error instanceof Error && error.name === "AbortError")
    || /^(?:aborted|cancelled|Request cancelled by MCP client\b.*)$/i.test(msg.trim())
  ) {
    return "CANCELLED";
  }

  // Expected remote / network / operational errors
  if (
    error instanceof Ssh2ConnectionError
    || error instanceof Ssh2CompatibilityError
    || error instanceof SftpUnavailableError
    || /(?:Remote |Local )?(?:file|path|directory) not found|File not found|Path not found|Directory not found|Parent directory does not exist|is a directory|Not a directory|is not a regular file|appears to be binary|Refusing to text-edit binary|Remote file (?:is too large|grew beyond)|Remote (?:stdout stream|control output) was truncated|Incomplete (?:stdin|become) (?:payload|header)|Privilege escalation \(become=.*\) failed on|(?:Missing|Failed to load) staged PowerShell control script|Oversized PowerShell script exceeds non-SFTP staging limit|Atomic write failed|No space left on device|Disk quota exceeded|Read-only file system|Operation not permitted|Device or resource busy|Remote cwd does not exist|timed out|timeout:\d|Transfer stalled|Transfer aborted:|SFTP (?:operation|transfer) .* failed|SFTP session startup timed out|SOCKS5 (?:proxy|connection)|ProxyJump cycle detected|No such file|No response from server|Connection lost|Unknown background job_id|Permission denied|Access to the path .* is denied|ECONNREFUSED|ETIMEDOUT|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|ECONNRESET|ENOSPC|EACCES|EPERM|EBUSY|ENOENT|EISDIR|EROFS|Could not detect a supported remote shell|SSH connection failed|SSH transport failed|SSH client is closed|SSH command failed/i.test(
      msg,
    )
  ) {
    return "REMOTE_ERROR";
  }

  // Anything else unrecognized is surfaced as a suspected MCP internal error
  return "MCP_INTERNAL_ERROR";
}

export function normalizeErrorMessage(category: ErrorCategory, message: string): string {
  if (category === "CANCELLED" && /^(?:aborted|cancelled)$/i.test(message.trim())) {
    return "Request cancelled by MCP client (AbortSignal triggered)";
  }
  return message;
}

export function formatToolError(options: {
  tool: string;
  reqId: string;
  category: ErrorCategory;
  message: string;
}): string {
  const header = `[${options.category}] (tool: ${options.tool}, ref: ${options.reqId}) ${options.message}`;
  if (options.category === "MCP_INTERNAL_ERROR") {
    return (
      `${header}\n`
      + `Note: This appears to be an internal bug in ssh-remote-mcp (${MCP_REPO_URL}/issues). `
      + `Even if you work around it to complete the user's task, explicitly report this error and ref ${options.reqId} to the user so the tool can be fixed.`
    );
  }
  if (options.category === "TRANSPORT_LOST_IN_FLIGHT") {
    return (
      `${header}\n`
      + "Note: Do NOT blindly retry non-idempotent commands or writes. Inspect remote state first (the stale connection has been evicted and the next call will reconnect cleanly)."
    );
  }
  return header;
}
