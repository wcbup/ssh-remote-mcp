import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AuditLogger } from "../src/audit/logger.js";
import {
  classifyError,
  formatToolError,
  McpInternalError,
  normalizeErrorMessage,
} from "../src/errors.js";
import { InFlightTransportError, Ssh2ConnectionError } from "../src/transport/types.js";

const tmpDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-audit-test-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("error classification and formatting", () => {
  it("classifies operational errors without false-positive MCP_INTERNAL_ERROR", () => {
    expect(classifyError(new Error("Invalid Unix octal mode \"rwx\""))).toBe("VALIDATION_ERROR");
    expect(classifyError(new Error("Relative remote path \"foo\" is not allowed"))).toBe("VALIDATION_ERROR");
    expect(classifyError(new Error("Operation 'ssh_write' is blocked because target \"prod\" is marked readOnly=true"))).toBe("POLICY_BLOCKED");
    expect(classifyError(new Error("File already exists: /etc/app.conf (pass overwrite=true to replace)"))).toBe("CONFLICT");
    expect(classifyError(new Error("CONFLICT: Remote file /etc/app.conf changed since it was read"))).toBe("CONFLICT");
    expect(classifyError(new Error("No directly trusted host key for prod was found in OpenSSH known_hosts."))).toBe("AUTH_OR_HOSTKEY_ERROR");
    expect(classifyError(new Ssh2ConnectionError("ssh2 auth failed", { isAuthFailure: true }))).toBe("AUTH_OR_HOSTKEY_ERROR");
    expect(classifyError(new InFlightTransportError("dropped"))).toBe("TRANSPORT_LOST_IN_FLIGHT");
    expect(classifyError(new Error("Remote file not found: /nope"))).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("Command timed out after 60s"))).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("Transfer stalled with no progress for 60s (aborted cleanly)"))).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("Transfer aborted: source file shrank or reached unexpected EOF during transfer"))).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("SFTP operation 'rename' failed: Failure"))).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error(
          "Remote stdout stream was truncated before EOF while reading /app/README.md (received 1024 bytes without completion frame)",
        ),
      ),
    ).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error(
          "Remote control output was truncated before completion (listDirectory /app, received 512 bytes without EOF frame)",
        ),
      ),
    ).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error("Incomplete stdin payload for /app/cfg: expected 4096 bytes, received 1024"),
      ),
    ).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error("Remote file is too large for in-memory text editing (40000000 bytes > 33554432 bytes): /app/big.log"),
      ),
    ).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("Remote path is not a regular file: /dev/zero"))).toBe(
      "REMOTE_ERROR",
    );
    expect(classifyError(new Error("cat: write error: No space left on device"))).toBe(
      "REMOTE_ERROR",
    );
    expect(classifyError(new Error("Atomic write failed with exit code 1"))).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error(
          "Could not detect a supported remote shell (Unix bash/zsh/sh or Windows pwsh/powershell). Probe details: bash: Could not determine remote Unix HOME directory",
        ),
      ),
    ).toBe("REMOTE_ERROR");
    expect(classifyError(new Error("aborted"))).toBe("CANCELLED");
    expect(classifyError(new Error("cancelled"))).toBe("CANCELLED");
    expect(
      classifyError(Object.assign(new Error("The operation was aborted"), { name: "AbortError" })),
    ).toBe("CANCELLED");
    expect(
      classifyError(new Error("Request cancelled by MCP client (AbortSignal triggered)")),
    ).toBe("CANCELLED");
    expect(classifyError(new Error("SSH command failed (1): Permission denied"))).toBe("REMOTE_ERROR");
    expect(
      classifyError(
        new Error("SSH connection failed before session started: EOF\nConnection closed by UNKNOWN port 65535"),
      ),
    ).toBe("REMOTE_ERROR");
  });

  it("classifies genuine internal bugs, checksum mismatches, and wrapper crashes as MCP_INTERNAL_ERROR", () => {
    expect(classifyError(new McpInternalError("boom"))).toBe("MCP_INTERNAL_ERROR");
    expect(classifyError(new TypeError("Cannot read properties of undefined"))).toBe("MCP_INTERNAL_ERROR");
    expect(classifyError(new Error("CHECKSUM_MISMATCH after SFTP upload"))).toBe("MCP_INTERNAL_ERROR");
    expect(classifyError(new Error("Could not parse line-range output from remote Unix host"))).toBe("MCP_INTERNAL_ERROR");
    expect(
      classifyError(
        new Error('SSH command failed (1): Exception calling "Replace" with "4" argument(s): "The path is empty."'),
      ),
    ).toBe("MCP_INTERNAL_ERROR");
    expect(
      classifyError(
        new Error('SSH command failed (1): 调用“Replace”并传入“4”个参数时发生异常：“The path is empty.”'),
      ),
    ).toBe("MCP_INTERNAL_ERROR");
  });

  it("includes inline bug-reporting guidance only for MCP_INTERNAL_ERROR", () => {
    const internalText = formatToolError({
      tool: "ssh_edit",
      reqId: "req-abc123",
      category: "MCP_INTERNAL_ERROR",
      message: "Could not parse frame",
    });
    expect(internalText).toContain("[MCP_INTERNAL_ERROR] (tool: ssh_edit, ref: req-abc123)");
    expect(internalText).toContain("https://github.com/wcbup/ssh-remote-mcp/issues");
    expect(internalText).toContain("report this error and ref req-abc123 to the user");

    const remoteText = formatToolError({
      tool: "ssh_read",
      reqId: "req-def456",
      category: "REMOTE_ERROR",
      message: "Remote file not found: /missing",
    });
    expect(remoteText).toBe("[REMOTE_ERROR] (tool: ssh_read, ref: req-def456) Remote file not found: /missing");
    expect(remoteText).not.toContain("internal bug");

    const normalizedCancel = normalizeErrorMessage("CANCELLED", "aborted");
    expect(normalizedCancel).toBe("Request cancelled by MCP client (AbortSignal triggered)");
    expect(normalizeErrorMessage("CANCELLED", "cancelled")).toBe(
      "Request cancelled by MCP client (AbortSignal triggered)",
    );
    expect(normalizeErrorMessage("CANCELLED", "Custom cancel reason")).toBe("Custom cancel reason");
    expect(normalizeErrorMessage("REMOTE_ERROR", "aborted")).toBe("aborted");

    const cancelText = formatToolError({
      tool: "ssh_exec",
      reqId: "req-7890ab",
      category: "CANCELLED",
      message: normalizedCancel,
    });
    expect(cancelText).toBe(
      "[CANCELLED] (tool: ssh_exec, ref: req-7890ab) Request cancelled by MCP client (AbortSignal triggered)",
    );
    expect(cancelText).not.toContain("internal bug");
  });
});

describe("AuditLogger upgrades", () => {
  it("writes structured reqId, platform, transport, degraded, warnings, errorCategory and rotates on maxBytes", async () => {
    const dir = makeTmp();
    const logPath = join(dir, "audit.jsonl");
    const secret = "SuperSecretToken999";
    const logger = new AuditLogger(
      logPath,
      (t) => t.split(secret).join("[REDACTED]"),
      { maxBytes: 400 },
    );

    logger.log({
      reqId: "req-111111",
      tool: "ssh_upload",
      target: "box-1",
      platform: "unix",
      transport: "ssh2",
      ok: true,
      durationMs: 120,
      degraded: true,
      warnings: [`SFTP fell back using ${secret}`],
      summary: { bytes: 1024 },
    });
    logger.log({
      reqId: "req-222222",
      tool: "ssh_edit",
      target: "box-1",
      platform: "windows",
      transport: "ssh2",
      ok: false,
      durationMs: 55,
      errorCategory: "MCP_INTERNAL_ERROR",
      error: `wrapper failed with ${secret}`,
    });
    // Trigger rotation with a third record
    logger.log({
      reqId: "req-333333",
      tool: "ssh_read",
      target: "box-1",
      platform: "windows",
      transport: "ssh2",
      ok: true,
      durationMs: 12,
    });
    await logger.flush();

    expect(existsSync(`${logPath}.1`)).toBe(true);
    const combined = [
      readFileSync(`${logPath}.1`, "utf8"),
      readFileSync(logPath, "utf8"),
    ].join("");
    expect(combined).not.toContain(secret);

    const records = combined
      .trim()
      .split(/\r?\n/)
      .map((line) => JSON.parse(line));
    expect(records.map((r) => r.reqId)).toEqual(["req-111111", "req-222222", "req-333333"]);
    expect(records[0]).toMatchObject({
      degraded: true,
      platform: "unix",
      transport: "ssh2",
      warnings: ["SFTP fell back using [REDACTED]"],
    });
    expect(records[1]).toMatchObject({
      ok: false,
      errorCategory: "MCP_INTERNAL_ERROR",
      error: "wrapper failed with [REDACTED]",
    });
  });
});
