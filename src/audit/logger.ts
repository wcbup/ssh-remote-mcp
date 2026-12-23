import { mkdirSync, renameSync, statSync, unlinkSync } from "node:fs";
import { appendFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { ErrorCategory } from "../errors.js";

export interface AuditRecord {
  timestamp: string;
  reqId: string;
  tool: string;
  target?: string;
  platform?: "unix" | "windows";
  transport?: "ssh2" | "openssh";
  ok: boolean;
  durationMs: number;
  degraded?: boolean;
  warnings?: string[];
  summary?: Record<string, unknown>;
  errorCategory?: ErrorCategory;
  error?: string;
}

const DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024; // 10 MiB

export class AuditLogger {
  private readonly filePathResolver: () => string | undefined;
  private readonly redactFn: (text: string) => string;
  private readonly maxBytes: number;
  private ensuredDir?: string;
  private writeWarned = false;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(
    filePath: string | undefined | (() => string | undefined),
    redactFn: (text: string) => string = (t) => t,
    options: { maxBytes?: number } = {},
  ) {
    this.filePathResolver = typeof filePath === "function" ? filePath : () => filePath;
    this.redactFn = redactFn;
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_LOG_BYTES;
  }

  private sanitizeValue(value: unknown): unknown {
    if (typeof value === "string") {
      const redacted = this.redactFn(value);
      return redacted.length > 500 ? `${redacted.slice(0, 500)}…` : redacted;
    }
    if (Array.isArray(value)) {
      return value.slice(0, 20).map((item) => this.sanitizeValue(item));
    }
    if (value && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        if (/pass(word|phrase)?|secret|token|key/i.test(k)) {
          out[k] = "[REDACTED]";
        } else {
          out[k] = this.sanitizeValue(v);
        }
      }
      return out;
    }
    return value;
  }

  private rotateIfNeeded(targetPath: string): void {
    if (!targetPath || this.maxBytes <= 0) return;
    try {
      const st = statSync(targetPath);
      if (st.size < this.maxBytes) return;
      const backup = `${targetPath}.1`;
      try {
        unlinkSync(backup);
      } catch {}
      renameSync(targetPath, backup);
    } catch {
      // File does not exist yet or cannot be rotated; proceed with append.
    }
  }

  log(entry: Omit<AuditRecord, "timestamp">): void {
    const targetPath = this.filePathResolver();
    if (!targetPath) return;
    const warnings = entry.warnings
      ?.filter((w) => Boolean(w && w.trim()))
      .map((w) => this.redactFn(w).slice(0, 400));

    const record: AuditRecord = {
      timestamp: new Date().toISOString(),
      reqId: entry.reqId,
      tool: entry.tool,
      target: entry.target,
      platform: entry.platform,
      transport: entry.transport,
      ok: entry.ok,
      durationMs: Math.round(entry.durationMs),
      degraded: entry.degraded || (warnings && warnings.length > 0) ? true : undefined,
      warnings: warnings && warnings.length > 0 ? warnings : undefined,
      summary: entry.summary
        ? (this.sanitizeValue(entry.summary) as Record<string, unknown>)
        : undefined,
      errorCategory: entry.errorCategory,
      error: entry.error ? this.redactFn(entry.error).slice(0, 800) : undefined,
    };

    const targetDir = dirname(targetPath);
    try {
      if (this.ensuredDir !== targetDir) {
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        this.ensuredDir = targetDir;
      }
    } catch (err) {
      this.warnOnce(err);
      return;
    }

    const line = `${JSON.stringify(record)}\n`;
    this.writeQueue = this.writeQueue
      .then(async () => {
        this.rotateIfNeeded(targetPath);
        await appendFile(targetPath, line, { encoding: "utf8", mode: 0o600 });
      })
      .catch((err) => this.warnOnce(err));
  }

  /** Wait for queued audit writes to flush (primarily for tests & clean shutdown). */
  async flush(): Promise<void> {
    await this.writeQueue;
  }

  private warnOnce(err: unknown): void {
    if (this.writeWarned) return;
    this.writeWarned = true;
    process.stderr.write(
      `[ssh-remote-mcp] audit log write warning: ${err instanceof Error ? err.message : String(err)}\n`,
    );
  }
}
