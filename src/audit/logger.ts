import { mkdirSync } from "node:fs";
import { appendFile } from "node:fs/promises";
import { dirname } from "node:path";

export interface AuditRecord {
  timestamp: string;
  tool: string;
  target?: string;
  ok: boolean;
  durationMs: number;
  summary?: Record<string, unknown>;
  error?: string;
}

export class AuditLogger {
  private readonly filePath?: string;
  private readonly redactFn: (text: string) => string;
  private dirEnsured = false;
  private writeWarned = false;

  constructor(
    filePath: string | undefined,
    redactFn: (text: string) => string = (t) => t,
  ) {
    this.filePath = filePath;
    this.redactFn = redactFn;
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

  log(entry: Omit<AuditRecord, "timestamp">): void {
    if (!this.filePath) return;
    const record: AuditRecord = {
      timestamp: new Date().toISOString(),
      tool: entry.tool,
      target: entry.target,
      ok: entry.ok,
      durationMs: Math.round(entry.durationMs),
      summary: entry.summary
        ? (this.sanitizeValue(entry.summary) as Record<string, unknown>)
        : undefined,
      error: entry.error ? this.redactFn(entry.error).slice(0, 800) : undefined,
    };

    try {
      if (!this.dirEnsured) {
        mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
        this.dirEnsured = true;
      }
    } catch (err) {
      this.warnOnce(err);
      return;
    }

    const line = `${JSON.stringify(record)}\n`;
    void appendFile(this.filePath, line, { encoding: "utf8", mode: 0o600 }).catch(
      (err) => this.warnOnce(err),
    );
  }

  private warnOnce(err: unknown): void {
    if (this.writeWarned) return;
    this.writeWarned = true;
    process.stderr.write(
      `[ssh-remote-mcp] audit log write warning: ${err instanceof Error ? err.message : String(err)}\n`,
    );
  }
}
