import { createHash } from "node:crypto";
import { createTwoFilesPatch } from "diff";
import { resolveExplicitRemotePath } from "../config/target.js";
import type { ConnectionPool, PooledConnection } from "../transport/pool.js";

const DEFAULT_MAX_DIRECT_READ_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_MAX_READ_LINES = 800;
const DEFAULT_MAX_OUTPUT_CHARS = 120_000;

export type DetectedEol = "lf" | "crlf" | "mixed" | "none";

export interface ReadRemoteFileInput {
  path: string;
  startLine?: number;
  endLine?: number;
  maxLines?: number;
}

export interface ReadRemoteFileResult {
  path: string;
  content: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  sizeBytes: number;
  eol: DetectedEol;
  sha256: string;
  truncated: boolean;
  note?: string;
}

export interface WriteRemoteFileInput {
  path: string;
  content: string;
  overwrite?: boolean;
  createDirs?: boolean;
  mode?: number;
  eol?: "preserve" | "lf" | "crlf";
}

export interface WriteRemoteFileResult {
  path: string;
  bytes: number;
  created: boolean;
  sha256: string;
}

export interface FileEditOperation {
  old_text: string;
  new_text: string;
  replace_all?: boolean;
}

export interface EditRemoteFileInput {
  path: string;
  edits: FileEditOperation[];
  expectedSha256?: string;
  dryRun?: boolean;
}

export interface EditRemoteFileResult {
  path: string;
  dryRun: boolean;
  changed: boolean;
  replacements: number;
  eol: DetectedEol;
  beforeSha256: string;
  afterSha256: string;
  diff: string;
}

export function sha256Buffer(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

export function isLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8_192);
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i++) {
    const byte = buf[i]!;
    if (byte === 0) return true;
    if (byte < 7 || (byte > 14 && byte < 32 && byte !== 27)) {
      suspicious++;
    }
  }
  return sampleLen > 0 && suspicious / sampleLen > 0.3;
}

export function detectEol(text: string): DetectedEol {
  let crlf = 0;
  let lf = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") {
      if (i > 0 && text[i - 1] === "\r") crlf++;
      else lf++;
    }
  }
  if (crlf === 0 && lf === 0) return "none";
  if (crlf > 0 && lf === 0) return "crlf";
  if (lf > 0 && crlf === 0) return "lf";
  return "mixed";
}

export function applyEol(text: string, eol: "lf" | "crlf"): string {
  const normalized = text.replace(/\r\n/g, "\n");
  return eol === "crlf" ? normalized.replace(/\n/g, "\r\n") : normalized;
}

function formatNumberedLines(lines: readonly string[], startLine: number): string {
  const endLine = startLine + lines.length - 1;
  const width = Math.max(1, String(endLine).length);
  return lines
    .map((line, idx) => `${String(startLine + idx).padStart(width, " ")}: ${line}`)
    .join("\n");
}

export function applyEditsInMemory(
  rawText: string,
  edits: readonly FileEditOperation[],
): {
  updatedText: string;
  eol: DetectedEol;
  replacements: number;
  changed: boolean;
} {
  if (edits.length === 0) {
    throw new Error("edits array must contain at least one edit");
  }
  const eol = detectEol(rawText);
  let working = rawText.replace(/\r\n/g, "\n");
  let totalReplacements = 0;

  for (let idx = 0; idx < edits.length; idx++) {
    const edit = edits[idx]!;
    const oldNorm = edit.old_text.replace(/\r\n/g, "\n");
    const newNorm = edit.new_text.replace(/\r\n/g, "\n");
    if (!oldNorm) {
      throw new Error(`Edit #${idx + 1}: old_text cannot be empty`);
    }

    // Count occurrences
    let count = 0;
    let searchFrom = 0;
    while (true) {
      const pos = working.indexOf(oldNorm, searchFrom);
      if (pos === -1) break;
      count++;
      searchFrom = pos + oldNorm.length;
    }

    if (count === 0) {
      throw new Error(
        `Edit #${idx + 1}: old_text was not found in remote file. `
          + "Re-read the file to verify exact content and whitespace.",
      );
    }
    if (count > 1 && !edit.replace_all) {
      throw new Error(
        `Edit #${idx + 1}: old_text matched ${count} occurrences. `
          + "Provide more surrounding context to make the match unique, or set replace_all=true.",
      );
    }

    if (edit.replace_all) {
      working = working.split(oldNorm).join(newNorm);
      totalReplacements += count;
    } else {
      const pos = working.indexOf(oldNorm);
      working = working.slice(0, pos) + newNorm + working.slice(pos + oldNorm.length);
      totalReplacements += 1;
    }
  }

  const finalText = eol === "crlf" ? working.replace(/\n/g, "\r\n") : working;
  return {
    updatedText: finalText,
    eol,
    replacements: totalReplacements,
    changed: finalText !== rawText,
  };
}

export async function readRemoteFile(
  conn: PooledConnection,
  input: ReadRemoteFileInput,
  signal?: AbortSignal,
): Promise<ReadRemoteFileResult> {
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );
  const st = await conn.adapter.stat(remotePath, signal);
  if (!st.exists) {
    throw new Error(`Remote file not found: ${remotePath}`);
  }
  if (st.type === "directory") {
    throw new Error(`Remote path is a directory (use ssh_ls instead): ${remotePath}`);
  }

  const maxLines = Math.max(1, Math.min(2_000, input.maxLines ?? DEFAULT_MAX_READ_LINES));

  // Large-file fast path: slice on remote host so we don't transfer hundreds of MB into RAM.
  if (st.size > DEFAULT_MAX_DIRECT_READ_BYTES) {
    const startLine = Math.max(1, input.startLine ?? 1);
    const requestedEnd = input.endLine ?? startLine + maxLines - 1;
    const clampedEnd = Math.min(requestedEnd, startLine + maxLines - 1);
    const [ranged, digest] = await Promise.all([
      conn.adapter.readFileLines(remotePath, startLine, clampedEnd, signal),
      conn.adapter.sha256(remotePath, signal),
    ]);
    if (isLikelyBinary(Buffer.from(ranged.text, "utf8"))) {
      throw new Error(
        `Remote file appears to be binary (${st.size} bytes): ${remotePath}. Use ssh_download instead.`,
      );
    }
    const lines = ranged.text.length === 0
      ? []
      : ranged.text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
    const eol = detectEol(ranged.text);
    const numbered = lines.length > 0 ? formatNumberedLines(lines, ranged.startLine) : "";
    const truncated = ranged.endLine < ranged.totalLines || numbered.length > DEFAULT_MAX_OUTPUT_CHARS;
    const content = numbered.length > DEFAULT_MAX_OUTPUT_CHARS
      ? `${numbered.slice(0, DEFAULT_MAX_OUTPUT_CHARS)}\n... [truncated]`
      : numbered;
    return {
      path: remotePath,
      content,
      startLine: ranged.startLine,
      endLine: ranged.endLine,
      totalLines: ranged.totalLines,
      sizeBytes: st.size,
      eol,
      sha256: digest,
      truncated,
      note:
        `Large file (${st.size} bytes) sliced remotely. Pass start_line/end_line to read other ranges, or use ssh_download.`,
    };
  }

  // Standard path (<= 2 MiB): single read computes sha256, EOL, binary check, and exact line slice.
  const raw = await conn.adapter.readFileRaw(remotePath, signal);
  if (isLikelyBinary(raw)) {
    throw new Error(
      `Remote file appears to be binary (${raw.length} bytes): ${remotePath}. Use ssh_download instead.`,
    );
  }
  const digest = sha256Buffer(raw);
  const text = raw.toString("utf8");
  const eol = detectEol(text);

  if (text.length === 0) {
    return {
      path: remotePath,
      content: "",
      startLine: 0,
      endLine: 0,
      totalLines: 0,
      sizeBytes: raw.length,
      eol,
      sha256: digest,
      truncated: false,
    };
  }

  const normalized = text.replace(/\r\n/g, "\n");
  const allLines = normalized.endsWith("\n")
    ? normalized.slice(0, -1).split("\n")
    : normalized.split("\n");
  const totalLines = allLines.length;

  const startLine = Math.max(1, Math.min(input.startLine ?? 1, totalLines));
  const requestedEnd = input.endLine ?? totalLines;
  const endLine = Math.max(
    startLine,
    Math.min(totalLines, requestedEnd, startLine + maxLines - 1),
  );
  const slice = allLines.slice(startLine - 1, endLine);
  let numbered = formatNumberedLines(slice, startLine);
  let truncated = endLine < totalLines;
  if (numbered.length > DEFAULT_MAX_OUTPUT_CHARS) {
    numbered = `${numbered.slice(0, DEFAULT_MAX_OUTPUT_CHARS)}\n... [output truncated at ${DEFAULT_MAX_OUTPUT_CHARS} chars]`;
    truncated = true;
  }

  return {
    path: remotePath,
    content: numbered,
    startLine,
    endLine,
    totalLines,
    sizeBytes: raw.length,
    eol,
    sha256: digest,
    truncated,
  };
}

export async function writeRemoteFile(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: WriteRemoteFileInput,
  signal?: AbortSignal,
): Promise<WriteRemoteFileResult> {
  pool.assertWritable(conn, "ssh_write");
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );
  const text =
    input.eol === "lf" || input.eol === "crlf"
      ? applyEol(input.content, input.eol)
      : input.content;
  const buf = Buffer.from(text, "utf8");
  const digest = sha256Buffer(buf);

  const result = await pool.withFileLock(conn.key, remotePath, () =>
    conn.adapter.writeFileAtomic(
      remotePath,
      buf,
      {
        overwrite: input.overwrite === true,
        createDirs: input.createDirs !== false,
        mode: input.mode,
      },
      signal,
    ),
  );

  return {
    path: remotePath,
    bytes: buf.length,
    created: result.created,
    sha256: digest,
  };
}

export async function editRemoteFile(
  pool: ConnectionPool,
  conn: PooledConnection,
  input: EditRemoteFileInput,
  signal?: AbortSignal,
): Promise<EditRemoteFileResult> {
  if (!input.dryRun) {
    pool.assertWritable(conn, "ssh_edit");
  }
  const remotePath = resolveExplicitRemotePath(
    conn.environment.platform,
    input.path,
    conn.environment.home,
    "remote path",
  );

  return pool.withFileLock(conn.key, remotePath, async () => {
    const raw = await conn.adapter.readFileRaw(remotePath, signal);
    if (isLikelyBinary(raw)) {
      throw new Error(`Refusing to text-edit binary file: ${remotePath}`);
    }
    const beforeSha256 = sha256Buffer(raw);
    if (
      input.expectedSha256
      && input.expectedSha256.trim().toLowerCase() !== beforeSha256
    ) {
      throw new Error(
        `CONFLICT: Remote file ${remotePath} changed since it was read `
          + `(expected sha256=${input.expectedSha256.trim().toLowerCase()}, actual=${beforeSha256}). `
          + "Re-read the file before editing.",
      );
    }

    const beforeText = raw.toString("utf8");
    const applied = applyEditsInMemory(beforeText, input.edits);
    const afterBuf = Buffer.from(applied.updatedText, "utf8");
    const afterSha256 = sha256Buffer(afterBuf);
    const diff = createTwoFilesPatch(
      remotePath,
      remotePath,
      beforeText.replace(/\r\n/g, "\n"),
      applied.updatedText.replace(/\r\n/g, "\n"),
      "before",
      "after",
      { context: 3 },
    );

    if (!input.dryRun && applied.changed) {
      await conn.adapter.writeFileAtomic(
        remotePath,
        afterBuf,
        { overwrite: true, createDirs: false },
        signal,
      );
    }

    return {
      path: remotePath,
      dryRun: Boolean(input.dryRun),
      changed: applied.changed,
      replacements: applied.replacements,
      eol: applied.eol,
      beforeSha256,
      afterSha256,
      diff,
    };
  });
}
