import { describe, expect, it } from "vitest";
import { SshCompletionFrameFilter } from "../src/transport/completion.js";
import { applyEditsInMemory, detectEol, isLikelyBinary } from "../src/ops/file-ops.js";
import { assertSafeLocalDestination, matchesExcludePatterns } from "../src/ops/transfer.js";
import { resolve } from "node:path";

describe("SshCompletionFrameFilter", () => {
  it("strips split completion frames across 1-byte chunks while preserving stderr", () => {
    const startMarker = Buffer.from("\u001eDONE\u001ftok\u001f", "utf8");
    const endMarker = Buffer.from("\u001e", "utf8");
    const filter = new SshCompletionFrameFilter({ startMarker, endMarker, graceMs: 50 });

    const stream = Buffer.from("warning line\n\u001eDONE\u001ftok\u001f42\u001etrailing", "utf8");
    const chunks: Buffer[] = [];
    let exitCode: number | null | undefined;
    for (let i = 0; i < stream.length; i++) {
      const res = filter.push(stream.subarray(i, i + 1));
      if (res.data.length > 0) chunks.push(res.data);
      if (res.completion) exitCode = res.completion.exitCode;
    }
    expect(Buffer.concat(chunks).toString("utf8")).toBe("warning line\n");
    expect(exitCode).toBe(42);
  });
});

describe("file-ops helpers", () => {
  it("preserves CRLF line endings when editing with LF input", () => {
    const original = "line1=foo\r\nline2=bar\r\nline3=baz\r\n";
    expect(detectEol(original)).toBe("crlf");
    const edited = applyEditsInMemory(original, [
      { old_text: "line2=bar", new_text: "line2=updated\nline2b=extra" },
    ]);
    expect(edited.eol).toBe("crlf");
    expect(edited.updatedText).toBe("line1=foo\r\nline2=updated\r\nline2b=extra\r\nline3=baz\r\n");
    expect(edited.replacements).toBe(1);
  });

  it("rejects ambiguous matches unless replace_all is true", () => {
    const text = "alpha\nbeta\nalpha\n";
    expect(() =>
      applyEditsInMemory(text, [{ old_text: "alpha", new_text: "gamma" }]),
    ).toThrow(/matched 2 occurrences/);

    const all = applyEditsInMemory(text, [
      { old_text: "alpha", new_text: "gamma", replace_all: true },
    ]);
    expect(all.updatedText).toBe("gamma\nbeta\ngamma\n");
    expect(all.replacements).toBe(2);
  });

  it("detects binary files cleanly", () => {
    expect(isLikelyBinary(Buffer.from("hello utf8 文本\n"))).toBe(false);
    expect(isLikelyBinary(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]))).toBe(true);
  });
});

describe("transfer security helpers", () => {
  it("blocks path traversal / zip-slip attempts", () => {
    const root = resolve("D:/tmp-download-root");
    expect(assertSafeLocalDestination(root, "sub/file.txt")).toBe(resolve(root, "sub", "file.txt"));
    expect(() => assertSafeLocalDestination(root, "../escape.txt")).toThrow(/Path traversal/);
    expect(() => assertSafeLocalDestination(root, "a/../../escape.txt")).toThrow(/Path traversal/);
    expect(() => assertSafeLocalDestination(root, "/etc/passwd")).toThrow(/Absolute path/);
    expect(() => assertSafeLocalDestination(root, "C:\\Windows\\win.ini")).toThrow(/Absolute path/);
  });

  it("matches exclude directory names and glob patterns", () => {
    const excludes = [".git", "node_modules", "*.log", "dist/**"];
    expect(matchesExcludePatterns(".git/HEAD", excludes)).toBe(true);
    expect(matchesExcludePatterns("app/node_modules/pkg/index.js", excludes)).toBe(true);
    expect(matchesExcludePatterns("logs/error.log", excludes)).toBe(true);
    expect(matchesExcludePatterns("dist/bundle/app.js", excludes)).toBe(true);
    expect(matchesExcludePatterns("src/index.ts", excludes)).toBe(false);
  });
});
