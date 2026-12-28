import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { selectRemoteAdapter } from "../src/adapters/detect.js";
import { MAX_INLINE_UNIX_COMMAND_BYTES, UnixAdapter } from "../src/adapters/unix.js";
import { classifyError } from "../src/errors.js";
import type { SshExecutor, SshRunOptions, SshRunResult } from "../src/transport/types.js";

const GIT_SH = "C:\\Program Files\\Git\\bin\\sh.exe";
const HAS_POSIX_SH = process.platform !== "win32" || existsSync(GIT_SH);

function toPosixPath(winOrPosix: string): string {
  if (process.platform !== "win32") return winOrPosix;
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(winOrPosix);
  if (!m) return winOrPosix.replace(/\\/g, "/");
  return `/${m[1]!.toLowerCase()}/${m[2]!.replace(/\\/g, "/")}`;
}

/** Local POSIX sh executor backed by real sh/bash (Git Bash on Windows, /bin/sh on Unix). */
function createLocalPosixExecutor(opts: {
  hideRipgrep?: boolean;
  onCommand?: (cmd: string) => void;
  truncateStdinBytes?: () => number | undefined;
} = {}): SshExecutor {
  const shBin = process.platform === "win32" ? GIT_SH : "/bin/sh";
  const run = (command: string, options: SshRunOptions = {}): Promise<SshRunResult> => {
    opts.onCommand?.(command);
    const effectiveCmd = opts.hideRipgrep
      ? command.replace(/\bcommand -v rg\b/g, "command -v __ssh_mcp_no_rg__")
      : command;
    return new Promise((resolvePromise, reject) => {
      const child = spawn(shBin, ["-c", effectiveCmd], {
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      let settled = false;

      const onAbort = () => {
        try {
          child.kill("SIGKILL");
        } catch {}
      };
      options.signal?.addEventListener("abort", onAbort, { once: true });

      let timer: ReturnType<typeof setTimeout> | undefined;
      if (options.timeoutSeconds) {
        timer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {}
          if (!settled) {
            settled = true;
            reject(new Error(`timeout:${options.timeoutSeconds}`));
          }
        }, options.timeoutSeconds * 1_000);
        timer.unref?.();
      }

      child.stdout.on("data", (d: Buffer) => stdout.push(d));
      child.stderr.on("data", (d: Buffer) => stderr.push(d));
      child.on("error", (err) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);
        reject(err);
      });
      child.on("close", (code) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);
        if (options.signal?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        resolvePromise({
          stdout: Buffer.concat(stdout),
          stderr: Buffer.concat(stderr),
          exitCode: code,
        });
      });

      child.stdin.on("error", () => {});
      if (options.input !== undefined) {
        const rawBuf = Buffer.isBuffer(options.input)
          ? options.input
          : Buffer.from(options.input, "utf8");
        const rewrittenBuf =
          opts.hideRipgrep && command.includes("__mcp_in")
            ? Buffer.from(
                rawBuf
                  .toString("utf8")
                  .replace(/\bcommand -v rg\b/g, "command -v __ssh_mcp_no_rg__"),
                "utf8",
              )
            : rawBuf;
        const truncLimit = opts.truncateStdinBytes?.();
        const finalBuf =
          truncLimit !== undefined
            ? rewrittenBuf.subarray(0, Math.min(rewrittenBuf.length, truncLimit))
            : rewrittenBuf;
        child.stdin.end(finalBuf);
      } else {
        child.stdin.end();
      }
    });
  };

  return {
    run,
    async runChecked(command, options) {
      const res = await run(command, options);
      if (res.exitCode !== 0) {
        throw new Error(
          `SSH command failed (${res.exitCode ?? "signal"}): ${res.stderr.toString("utf8").trim()}`,
        );
      }
      return res;
    },
  };
}

describe.skipIf(!HAS_POSIX_SH)("UnixAdapter (real POSIX sh / bash)", () => {
  let tmpWinDir: string;
  let tmpPosixDir: string;
  let executor: SshExecutor;
  let adapter: UnixAdapter;

  beforeAll(async () => {
    tmpWinDir = mkdtempSync(join(tmpdir(), "ssh-mcp-unix-test-"));
    tmpPosixDir = toPosixPath(tmpWinDir);
    executor = createLocalPosixExecutor();
    const selected = await selectRemoteAdapter(executor, { preference: "auto" });
    expect(selected.environment.platform).toBe("unix");
    expect(["bash", "zsh", "sh"]).toContain(selected.environment.shell);
    adapter = selected.adapter as UnixAdapter;
  });

  afterAll(() => {
    if (tmpWinDir) rmSync(tmpWinDir, { recursive: true, force: true });
  });

  it("handles atomic write (overwrite=false default), stat, sha256, raw read, and remote line-range slicing", async () => {
    const fileWin = join(tmpWinDir, "sub", "config.ini");
    const filePosix = `${tmpPosixDir}/sub/config.ini`;
    const body = Array.from({ length: 50 }, (_, i) => `line_${i + 1}=val_${i + 1}`).join("\n") + "\n";
    const buf = Buffer.from(body, "utf8");
    const expectedHash = createHash("sha256").update(buf).digest("hex");

    const w1 = await adapter.writeFileAtomic(filePosix, buf, { overwrite: false, createDirs: true });
    expect(w1.created).toBe(true);

    // overwrite=false MUST reject!
    await expect(
      adapter.writeFileAtomic(filePosix, Buffer.from("nope"), { overwrite: false }),
    ).rejects.toThrow(/already exists/i);

    const st = await adapter.stat(filePosix);
    expect(st.exists).toBe(true);
    expect(st.type).toBe("file");
    expect(st.size).toBe(buf.length);

    expect(await adapter.sha256(filePosix)).toBe(expectedHash);
    expect((await adapter.readFileRaw(filePosix)).equals(buf)).toBe(true);

    const ranged = await adapter.readFileLines(filePosix, 10, 12);
    expect(ranged.totalLines).toBe(50);
    expect(ranged.startLine).toBe(10);
    expect(ranged.endLine).toBe(12);
    expect(ranged.text.trim().split(/\r?\n/)).toEqual([
      "line_10=val_10",
      "line_11=val_11",
      "line_12=val_12",
    ]);

    // overwrite=true replaces atomically
    const w2 = await adapter.writeFileAtomic(filePosix, Buffer.from("replaced\n"), {
      overwrite: true,
    });
    expect(w2.created).toBe(false);
    expect(readFileSync(fileWin, "utf8")).toBe("replaced\n");
  });

  it("supports listDirectory, findEntries, grep, and fail-closed exec cwd", async () => {
    mkdirSync(join(tmpWinDir, "pkg", ".git", "hooks"), { recursive: true });
    mkdirSync(join(tmpWinDir, "pkg", "node_modules", "dep"), { recursive: true });
    writeFileSync(join(tmpWinDir, "pkg", ".git", "HEAD"), "ref: refs/heads/main\nNEEDLE\n");
    writeFileSync(join(tmpWinDir, "pkg", ".git", "hooks", "pre-commit.sample"), "NEEDLE_HOOK\n");
    writeFileSync(join(tmpWinDir, "pkg", "node_modules", "dep", "index.js"), "NEEDLE_DEP\n");
    writeFileSync(join(tmpWinDir, "pkg", "hello.conf"), "alpha=1\nNEEDLE_VALUE=42\n");

    const listed = await adapter.listDirectory(`${tmpPosixDir}/pkg`);
    expect(listed.entries.some((e) => e.name === "hello.conf" && e.type === "file")).toBe(true);

    const found = await adapter.findEntries(`${tmpPosixDir}/pkg`, "*.conf", 50);
    expect(found.map((e) => e.path)).toContain("hello.conf");

    // Wildcard "*" MUST still exclude .git and node_modules (regression for ripgrep -g ordering!)
    const foundAll = await adapter.findEntries(`${tmpPosixDir}/pkg`, "*", 50);
    const allPaths = foundAll.map((e) => e.path);
    expect(allPaths).toContain("hello.conf");
    expect(allPaths.some((p) => p === ".git" || p.startsWith(".git/") || p.includes("/.git/"))).toBe(false);
    expect(allPaths.some((p) => p === "node_modules" || p.startsWith("node_modules/"))).toBe(false);

    const matches = await adapter.grep(`${tmpPosixDir}/pkg`, "NEEDLE", { limit: 20 });
    // .git and node_modules MUST be excluded!
    expect(matches.map((m) => m.path)).toEqual(["hello.conf"]);
    expect(matches[0]!.lineNumber).toBe(2);

    // Wildcard glob "*" in ssh_grep MUST also keep .git and node_modules excluded!
    const globMatches = await adapter.grep(`${tmpPosixDir}/pkg`, "NEEDLE", { glob: "*", limit: 20 });
    expect(globMatches.map((m) => m.path)).toEqual(["hello.conf"]);

    // exec with nonexistent cwd MUST fail closed with exit 66
    const bad = await adapter.exec("echo SHOULD_NOT_RUN", `${tmpPosixDir}/nope-missing`);
    expect(bad.exitCode).toBe(66);
    expect(bad.stdout).not.toContain("SHOULD_NOT_RUN");

    const good = await adapter.exec("pwd -P", `${tmpPosixDir}/pkg`);
    expect(good.exitCode).toBe(0);
    expect(good.stdout.trim()).toContain("/pkg");
  });

  it("handles ERE regex alternation, leading colons, CRLF, nested globs without rg, and searches gitignored dirs even when rg is installed", async () => {
    const noRgAdapter = new UnixAdapter(createLocalPosixExecutor({ hideRipgrep: true }), "sh");

    const repoWin = join(tmpWinDir, "miniconda_repo");
    const repoPosix = `${tmpPosixDir}/miniconda_repo`;
    const vadDirWin = join(
      repoWin,
      "envs",
      "funasr-nano-ws",
      "lib",
      "site-packages",
      "fsmn_vad_streaming",
    );
    mkdirSync(join(repoWin, ".git"), { recursive: true });
    mkdirSync(vadDirWin, { recursive: true });
    mkdirSync(join(repoWin, "logs"), { recursive: true });

    // Parent .gitignore ignores envs/, site-packages/, logs/, and *.log
    writeFileSync(join(repoWin, ".gitignore"), "envs/\nsite-packages/\nlogs/\n*.log\n", "utf8");

    const modelPyWin = join(vadDirWin, "model.py");
    const modelPyPosix = `${repoPosix}/envs/funasr-nano-ws/lib/site-packages/fsmn_vad_streaming/model.py`;
    writeFileSync(
      modelPyWin,
      [
        "class FsmnVADStreaming:",
        "    max_end_sil = 800",
        "    speech_noise_thres = 0.6",
        "    :param dynamic: ::1 colon-prefixed line",
        "    literal_expr = 'a|b+c?(d)'",
      ].join("\r\n") + "\r\n",
      "utf8",
    );
    writeFileSync(
      join(repoWin, "logs", "openai_http_ws.log"),
      "::1 websocket_ready speech_noise_thres=0.6\n",
      "utf8",
    );
    // Edge case: child file sharing the exact same basename as its parent directory
    mkdirSync(join(repoWin, "dup"), { recursive: true });
    writeFileSync(join(repoWin, "dup", "dup"), "speech_noise_thres_dup=1\n", "utf8");

    for (const activeAdapter of [adapter, noRgAdapter]) {
      // 1. Single-file ERE alternation (req-0d6388 regression: previously returned 0 without rg!)
      const singleFileMatches = await activeAdapter.grep(
        modelPyPosix,
        "max_end_sil|speech_noise_thres|dynamic",
        { limit: 20 },
      );
      expect(singleFileMatches).toHaveLength(3);
      expect(singleFileMatches.map((m) => m.lineNumber)).toEqual([2, 3, 4]);
      expect(singleFileMatches.every((m) => m.fullPath === modelPyPosix)).toBe(true);
      // CRLF `\r` must be stripped and leading colons in matched line must be preserved verbatim!
      expect(singleFileMatches[2]!.line).toBe("    :param dynamic: ::1 colon-prefixed line");

      // 2. Directory ERE alternation inside gitignored subdirectories (req-dcd1d7 + rg --no-ignore)
      const dirMatches = await activeAdapter.grep(
        repoPosix,
        "max_end_sil|speech_noise_thres|websocket_ready",
        { limit: 50 },
      );
      expect(dirMatches.length).toBe(4);
      const logMatch = dirMatches.find((m) => m.path.endsWith("openai_http_ws.log"));
      expect(logMatch).toBeDefined();
      expect(logMatch!.line).toBe("::1 websocket_ready speech_noise_thres=0.6");

      // 3. Directory root with child sharing parent's basename resolves fullPath accurately
      const dupMatches = await activeAdapter.grep(`${repoPosix}/dup`, "speech_noise_thres_dup", {
        limit: 10,
      });
      expect(dupMatches).toHaveLength(1);
      expect(dupMatches[0]!.fullPath).toBe(`${repoPosix}/dup/dup`);

      // 4. literal: true treats `|`, `+`, `?`, `()` as fixed characters
      const litMatches = await activeAdapter.grep(modelPyPosix, "a|b+c?(d)", {
        literal: true,
        limit: 10,
      });
      expect(litMatches).toHaveLength(1);
      expect(litMatches[0]!.lineNumber).toBe(5);

      // 5. Glob filters (`**/*.py` and bare filename `model.py`) work across both rg and POSIX sh fallback
      const globRecursive = await activeAdapter.grep(repoPosix, "speech_noise_thres", {
        glob: "**/*.py",
        limit: 20,
      });
      expect(globRecursive.map((m) => m.fullPath)).toEqual([modelPyPosix]);

      const globBasename = await activeAdapter.grep(repoPosix, "speech_noise_thres", {
        glob: "model.py",
        limit: 20,
      });
      expect(globBasename.map((m) => m.fullPath)).toEqual([modelPyPosix]);

      // Mid-path `/**/` glob matches 0 intermediate subdirs (`logs/**/*.log` -> `logs/openai_http_ws.log`)!
      const globZeroSubdir = await activeAdapter.grep(repoPosix, "websocket_ready", {
        glob: "logs/**/*.log",
        limit: 20,
      });
      expect(globZeroSubdir).toHaveLength(1);
      expect(globZeroSubdir[0]!.path).toBe("logs/openai_http_ws.log");

      // 6. findEntries finds files inside gitignored folders and supports `**/*.py` & `logs/**/*.log`
      const foundPy = await activeAdapter.findEntries(repoPosix, "**/*.py", 50);
      expect(foundPy.map((e) => e.path)).toContain(
        "envs/funasr-nano-ws/lib/site-packages/fsmn_vad_streaming/model.py",
      );
      const foundLogs = await activeAdapter.findEntries(repoPosix, "logs/**/*.log", 50);
      expect(foundLogs.map((e) => e.path)).toContain("logs/openai_http_ws.log");
      const foundAll = await activeAdapter.findEntries(repoPosix, "**", 50);
      expect(foundAll.length).toBeGreaterThanOrEqual(3);
      const foundSlash = await activeAdapter.findEntries(repoPosix, "**/", 50);
      expect(foundSlash.length).toBeGreaterThanOrEqual(3);
    }
  });

  it("streams oversized >20KB Unix commands via O(1) POSIX stdin bootstrapper without exceeding SSH2 35KB packet limit", async () => {
    let lastWireCmd = "";
    let truncBytes: number | undefined;
    const trackedAdapter = new UnixAdapter(
      createLocalPosixExecutor({
        onCommand: (c) => {
          lastWireCmd = c;
        },
        truncateStdinBytes: () => truncBytes,
      }),
      "sh",
    );

    // 450 single-quoted UTF-8 lines (>14KB raw, >22KB shell-quoted -> overflows MAX_INLINE_UNIX_COMMAND_BYTES)
    const filler = Array.from(
      { length: 450 },
      (_, i) => `exec_v_${i}='排查段_${i}_${(i * 8191).toString(36)}'`,
    ).join("\n");
    const bigUnixCmd = [
      filler,
      'printf "UNIX_SCOPE=%s_%s\\n" "${__mcp_in:-CLEAN}" "${__mcp_len:-CLEAN}"',
      'printf "UNIX_UTF8=%s|%s\\n" "$exec_v_0" "$exec_v_449"',
      "exit 23",
    ].join("\n");

    const res = await trackedAdapter.exec(bigUnixCmd, tmpPosixDir, { timeoutSeconds: 20 });
    expect(Buffer.byteLength(lastWireCmd, "utf8")).toBeLessThan(600);
    expect(Buffer.byteLength(lastWireCmd, "utf8")).toBeLessThan(MAX_INLINE_UNIX_COMMAND_BYTES);
    expect(res.exitCode).toBe(23);
    expect(res.stderr).toBe("");
    expect(res.stdout).toContain("UNIX_SCOPE=CLEAN_CLEAN");
    expect(res.stdout).toContain("排查段_0_0|排查段_449_");

    // Truncated stdin during Unix bootstrap must fail closed as REMOTE_ERROR (never fake exitCode 74)
    truncBytes = 96;
    let errCaught: unknown;
    try {
      await trackedAdapter.exec(bigUnixCmd, tmpPosixDir, { timeoutSeconds: 20 });
    } catch (err) {
      errCaught = err;
    } finally {
      truncBytes = undefined;
    }
    expect(errCaught).toBeInstanceOf(Error);
    expect((errCaught as Error).message).toMatch(/Incomplete stdin payload for Unix control script/);
    expect(classifyError(errCaught)).toBe("REMOTE_ERROR");
  });
});
