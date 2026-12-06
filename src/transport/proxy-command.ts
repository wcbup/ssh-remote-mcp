import { spawn, type ChildProcess } from "node:child_process";
import { Duplex } from "node:stream";

const MAX_STDERR_BYTES = 4_096;

const POSIX_SHELL_BUILTINS = new Set(["exec", "eval", "source", ".", "command", "builtin"]);
const WIN_SHELL_BUILTINS = new Set(["call", "set", "cmd", "cmd.exe"]);

export interface ProxyCommandHandle {
  readonly command: string;
  readonly stream: Duplex;
  readonly pid: number | undefined;
  readonly viaShell: boolean;
  hadSpawnError: () => boolean;
  hasFailedOrClosed: () => boolean;
  failureDetail: () => string | undefined;
  close: () => void;
}

/**
 * Parse a simple ProxyCommand (no shell operators, pipes, redirections, env expansions,
 * or subshells) into direct `[executable, ...args]` so we can spawn the proxy binary
 * directly without shell quoting hazards or orphan grandchild processes (e.g.
 * `"C:/Program Files (x86)/cloudflared/cloudflared.exe" access ssh --hostname %h`).
 *
 * Returns `null` when the command uses shell features (or Windows `.cmd`/`.bat` shims)
 * and should run through the OS shell.
 */
export function parseSimpleCommandLine(
  command: string,
  platform: NodeJS.Platform = process.platform,
): string[] | null {
  const trimmed = command.trim();
  if (!trimmed) return null;

  const isWin = platform === "win32";
  const args: string[] = [];
  let current = "";
  let inToken = false;
  let inDouble = false;
  let inSingle = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;

    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
        continue;
      }
      if (isWin) {
        if (ch === "%") return null; // Windows %VAR% expansion inside quotes
        if (ch === "\\" && trimmed[i + 1] === '"') {
          current += '"';
          i++;
          continue;
        }
        current += ch;
        continue;
      }
      // POSIX double quotes: $ and ` trigger shell expansion
      if (ch === "$" || ch === "`") return null;
      if (ch === "\\" && i + 1 < trimmed.length) {
        const next = trimmed[i + 1]!;
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          current += next;
          i++;
          continue;
        }
      }
      current += ch;
      continue;
    }

    // Outside quotes
    if (ch === " " || ch === "\t") {
      if (inToken) {
        args.push(current);
        current = "";
        inToken = false;
      }
      continue;
    }

    if (ch === "\r" || ch === "\n") return null;

    // Shell metacharacters / operators outside quotes require OS shell
    if ("|&;<>`$(){}*?".includes(ch)) return null;
    if (isWin && (ch === "%" || ch === "^" || ch === "'")) return null;
    if (!isWin && ch === "#" && !inToken) return null;
    if (!isWin && ch === "~" && !inToken) return null;

    if (ch === '"') {
      inDouble = true;
      inToken = true;
      continue;
    }

    if (!isWin && ch === "'") {
      inSingle = true;
      inToken = true;
      continue;
    }

    if (!isWin && ch === "\\") {
      if (i + 1 >= trimmed.length) return null;
      current += trimmed[++i]!;
      inToken = true;
      continue;
    }

    current += ch;
    inToken = true;
  }

  if (inDouble || inSingle) return null;
  if (inToken) args.push(current);
  if (args.length === 0) return null;

  if (isWin) {
    const exe = args[0]!;
    // Node.js >= 18.20.2 / 20.12.2 / 22+ throws synchronous EINVAL when spawning .cmd/.bat without a shell.
    if (/\.(?:cmd|bat)$/i.test(exe)) return null;
    if (WIN_SHELL_BUILTINS.has(exe.toLowerCase())) return null;
    return args;
  }

  // Reject POSIX leading `FOO=bar cmd` env assignment so the shell handles it.
  if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(args[0]!)) return null;

  // Unwrap common Unix `ProxyCommand exec nc %h %p` directly without spawning a shell.
  if (args[0] === "exec" && args.length > 1 && !args[1]!.startsWith("-")) {
    const unwrapped = args.slice(1);
    if (POSIX_SHELL_BUILTINS.has(unwrapped[0]!)) return null;
    return unwrapped;
  }
  if (POSIX_SHELL_BUILTINS.has(args[0]!)) return null;

  return args;
}

function killProcessTree(
  child: ChildProcess,
  viaShell: boolean,
  platform: NodeJS.Platform,
  force: boolean,
): void {
  const pid = child.pid;
  if (platform === "win32") {
    if (viaShell && pid && pid > 0) {
      try {
        const killer = spawn("taskkill.exe", ["/PID", String(pid), "/T", "/F"], {
          stdio: "ignore",
          windowsHide: true,
        });
        killer.unref?.();
        killer.on("error", () => {});
      } catch {}
    }
    try {
      child.kill(force ? "SIGKILL" : "SIGTERM");
    } catch {}
    return;
  }

  if (viaShell && pid && pid > 0) {
    try {
      process.kill(-pid, force ? "SIGKILL" : "SIGTERM");
      return;
    } catch {
      // Fallback to direct child signal if process group already gone
    }
  }
  try {
    child.kill(force ? "SIGKILL" : "SIGTERM");
  } catch {}
}

/**
 * Spawn an OpenSSH `ProxyCommand` child process and bridge its stdin/stdout as a
 * Node.js `Duplex` stream compatible with `ssh2.Client.connect({ sock })`.
 */
export function spawnProxyCommand(
  command: string,
  options: {
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
  } = {},
): ProxyCommandHandle {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const simpleArgv = parseSimpleCommandLine(command, platform);
  const viaShell = simpleArgv === null;

  let child: ChildProcess;
  if (simpleArgv) {
    child = spawn(simpleArgv[0]!, simpleArgv.slice(1), {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
  } else if (platform === "win32") {
    child = spawn("cmd.exe", ["/d", "/s", "/c", `"${command}"`], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      windowsVerbatimArguments: true,
    });
  } else {
    child = spawn("/bin/sh", ["-c", command], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: true,
    });
  }

  const stderrChunks: Buffer[] = [];
  let stderrBytes = 0;
  let spawnErr: Error | undefined;
  let exitCode: number | null | undefined;
  let exitSignal: NodeJS.Signals | null | undefined;
  let childClosed = false;
  let killEscalation: ReturnType<typeof setTimeout> | undefined;
  let gracefulExitTimer: ReturnType<typeof setTimeout> | undefined;
  let closingIntentionally = false;

  const clearTimers = () => {
    if (killEscalation) {
      clearTimeout(killEscalation);
      killEscalation = undefined;
    }
    if (gracefulExitTimer) {
      clearTimeout(gracefulExitTimer);
      gracefulExitTimer = undefined;
    }
  };

  const terminateChild = () => {
    closingIntentionally = true;
    if (gracefulExitTimer) {
      clearTimeout(gracefulExitTimer);
      gracefulExitTimer = undefined;
    }
    if (childClosed) return;
    killProcessTree(child, viaShell, platform, false);
    if (!killEscalation) {
      killEscalation = setTimeout(() => {
        killEscalation = undefined;
        if (!childClosed) {
          killProcessTree(child, viaShell, platform, true);
        }
      }, 500);
      killEscalation.unref?.();
    }
  };

  const childStdin = child.stdin!;
  const childStdout = child.stdout!;
  const childStderr = child.stderr!;

  childStdin.on("error", () => {});
  childStdout.on("error", () => {});
  childStderr.on("error", () => {});

  childStderr.on("data", (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (stderrBytes >= MAX_STDERR_BYTES) return;
    const remaining = MAX_STDERR_BYTES - stderrBytes;
    const slice = buf.length > remaining ? buf.subarray(0, remaining) : buf;
    stderrChunks.push(slice);
    stderrBytes += slice.length;
  });

  let stdoutEnded = false;
  let streamDestroyed = false;

  const duplex = new Duplex({
    allowHalfOpen: false,
    read() {
      if (!stdoutEnded && !childStdout.destroyed) {
        childStdout.resume();
      }
    },
    write(chunk: Buffer | string, encoding: BufferEncoding, callback) {
      if (childClosed || childStdin.destroyed || childStdin.writableEnded) {
        callback(new Error("ProxyCommand stdin is closed"));
        return;
      }
      let settled = false;
      const done = (err?: Error | null) => {
        if (settled) return;
        settled = true;
        childStdin.removeListener("drain", onDrain);
        childStdin.removeListener("error", onError);
        childStdin.removeListener("close", onClose);
        callback(err ?? undefined);
      };
      const onDrain = () => done();
      const onError = (err: Error) => done(err);
      const onClose = () => done(new Error("ProxyCommand stdin closed"));

      try {
        const ok = childStdin.write(chunk, encoding);
        if (ok) {
          done();
        } else {
          childStdin.once("drain", onDrain);
          childStdin.once("error", onError);
          childStdin.once("close", onClose);
        }
      } catch (err) {
        done(err instanceof Error ? err : new Error(String(err)));
      }
    },
    final(callback) {
      if (childClosed || childStdin.destroyed || childStdin.writableEnded) {
        if (!childClosed) terminateChild();
        callback();
        return;
      }
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(endGuard);
        child.removeListener("close", onChildClose);
        childStdin.removeListener("finish", done);
        childStdin.removeListener("close", done);
        childStdin.removeListener("error", done);
        // Give the proxy process a brief grace window to flush SSH DISCONNECT & exit cleanly
        // on stdin EOF before forcing termination (avoids TCP RST on clean ssh_disconnect).
        if (!childClosed && !gracefulExitTimer) {
          gracefulExitTimer = setTimeout(() => {
            gracefulExitTimer = undefined;
            if (!childClosed) terminateChild();
          }, 200);
          gracefulExitTimer.unref?.();
        }
        callback();
      };
      const onChildClose = () => done();
      const endGuard = setTimeout(done, 250);
      endGuard.unref?.();
      child.once("close", onChildClose);
      childStdin.once("finish", done);
      childStdin.once("close", done);
      childStdin.once("error", done);
      try {
        childStdin.end();
      } catch {
        done();
      }
    },
    destroy(err, callback) {
      streamDestroyed = true;
      clearTimers();
      terminateChild();
      try {
        childStdin.destroy();
      } catch {}
      try {
        childStdout.destroy();
      } catch {}
      callback(err);
    },
  });

  childStdout.on("data", (chunk: Buffer) => {
    if (streamDestroyed || duplex.destroyed) return;
    if (!duplex.push(chunk)) {
      childStdout.pause();
    }
  });

  childStdout.on("end", () => {
    stdoutEnded = true;
    if (!streamDestroyed && !duplex.destroyed) {
      duplex.push(null);
    }
  });

  child.on("error", (err: Error) => {
    spawnErr = err;
    childClosed = true;
    clearTimers();
    if (!duplex.destroyed) {
      duplex.destroy(err);
    }
  });

  child.on("close", (code, signal) => {
    childClosed = true;
    exitCode = code;
    exitSignal = signal;
    clearTimers();
    if (!stdoutEnded && !streamDestroyed && !duplex.destroyed) {
      stdoutEnded = true;
      duplex.push(null);
    }
    if (!duplex.destroyed) {
      // Destroy immediately when closing intentionally or when no flowing consumer is draining
      // buffered bytes (prevents paused/non-flowing Duplex from never emitting 'close').
      if (
        closingIntentionally
        || duplex.readableEnded
        || duplex.readableLength === 0
        || !duplex.readableFlowing
      ) {
        duplex.destroy();
      } else {
        duplex.once("end", () => {
          if (!duplex.destroyed) duplex.destroy();
        });
      }
    }
  });

  const stderrText = () => Buffer.concat(stderrChunks).toString("utf8").trim();

  const hasFailedOrClosed = () =>
    spawnErr !== undefined
    || childClosed
    || child.exitCode !== null
    || child.signalCode !== null
    || stdoutEnded;

  return {
    command,
    stream: duplex,
    get pid() {
      return child.pid;
    },
    viaShell,
    hadSpawnError: () => spawnErr !== undefined,
    hasFailedOrClosed,
    failureDetail: () => {
      if (spawnErr) return `ProxyCommand spawn failed: ${spawnErr.message}`;
      if (!hasFailedOrClosed()) return undefined;
      const errOut = stderrText();
      const code = exitCode ?? child.exitCode;
      const sig = exitSignal ?? child.signalCode;
      if (code !== null && code !== undefined && code !== 0) {
        return `ProxyCommand exited with code ${code}${errOut ? `: ${errOut}` : ""}`;
      }
      if (sig) {
        return `ProxyCommand terminated by signal ${sig}${errOut ? `: ${errOut}` : ""}`;
      }
      if (errOut) {
        return `ProxyCommand closed: ${errOut}`;
      }
      return undefined;
    },
    close: () => {
      closingIntentionally = true;
      if (!duplex.destroyed) {
        duplex.destroy();
      } else {
        terminateChild();
      }
    },
  };
}
