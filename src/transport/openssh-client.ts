import {
  spawn,
  type ChildProcess,
  type SpawnOptions,
} from "node:child_process";
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  rmSync,
  watch,
  writeFileSync,
  type FSWatcher,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { parseSshPort } from "../config/target.js";
import { SshCompletionFrameFilter } from "./completion.js";
import {
  InFlightTransportError,
  type SshClientOptions,
  type SshDisconnectListener,
  type SshRemoteClient,
  type SshRunOptions,
  type SshRunResult,
} from "./types.js";

export type SpawnFunction = (
  command: string,
  args: readonly string[],
  options: SpawnOptions,
) => ChildProcess;

function boundedErrorText(buffer: Buffer): string {
  const text = buffer.toString("utf8").trim();
  return text.length <= 4_000 ? text : `${text.slice(0, 4_000)}…`;
}

function isWindowsSshExecutable(executable: string | undefined): boolean {
  return (
    process.platform === "win32"
    && (!executable || /(^|[\\/])ssh(\.exe)?$/i.test(executable))
  );
}

interface StdinTempEntry {
  fd: number;
  path: string;
  size: number;
  closed?: boolean;
}

let stdinTempCounter = 0;
const activeStdinTemps = new Set<StdinTempEntry>();
let exitHookRegistered = false;

function disposeStdinTemp(entry: StdinTempEntry): void {
  if (entry.closed) return;
  entry.closed = true;
  activeStdinTemps.delete(entry);
  try {
    closeSync(entry.fd);
  } catch {}
  try {
    if (entry.size > 0) {
      writeFileSync(entry.path, Buffer.alloc(entry.size, 0));
    }
  } catch {}
  try {
    rmSync(entry.path, { force: true });
  } catch {}
}

function registerStdinTempExitHook(): void {
  if (exitHookRegistered) return;
  exitHookRegistered = true;
  process.once("exit", () => {
    for (const entry of [...activeStdinTemps]) {
      disposeStdinTemp(entry);
    }
  });
}

function createStdinTempFile(content: string | Buffer): StdinTempEntry {
  registerStdinTempExitHook();
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
  const path = join(
    tmpdir(),
    `ssh-mcp-stdin-${process.pid}-${Date.now()}-${stdinTempCounter++}.tmp`,
  );
  writeFileSync(path, buf, { mode: 0o600 });
  const entry: StdinTempEntry = { fd: openSync(path, "r"), path, size: buf.length };
  activeStdinTemps.add(entry);
  return entry;
}

export function buildSshArguments(
  options: SshClientOptions,
  redirectStdin = false,
): string[] {
  if (!options.target || options.target.startsWith("-") || /[\s\0\r\n]/.test(options.target)) {
    throw new Error(`Invalid SSH target: ${JSON.stringify(options.target)}`);
  }
  const connectTimeout = options.connectTimeoutSeconds ?? 10;
  if (!Number.isInteger(connectTimeout) || connectTimeout < 1 || connectTimeout > 600) {
    throw new Error("SSH connect timeout must be an integer from 1 to 600 seconds");
  }
  const port = parseSshPort(options.port);
  const args: string[] = [];
  if (options.configFile) args.push("-F", options.configFile);
  if (port !== undefined) args.push("-p", String(port));
  if (options.knownHostsFile) {
    args.push("-o", `UserKnownHostsFile=${options.knownHostsFile}`);
  }
  if (options.multiplex === true) {
    if (!options.controlPath) {
      throw new Error("OpenSSH multiplexing requires a control path");
    }
    args.push(
      "-o",
      "ControlMaster=no",
      "-o",
      "ControlPersist=no",
      "-S",
      options.controlPath,
    );
  } else if (options.multiplex === false) {
    args.push("-o", "ControlMaster=no", "-o", "ControlPath=none");
  }
  args.push(
    "-o",
    options.sshpassPassword ? "BatchMode=no" : "BatchMode=yes",
    "-o",
    `ConnectTimeout=${connectTimeout}`,
    "-T",
  );
  if (redirectStdin) args.push("-n");
  args.push(options.target);
  return args;
}

export function buildSshControlMasterArguments(options: SshClientOptions): string[] {
  if (options.multiplex !== true || !options.controlPath) {
    throw new Error("OpenSSH ControlMaster requires a managed control path");
  }
  const base = buildSshArguments({ ...options, multiplex: undefined }, true);
  const target = base.pop()!;
  base.push(
    "-o",
    "ControlPersist=no",
    "-S",
    options.controlPath,
    "-o",
    "ServerAliveInterval=10",
    "-o",
    "ServerAliveCountMax=3",
    "-M",
    "-N",
    target,
  );
  return base;
}

export class OpenSshClient implements SshRemoteClient {
  readonly options: Readonly<SshClientOptions>;
  readonly transport = "openssh" as const;
  readonly reusesConnection: boolean;

  private readonly spawnFn: SpawnFunction;
  private readonly children = new Set<ChildProcess>();
  private readonly disconnectListeners = new Set<SshDisconnectListener>();
  private readonly controlDirectory?: string;
  private controlMaster?: ChildProcess;
  private controlMasterPromise?: Promise<void>;
  private controlMasterReady = false;
  private disposed = false;

  constructor(options: SshClientOptions, spawnFn: SpawnFunction = spawn) {
    let controlDirectory: string | undefined;
    let controlPath = options.controlPath;
    if (options.multiplex === true && !controlPath) {
      controlDirectory = mkdtempSync(join(tmpdir(), "ssh-mcp-mux-"));
      controlPath = join(controlDirectory, "ctrl.sock");
    }
    this.options = { ...options, controlPath };
    this.reusesConnection = options.multiplex === true;
    this.controlDirectory = controlDirectory;
    this.spawnFn = spawnFn;
  }

  isConnected(): boolean {
    if (this.disposed) return false;
    return this.reusesConnection ? this.controlMasterReady : true;
  }

  async connect(): Promise<void> {
    if (this.options.multiplex === true) {
      await this.ensureControlMaster();
    }
  }

  onDisconnect(listener: SshDisconnectListener): () => void {
    this.disconnectListeners.add(listener);
    return () => this.disconnectListeners.delete(listener);
  }

  private notifyDisconnect(error: Error): void {
    for (const listener of [...this.disconnectListeners]) {
      try {
        listener(error);
      } catch {}
    }
  }

  private ensureControlMaster(): Promise<void> {
    if (this.options.multiplex !== true) return Promise.resolve();
    if (this.controlMasterReady && this.controlMaster) return Promise.resolve();
    if (this.controlMasterPromise) return this.controlMasterPromise;
    if (this.disposed) return Promise.reject(new Error("SSH client is closed"));

    const pending = this.startControlMaster();
    const tracked = pending.finally(() => {
      if (this.controlMasterPromise === tracked) this.controlMasterPromise = undefined;
    });
    void tracked.catch(() => {});
    this.controlMasterPromise = tracked;
    return tracked;
  }

  private startControlMaster(): Promise<void> {
    const sshProgram = this.options.executable ?? (process.platform === "win32" ? "ssh.exe" : "ssh");
    const sshpassMode = Boolean(this.options.sshpassPassword);
    const executable = sshpassMode ? "sshpass" : sshProgram;
    const args = [
      ...(sshpassMode ? ["-e", sshProgram, "-o", "NumberOfPasswordPrompts=1"] : []),
      ...buildSshControlMasterArguments(this.options),
    ];
    const env = sshpassMode
      ? { ...process.env, SSHPASS: this.options.sshpassPassword }
      : process.env;
    const controlPath = this.options.controlPath!;

    return new Promise<void>((resolvePromise, reject) => {
      const stderr: Buffer[] = [];
      let stderrBytes = 0;
      let child: ChildProcess | undefined;
      let watcher: FSWatcher | undefined;
      let pollTimer: ReturnType<typeof setInterval> | undefined;
      let setupTimeout: ReturnType<typeof setTimeout> | undefined;
      let setupSettled = false;
      let ready = false;

      const detail = () => Buffer.concat(stderr).toString("utf8").trim();
      const cleanupSetup = () => {
        if (setupTimeout) clearTimeout(setupTimeout);
        if (pollTimer) clearInterval(pollTimer);
        setupTimeout = undefined;
        pollTimer = undefined;
        try {
          watcher?.close();
        } catch {}
        watcher = undefined;
      };
      const rejectSetup = (error: Error) => {
        if (setupSettled) return;
        setupSettled = true;
        cleanupSetup();
        if (child && this.controlMaster === child) {
          this.controlMaster = undefined;
          this.controlMasterReady = false;
        }
        reject(error);
      };
      const resolveSetup = () => {
        if (setupSettled || !child) return;
        setupSettled = true;
        ready = true;
        this.controlMasterReady = true;
        cleanupSetup();
        resolvePromise();
      };

      const checkSocket = () => {
        if (existsSync(controlPath)) resolveSetup();
      };

      try {
        watcher = watch(dirname(controlPath), checkSocket);
        watcher.once("error", () => {});
        pollTimer = setInterval(checkSocket, 50);
        pollTimer.unref?.();
        child = this.spawnFn(executable, args, {
          env,
          stdio: ["ignore", "ignore", "pipe"],
          windowsHide: true,
        });
        this.controlMaster = child;
        this.controlMasterReady = false;
      } catch (error) {
        rejectSetup(error instanceof Error ? error : new Error(String(error)));
        return;
      }

      child.stderr?.on("data", (chunk: Buffer | string) => {
        if (stderrBytes >= 4_000) return;
        const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const retained = data.subarray(0, 4_000 - stderrBytes);
        if (retained.length > 0) stderr.push(retained);
        stderrBytes += retained.length;
      });
      child.once("error", (error) => {
        if (!ready) rejectSetup(error);
        else if (!this.disposed) this.notifyDisconnect(error);
      });
      child.once("close", (code, signal) => {
        if (this.controlMaster === child) {
          this.controlMaster = undefined;
          this.controlMasterReady = false;
        }
        const suffix = detail();
        const err = new Error(
          `OpenSSH ControlMaster exited (${code ?? signal ?? "unknown"})${suffix ? `: ${suffix}` : ""}`,
        );
        if (!ready) rejectSetup(err);
        else if (!this.disposed) this.notifyDisconnect(err);
      });

      const timeoutMs = Math.max(10_000, ((this.options.connectTimeoutSeconds ?? 10) + 5) * 1_000);
      setupTimeout = setTimeout(() => {
        try {
          child?.kill("SIGKILL");
        } catch {}
        rejectSetup(new Error(`OpenSSH ControlMaster setup timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      setupTimeout.unref?.();
      checkSocket();
    });
  }

  async run(command: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    if (this.disposed) throw new Error("SSH client is closed");
    if (options.signal?.aborted) throw new Error("aborted");
    if (
      options.timeoutSeconds !== undefined
      && (!Number.isFinite(options.timeoutSeconds) || options.timeoutSeconds <= 0)
    ) {
      throw new Error("SSH timeout must be a positive number of seconds");
    }

    if (this.options.multiplex === true) {
      await this.ensureControlMaster();
    }

    const sshProgram = this.options.executable ?? (process.platform === "win32" ? "ssh.exe" : "ssh");
    const winSsh = isWindowsSshExecutable(sshProgram);
    const hasInput = options.input !== undefined;
    const redirectStdin = winSsh && !hasInput;
    const useSshpass = Boolean(this.options.sshpassPassword) && this.options.multiplex !== true;
    const executable = useSshpass ? "sshpass" : sshProgram;
    const sshArgs = buildSshArguments(
      useSshpass ? this.options : { ...this.options, sshpassPassword: undefined },
      redirectStdin,
    );
    const args = [
      ...(useSshpass ? ["-e", sshProgram, "-o", "NumberOfPasswordPrompts=1"] : []),
      ...sshArgs,
      command,
    ];
    const env = useSshpass
      ? { ...process.env, SSHPASS: this.options.sshpassPassword }
      : process.env;

    let stdinTemp: StdinTempEntry | undefined;
    if (winSsh && hasInput) {
      stdinTemp = createStdinTempFile(options.input!);
    }

    const completionFilter = options.completion
      ? new SshCompletionFrameFilter(options.completion)
      : undefined;
    const maxOutputBytes = options.maxOutputBytes;

    return new Promise<SshRunResult>((resolvePromise, reject) => {
      let child: ChildProcess;
      try {
        child = this.spawnFn(executable, args, {
          env,
          stdio: [
            stdinTemp ? stdinTemp.fd : redirectStdin ? "ignore" : "pipe",
            "pipe",
            "pipe",
          ],
          windowsHide: true,
        });
      } catch (error) {
        if (stdinTemp) {
          disposeStdinTemp(stdinTemp);
          stdinTemp = undefined;
        }
        reject(error instanceof Error ? error : new Error(String(error)));
        return;
      }

      this.children.add(child);
      options.onDispatched?.();
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let stdoutTruncated = false;
      let stderrTruncated = false;
      let settled = false;
      let timedOut = false;
      let completionMatched = false;
      let completionExitCode: number | null = null;
      let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
      let killHandle: ReturnType<typeof setTimeout> | undefined;
      let completionHandle: ReturnType<typeof setTimeout> | undefined;

      const emitStdout = (data: Buffer) => {
        if (data.length === 0) return;
        if (options.captureOutput !== false) {
          if (maxOutputBytes !== undefined) {
            const rem = maxOutputBytes - stdoutBytes;
            if (rem > 0) {
              const slice = data.length > rem ? data.subarray(0, rem) : data;
              stdout.push(slice);
              stdoutBytes += slice.length;
              if (data.length > rem) stdoutTruncated = true;
            } else {
              stdoutTruncated = true;
            }
          } else {
            stdout.push(data);
            stdoutBytes += data.length;
          }
        }
        options.onStdout?.(data);
      };

      const emitStderr = (data: Buffer) => {
        if (data.length === 0) return;
        if (options.captureOutput !== false) {
          if (maxOutputBytes !== undefined) {
            const rem = maxOutputBytes - stderrBytes;
            if (rem > 0) {
              const slice = data.length > rem ? data.subarray(0, rem) : data;
              stderr.push(slice);
              stderrBytes += slice.length;
              if (data.length > rem) stderrTruncated = true;
            } else {
              stderrTruncated = true;
            }
          } else {
            stderr.push(data);
            stderrBytes += data.length;
          }
        }
        options.onStderr?.(data);
      };

      const cleanup = () => {
        if (timeoutHandle) clearTimeout(timeoutHandle);
        if (killHandle) clearTimeout(killHandle);
        if (completionHandle) clearTimeout(completionHandle);
        options.signal?.removeEventListener("abort", onAbort);
        this.children.delete(child);
        if (stdinTemp) {
          disposeStdinTemp(stdinTemp);
          stdinTemp = undefined;
        }
      };

      const terminateChild = () => {
        try {
          child.kill("SIGTERM");
        } catch {}
        killHandle = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {}
        }, 1_000);
        killHandle.unref?.();
      };

      const onAbort = () => terminateChild();

      const finishResolve = (code: number | null) => {
        if (settled) return;
        if (completionFilter) emitStderr(completionFilter.flush());
        settled = true;
        cleanup();
        if (options.signal?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        if (timedOut) {
          reject(new Error(`timeout:${options.timeoutSeconds}`));
          return;
        }
        const stderrText = Buffer.concat(stderr).toString("utf8");
        if (code === 255) {
          // `client_loop` only executes after the SSH session was already established.
          if (/client_loop: send disconnect/i.test(stderrText)) {
            reject(
              new InFlightTransportError(
                `OpenSSH connection dropped in flight: ${stderrText.trim().slice(0, 400)}`,
              ),
            );
            return;
          }
          if (
            /connection closed by unknown port 65535|kex_exchange_identification|banner exchange|ssh: connect to host .*|ssh: could not resolve hostname/i.test(
              stderrText,
            )
            || (stdoutBytes === 0
              && /connection refused|no route to host|operation timed out|connection timed out/i.test(
                stderrText,
              ))
          ) {
            reject(
              new Error(
                `SSH connection failed before session started: ${stderrText.trim().slice(0, 400)}`,
              ),
            );
            return;
          }
          if (/broken pipe|connection.*closed/i.test(stderrText)) {
            reject(
              new InFlightTransportError(
                `OpenSSH connection dropped in flight: ${stderrText.trim().slice(0, 400)}`,
              ),
            );
            return;
          }
        }
        resolvePromise({
          stdout: Buffer.concat(stdout),
          stderr: Buffer.concat(stderr),
          exitCode: code,
          stdoutTruncated,
          stderrTruncated,
        });
      };

      const finishReject = (err: Error) => {
        if (settled) return;
        if (completionFilter) emitStderr(completionFilter.flush(true));
        settled = true;
        cleanup();
        reject(err);
      };

      if (options.timeoutSeconds !== undefined) {
        timeoutHandle = setTimeout(() => {
          timedOut = true;
          terminateChild();
        }, options.timeoutSeconds * 1_000);
        timeoutHandle.unref?.();
      }
      options.signal?.addEventListener("abort", onAbort, { once: true });

      child.stdout?.on("data", (chunk: Buffer | string) => {
        emitStdout(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      });
      child.stderr?.on("data", (chunk: Buffer | string) => {
        const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (!completionFilter) {
          emitStderr(data);
          return;
        }
        const filtered = completionFilter.push(data);
        emitStderr(filtered.data);
        if (filtered.completion && !completionMatched && options.completion) {
          completionMatched = true;
          completionExitCode = filtered.completion.exitCode;
          completionHandle = setTimeout(() => {
            if (settled || options.signal?.aborted || timedOut) return;
            terminateChild();
            finishResolve(completionExitCode);
          }, options.completion.graceMs);
          completionHandle.unref?.();
        }
      });

      child.once("error", finishReject);
      child.once("close", (code) => {
        finishResolve(completionMatched ? completionExitCode ?? code : code);
      });

      if (!stdinTemp && !redirectStdin) {
        child.stdin?.on("error", () => {});
        if (hasInput) {
          child.stdin?.end(options.input);
        } else {
          child.stdin?.end();
        }
      }
    });
  }

  async runChecked(command: string, options?: SshRunOptions): Promise<SshRunResult> {
    const result = await this.run(command, options);
    if (result.exitCode === 0) return result;
    const detail = boundedErrorText(result.stderr);
    throw new Error(
      `SSH command failed (${result.exitCode ?? "signal"})${detail ? `: ${detail}` : ""}`,
    );
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    this.disconnectListeners.clear();
    for (const child of this.children) {
      try {
        child.kill("SIGTERM");
      } catch {}
    }
    this.children.clear();

    if (this.controlMaster) {
      const master = this.controlMaster;
      this.controlMaster = undefined;
      this.controlMasterReady = false;
      try {
        master.kill("SIGTERM");
      } catch {}
      await new Promise<void>((resolvePromise) => {
        const t = setTimeout(() => {
          try {
            master.kill("SIGKILL");
          } catch {}
          resolvePromise();
        }, 1_000);
        t.unref?.();
        master.once("close", () => {
          clearTimeout(t);
          resolvePromise();
        });
      });
    }

    if (this.controlDirectory) {
      try {
        rmSync(this.controlDirectory, { recursive: true, force: true });
      } catch {}
    }
  }
}
