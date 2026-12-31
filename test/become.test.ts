import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { PolicyStore } from "../src/config/hosts-policy.js";
import { classifyError } from "../src/errors.js";
import { createSshMcpServer } from "../src/server.js";
import {
  BecomeAuthError,
  createVerifiedBecomeClient,
  PYTHON_SU_BRIDGE,
} from "../src/transport/become-client.js";
import { ConnectionPool } from "../src/transport/pool.js";
import type { SshClientOptions, SshRemoteClient, SshRunOptions, SshRunResult } from "../src/transport/types.js";

const GIT_SH = "C:\\Program Files\\Git\\bin\\sh.exe";
const HAS_POSIX_SH = process.platform !== "win32" || existsSync(GIT_SH);

function detectLocalPython(): string | undefined {
  for (const bin of ["python3", "python"]) {
    const res = spawnSync(bin, ["-c", "import ast; print('ok')"], {
      encoding: "utf8",
      windowsHide: true,
    });
    if (res.status === 0 && res.stdout?.trim() === "ok") return bin;
  }
  return undefined;
}

const LOCAL_PYTHON = detectLocalPython();

function toPosixPath(winOrPosix: string): string {
  if (process.platform !== "win32") return winOrPosix;
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(winOrPosix);
  if (!m) return winOrPosix.replace(/\\/g, "/");
  return `/${m[1]!.toLowerCase()}/${m[2]!.replace(/\\/g, "/")}`;
}

function runLocalPosixSh(
  command: string,
  stdinPayload: Buffer,
  options: SshRunOptions,
  fakeHome?: string,
): Promise<SshRunResult> {
  const shBin = process.platform === "win32" ? GIT_SH : "/bin/sh";
  return new Promise((resolvePromise, reject) => {
    const child = spawn(shBin, ["-c", command], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: {
        ...process.env,
        ...(fakeHome ? { HOME: fakeHome } : {}),
      },
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on("data", (d: Buffer) => {
      stdout.push(d);
      options.onStdout?.(d);
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr.push(d);
      options.onStderr?.(d);
    });
    child.on("error", reject);
    child.on("close", (code) => {
      resolvePromise({
        stdout: Buffer.concat(stdout),
        stderr: Buffer.concat(stderr),
        exitCode: code,
      });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(stdinPayload);
  });
}

const tempDirs: string[] = [];
function makeTmpDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-become-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

/**
 * Parse `<pwLen>\n<cmdLen>\n<pwBytes><cmdBytes><restStdin>` produced by BecomeSshClient (`su` mode).
 */
function parseSuFrame(raw: Buffer): { password: string; command: string; payload: Buffer } {
  const nl1 = raw.indexOf(0x0a);
  const nl2 = raw.indexOf(0x0a, nl1 + 1);
  expect(nl1).toBeGreaterThan(0);
  expect(nl2).toBeGreaterThan(nl1);
  const pwLen = Number(raw.subarray(0, nl1).toString("ascii"));
  const cmdLen = Number(raw.subarray(nl1 + 1, nl2).toString("ascii"));
  const pwStart = nl2 + 1;
  const cmdStart = pwStart + pwLen;
  const payloadStart = cmdStart + cmdLen;
  return {
    password: raw.subarray(pwStart, cmdStart).toString("utf8"),
    command: raw.subarray(cmdStart, payloadStart).toString("utf8"),
    payload: raw.subarray(payloadStart),
  };
}

class MockUnixBecomeTransport implements SshRemoteClient {
  readonly options: Readonly<SshClientOptions>;
  readonly transport = "ssh2" as const;
  readonly reusesConnection = true;
  connected = false;
  disposed = false;

  expectedRootPw = "SuperSecretRootPw!2026";
  expectedSudoPw = "AidjSudoPw!2026";
  sudoNoPasswd = false;
  sudoPrePromptWarning = "";
  sudoFailureText = "Sorry, try again.\n";
  sshTransportFail255Text = "";
  hasPython3 = true;
  hasSu = true;
  hasSudo = true;
  isWindows = false;
  useRealPosixSh = false;
  fakeRootHome = "/root";
  sftpCalls = 0;
  wireCommands: string[] = [];

  constructor(options: SshClientOptions = { target: "aidj@10.0.0.9" }) {
    this.options = options;
  }

  isConnected(): boolean {
    return this.connected && !this.disposed;
  }

  async connect(): Promise<void> {
    this.connected = true;
  }

  async withSftp(): Promise<never> {
    this.sftpCalls++;
    throw new Error("Unprivileged SFTP should never be invoked when become is active");
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    this.connected = false;
  }

  async run(command: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    this.wireCommands.push(command);

    if (this.sshTransportFail255Text) {
      return {
        stdout: Buffer.alloc(0),
        stderr: Buffer.from(this.sshTransportFail255Text, "utf8"),
        exitCode: 255,
      };
    }

    // 1. Pre-flight binary check on unprivileged channel
    if (command.includes('printf "unix:"')) {
      if (this.isWindows) {
        return { stdout: Buffer.alloc(0), stderr: Buffer.from("not sh"), exitCode: 1 };
      }
      const out =
        `Welcome banner\nunix:su=${this.hasSu ? 1 : 0},py3=${this.hasPython3 ? 1 : 0},sudo=${this.hasSudo ? 1 : 0}`;
      return { stdout: Buffer.from(out), stderr: Buffer.alloc(0), exitCode: 0 };
    }

    // 2. Python `su` bridge simulation
    if (command.startsWith("exec python3 -u -c ")) {
      const inputBuf = Buffer.isBuffer(options.input)
        ? options.input
        : Buffer.from(options.input ?? "", "utf8");
      const frame = parseSuFrame(inputBuf);
      if (frame.password !== this.expectedRootPw) {
        return {
          stdout: Buffer.alloc(0),
          stderr: Buffer.from(
            `__SSH_MCP_BECOME_FAILED__:Password: ${frame.password} su: Authentication failure\n`,
          ),
          exitCode: 1,
        };
      }
      return this.executeElevatedShellCommand(frame.command, frame.payload, options);
    }

    // 3. Passwordless `sudo -n` probe or invocation
    const ackMatch = /(__SSH_MCP_SUDO_ACK_[a-f0-9]+__)/.exec(command);
    if (command.startsWith("exec sudo -n ")) {
      if (!this.sudoNoPasswd) {
        return {
          stdout: Buffer.alloc(0),
          stderr: Buffer.from(this.sudoFailureText, "utf8"),
          exitCode: 1,
        };
      }
      const payload = Buffer.isBuffer(options.input)
        ? options.input
        : Buffer.from(options.input ?? "", "utf8");
      const innerRes = await this.executeElevatedShellCommand(command, payload, options);
      if (!ackMatch) return innerRes;
      const ackBuf = Buffer.from(ackMatch[1]!, "utf8");
      options.onStderr?.(ackBuf);
      return {
        ...innerRes,
        stderr: options.captureOutput === false ? Buffer.alloc(0) : Buffer.concat([ackBuf, innerRes.stderr]),
      };
    }

    // 4. Password-authenticated `sudo -k -S -p ''` invocation (inside outer `exec sh -c '...'`)
    if (command.includes("sudo -k -S -p ") && ackMatch) {
      const ackBuf = Buffer.from(ackMatch[1]!, "utf8");
      const rawIn = Buffer.isBuffer(options.input)
        ? options.input
        : Buffer.from(options.input ?? "", "utf8");
      const nl = rawIn.indexOf(0x0a);
      const suppliedPw = nl >= 0 ? rawIn.subarray(0, nl).toString("utf8") : "";
      const restPayload = nl >= 0 ? rawIn.subarray(nl + 1) : Buffer.alloc(0);

      const preWarnBuf = this.sudoPrePromptWarning
        ? Buffer.from(this.sudoPrePromptWarning, "utf8")
        : Buffer.alloc(0);
      if (preWarnBuf.length > 0) options.onStderr?.(preWarnBuf);

      if (this.sudoNoPasswd) {
        // Mid-session NOPASSWD guard consumed password line via `IFS= read -r _`
        options.onStderr?.(ackBuf.subarray(0, 7));
        options.onStderr?.(ackBuf.subarray(7));
        const innerRes = await this.executeElevatedShellCommand(command, restPayload, options);
        return {
          ...innerRes,
          stderr: Buffer.concat([preWarnBuf, ackBuf, innerRes.stderr]),
        };
      }

      if (suppliedPw !== this.expectedSudoPw) {
        const failMsg = Buffer.from(this.sudoFailureText, "utf8");
        options.onStderr?.(failMsg);
        return {
          stdout: Buffer.alloc(0),
          stderr: Buffer.concat([preWarnBuf, failMsg]),
          exitCode: 1,
        };
      }

      // Split ack marker across two chunks to test streaming sliding-window stripper
      options.onStderr?.(ackBuf.subarray(0, 9));
      options.onStderr?.(ackBuf.subarray(9));
      const innerRes = await this.executeElevatedShellCommand(command, restPayload, options);
      return {
        ...innerRes,
        stderr:
          options.captureOutput === false
            ? Buffer.alloc(0)
            : Buffer.concat([preWarnBuf, ackBuf, innerRes.stderr]),
      };
    }

    return { stdout: Buffer.alloc(0), stderr: Buffer.from(`Unhandled command: ${command}`), exitCode: 127 };
  }

  async runChecked(command: string, options?: SshRunOptions): Promise<SshRunResult> {
    const res = await this.run(command, options);
    if (res.exitCode === 0) return res;
    throw new Error(`SSH command failed (${res.exitCode}): ${res.stderr.toString("utf8")}`);
  }

  private async executeElevatedShellCommand(
    cmd: string,
    stdinPayload: Buffer,
    options: SshRunOptions,
  ): Promise<SshRunResult> {
    if (cmd === "id -un" || cmd.includes("'id -un'")) {
      return { stdout: Buffer.from("root\n"), stderr: Buffer.alloc(0), exitCode: 0 };
    }
    if (cmd.includes("echo-stdin-binary")) {
      const stderrMsg = Buffer.from("clean-stderr\n");
      options.onStdout?.(stdinPayload);
      options.onStderr?.(stderrMsg);
      return { stdout: stdinPayload, stderr: stderrMsg, exitCode: 0 };
    }
    if (cmd.includes("normal-exit-1-authlog")) {
      const authLogStderr = Buffer.from("sudo: a password is required\n");
      options.onStderr?.(authLogStderr);
      return { stdout: Buffer.from("no match\n"), stderr: authLogStderr, exitCode: 1 };
    }
    if (this.useRealPosixSh && HAS_POSIX_SH) {
      return runLocalPosixSh(cmd, stdinPayload, options, this.fakeRootHome);
    }
    return { stdout: Buffer.from("ok\n"), stderr: Buffer.alloc(0), exitCode: 0 };
  }
}

describe("PolicyStore become configuration and secret redaction", () => {
  it("resolves become policy, redacts becomePassword from all sources, and validates inputs", () => {
    const store = new PolicyStore({
      config: {
        hosts: {
          "aidj@8.163.115.240:17790": {
            become: "su",
          },
          "ops-box": {
            become: "sudo",
            becomeUser: "deploy",
            becomePassword: "env:OPS_BECOME_PW",
          },
        },
      },
      secrets: {
        hosts: {
          "aidj@8.163.115.240:17790": {
            password: "AidjLoginSecret123",
            becomePassword: "RootBecomeSecret456",
          },
        },
      },
      env: {
        OPS_BECOME_PW: "EnvSudoSecret789",
        SSH_REMOTE_MCP_BECOME_PASSWORD_FALLBACK_HOST: "FallbackBecomeSecret999",
      },
    });

    const p1 = store.getHostPolicy({
      alias: "aidj@8.163.115.240:17790",
      username: "aidj",
      host: "8.163.115.240",
      port: 17790,
    });
    expect(p1.become).toBe("su");
    expect(p1.becomeUser).toBe("root");

    const c1 = store.getCredentials({
      alias: "aidj@8.163.115.240:17790",
      username: "aidj",
      host: "8.163.115.240",
      port: 17790,
    });
    expect(c1.password).toBe("AidjLoginSecret123");
    expect(c1.becomePassword).toBe("RootBecomeSecret456");

    const cFallback = store.getCredentials({
      alias: "fallback-host",
      username: "user",
      host: "10.0.0.5",
      port: 22,
    });
    expect(cFallback.becomePassword).toBe("FallbackBecomeSecret999");

    const leaked =
      "err: AidjLoginSecret123 / RootBecomeSecret456 / EnvSudoSecret789 / FallbackBecomeSecret999";
    expect(store.redact(leaked)).toBe(
      "err: [REDACTED] / [REDACTED] / [REDACTED] / [REDACTED]",
    );

    const listed = store.listConfiguredHosts();
    const aidjListed = listed.find((h) => h.name === "aidj@8.163.115.240:17790");
    expect(aidjListed).toMatchObject({
      become: "su",
      becomeUser: "root",
      hasPassword: true,
      hasBecomePassword: true,
    });
  });

  it("rejects invalid become/non-string config values with VALIDATION_ERROR and scrubs JSON.parse excerpts", () => {
    const badUserStore = new PolicyStore({
      config: {
        hosts: {
          bad: {
            become: "su",
            becomeUser: "root;id",
          },
          nonStringUser: {
            become: "su",
            becomeUser: 123 as unknown as string,
          },
        },
      },
      secrets: {
        hosts: {
          nonStringPw: {
            becomePassword: 99999 as unknown as string,
          },
        },
      },
    });

    for (const alias of ["bad", "nonStringUser"]) {
      let caught: unknown;
      try {
        badUserStore.getHostPolicy({ alias, username: "u", host: alias, port: 22 });
      } catch (err) {
        caught = err;
      }
      expect(classifyError(caught)).toBe("VALIDATION_ERROR");
    }

    let pwTypeErr: unknown;
    try {
      badUserStore.getCredentials({ alias: "nonStringPw", username: "u", host: "h", port: 22 });
    } catch (err) {
      pwTypeErr = err;
    }
    expect(classifyError(pwTypeErr)).toBe("VALIDATION_ERROR");

    // V8 JSON.parse syntax error near a secret must NEVER leak the secret substring
    const dir = makeTmpDir();
    const brokenSecrets = join(dir, "secrets.json");
    writeFileSync(
      brokenSecrets,
      `{"hosts":{"prod":{"becomePassword": 'UltraSensitiveRootSecret98765'}}}`,
      { encoding: "utf8", mode: 0o600 },
    );
    let syntaxErr: unknown;
    try {
      new PolicyStore({ secretsPath: brokenSecrets });
    } catch (err) {
      syntaxErr = err;
    }
    expect(syntaxErr).toBeInstanceOf(Error);
    expect((syntaxErr as Error).message).not.toContain("UltraSensitiveRootSecret98765");
    expect((syntaxErr as Error).message).not.toContain("UltraSens");
    expect(classifyError(syntaxErr)).toBe("AUTH_OR_HOSTKEY_ERROR");
  });
});

describe("BecomeSshClient su and sudo transport behavior", () => {
  it.skipIf(!LOCAL_PYTHON)("compiles PYTHON_SU_BRIDGE cleanly under Python 3 AST parser and verifies single-digit FD + SIGPIPE guards", () => {
    expect(PYTHON_SU_BRIDGE).toContain("exec 0<&3 1>&4 2>&5 3<&- 4>&- 5>&-");
    expect(PYTHON_SU_BRIDGE).toContain("SIGPIPE");
    expect(PYTHON_SU_BRIDGE).toContain("termios.ECHO");
    expect(PYTHON_SU_BRIDGE).toContain("select.poll()");
    expect(PYTHON_SU_BRIDGE).toContain("os.WNOHANG");

    const check = spawnSync(
      LOCAL_PYTHON!,
      ["-c", "import ast, sys; ast.parse(sys.stdin.read()); print('AST_VALID')"],
      {
        input: PYTHON_SU_BRIDGE,
        encoding: "utf8",
        windowsHide: true,
      },
    );
    expect(check.status).toBe(0);
    expect(check.stdout.trim()).toBe("AST_VALID");
  });

  it("keeps password & command out of wire argv and preserves arbitrary binary stdin/stdout/stderr", async () => {
    const raw = new MockUnixBecomeTransport();
    await raw.connect();

    const elevated = await createVerifiedBecomeClient(raw, {
      mode: "su",
      user: "root",
      becomePassword: raw.expectedRootPw,
      loginPassword: "AidjLoginPassword",
      targetLabel: "aidj@10.0.0.9",
    });

    expect(elevated.withSftp).toBeUndefined();

    const binaryPayload = Buffer.from([0x00, 0x03, 0x04, 0x0d, 0x0a, 0xff, 0xfe, 0x41, 0x42]);
    const res = await elevated.run("echo-stdin-binary", { input: binaryPayload });

    expect(res.exitCode).toBe(0);
    expect(res.stdout.equals(binaryPayload)).toBe(true);
    expect(res.stderr.toString("utf8")).toBe("clean-stderr\n");

    for (const cmd of raw.wireCommands) {
      expect(cmd).not.toContain(raw.expectedRootPw);
      expect(cmd).not.toContain("echo-stdin-binary");
    }

    const exit1 = await elevated.run("normal-exit-1-authlog");
    expect(exit1.exitCode).toBe(1);
    expect(exit1.stdout.toString("utf8")).toBe("no match\n");
  });

  it("never falls back to SSH loginPassword for become=su, surfaces SSH exit-255 auth errors, and rejects non-Unix/missing python3", async () => {
    const raw = new MockUnixBecomeTransport();
    await raw.connect();

    const cmdsBefore = raw.wireCommands.length;
    await expect(
      createVerifiedBecomeClient(raw, {
        mode: "su",
        user: "root",
        loginPassword: "AidjLoginPasswordOnly",
        targetLabel: "aidj@10.0.0.9",
      }),
    ).rejects.toThrow(BecomeAuthError);
    expect(raw.wireCommands.length).toBe(cmdsBefore);

    // Wrong su password -> BecomeAuthError -> AUTH_OR_HOSTKEY_ERROR even if PAM text contains internal/conflict keywords
    let wrongErr: unknown;
    try {
      await createVerifiedBecomeClient(raw, {
        mode: "su",
        user: "root",
        becomePassword: "WrongRootPassword",
        targetLabel: "aidj@10.0.0.9",
      });
    } catch (err) {
      wrongErr = err;
    }
    expect(wrongErr).toBeInstanceOf(BecomeAuthError);
    expect(classifyError(wrongErr)).toBe("AUTH_OR_HOSTKEY_ERROR");

    // Non-multiplexed OpenSSH exit 255 Permission denied must NOT be masked as non-Unix VALIDATION_ERROR
    const sshFail = new MockUnixBecomeTransport();
    sshFail.sshTransportFail255Text = "aidj@10.0.0.9: Permission denied (publickey).";
    await sshFail.connect();
    let sshAuthErr: unknown;
    try {
      await createVerifiedBecomeClient(sshFail, {
        mode: "su",
        user: "root",
        becomePassword: sshFail.expectedRootPw,
        targetLabel: "aidj@10.0.0.9",
      });
    } catch (err) {
      sshAuthErr = err;
    }
    expect(classifyError(sshAuthErr)).toBe("AUTH_OR_HOSTKEY_ERROR");

    // Missing python3 -> REMOTE_ERROR
    const noPy = new MockUnixBecomeTransport();
    noPy.hasPython3 = false;
    await noPy.connect();
    let noPyErr: unknown;
    try {
      await createVerifiedBecomeClient(noPy, {
        mode: "su",
        user: "root",
        becomePassword: noPy.expectedRootPw,
        targetLabel: "aidj@10.0.0.9",
      });
    } catch (err) {
      noPyErr = err;
    }
    expect(classifyError(noPyErr)).toBe("REMOTE_ERROR");

    // Windows target -> VALIDATION_ERROR
    const winRaw = new MockUnixBecomeTransport();
    winRaw.isWindows = true;
    await winRaw.connect();
    let winErr: unknown;
    try {
      await createVerifiedBecomeClient(winRaw, {
        mode: "su",
        user: "root",
        becomePassword: winRaw.expectedRootPw,
        targetLabel: "win@10.0.0.9",
      });
    } catch (err) {
      winErr = err;
    }
    expect(classifyError(winErr)).toBe("VALIDATION_ERROR");
  });

  it("uses sudo -n even when becomePassword is configured on NOPASSWD hosts, handles pre-prompt warnings, and catches localized sudo failures without auth.log false positives", async () => {
    // Finding #1 regression: NOPASSWD host WITH becomePassword configured must still use `sudo -n` (zero password on stdin!)
    const rawNoPass = new MockUnixBecomeTransport();
    rawNoPass.sudoNoPasswd = true;
    await rawNoPass.connect();

    const nopassClient = await createVerifiedBecomeClient(rawNoPass, {
      mode: "sudo",
      user: "root",
      becomePassword: "ConfiguredButUnusedOnNopasswdHost",
      loginPassword: "LoginPasswordNotNeededForNopasswd",
      targetLabel: "ops@10.0.0.10",
    });
    const r1 = await nopassClient.run("echo-stdin-binary", { input: Buffer.from("hello") });
    expect(r1.stdout.toString("utf8")).toBe("hello");
    expect(r1.stderr.toString("utf8")).toBe("clean-stderr\n");
    expect(rawNoPass.wireCommands.at(-1)).toContain("sudo -n");

    // Password-authenticated sudo with pre-prompt hostname warning + non-zero user command printing "sudo: a password is required"
    const rawPwSudo = new MockUnixBecomeTransport();
    rawPwSudo.sudoNoPasswd = false;
    rawPwSudo.sudoPrePromptWarning = "sudo: unable to resolve host web01: Name or service not known\n";
    await rawPwSudo.connect();

    const pwSudoClient = await createVerifiedBecomeClient(rawPwSudo, {
      mode: "sudo",
      user: "root",
      becomePassword: rawPwSudo.expectedSudoPw,
      targetLabel: "ops@10.0.0.11",
    });
    const streamedStderr: Buffer[] = [];
    const payload = Buffer.from([0x00, 0x04, 0x0a, 0x7a]);
    const r2 = await pwSudoClient.run("echo-stdin-binary", {
      input: payload,
      onStderr: (chunk) => streamedStderr.push(chunk),
    });
    expect(r2.stdout.equals(payload)).toBe(true);
    const expectedCombinedStderr =
      "sudo: unable to resolve host web01: Name or service not known\nclean-stderr\n";
    expect(r2.stderr.toString("utf8")).toBe(expectedCombinedStderr);
    expect(Buffer.concat(streamedStderr).toString("utf8")).toBe(expectedCombinedStderr);

    // Non-zero command outputting "sudo: a password is required" from /var/log/auth.log must NOT trigger BecomeAuthError
    const authLogGrep = await pwSudoClient.run("normal-exit-1-authlog");
    expect(authLogGrep.exitCode).toBe(1);
    expect(authLogGrep.stderr.toString("utf8")).toContain("sudo: a password is required");

    // captureOutput: false (used by UnixAdapter timeout/abort cleanup) must succeed via streaming stripper
    const noCapture = await pwSudoClient.run("id -un", { captureOutput: false });
    expect(noCapture.exitCode).toBe(0);
    expect(noCapture.stderr.length).toBe(0);

    // Localized Chinese sudo failure ("对不起，请重试。") without ackToken deterministically throws BecomeAuthError
    const rawZhFail = new MockUnixBecomeTransport();
    rawZhFail.sudoNoPasswd = false;
    rawZhFail.sudoFailureText = "对不起，请重试。\nsudo: 1 次错误密码尝试\n";
    await rawZhFail.connect();
    let zhErr: unknown;
    try {
      await createVerifiedBecomeClient(rawZhFail, {
        mode: "sudo",
        user: "root",
        becomePassword: "WrongSudoPassword",
        targetLabel: "ops@10.0.0.12",
      });
    } catch (err) {
      zhErr = err;
    }
    expect(zhErr).toBeInstanceOf(BecomeAuthError);
    expect(classifyError(zhErr)).toBe("AUTH_OR_HOSTKEY_ERROR");
  });
});

describe.skipIf(!HAS_POSIX_SH)("End-to-end MCP tools & hot-reload with become=su (real POSIX sh)", () => {
  it("runs ssh_connect, ssh_read, ssh_edit, ssh_upload, ssh_exec as root without SFTP warnings and hot-reloads secrets", async () => {
    const dir = makeTmpDir();
    const fakeRemoteRoot = join(dir, "remote-root");
    const fakeAppDir = join(fakeRemoteRoot, "app");
    mkdirSync(fakeAppDir, { recursive: true });
    const startupWinPath = join(fakeAppDir, "startup.json");
    writeFileSync(startupWinPath, '{"env":"prod"}\n', "utf8");

    const posixRootHome = toPosixPath(fakeRemoteRoot);
    const posixStartupPath = toPosixPath(startupWinPath);

    const hostsPath = join(dir, "hosts.json");
    const secretsPath = join(dir, "secrets.json");
    const auditPath = join(dir, "audit.jsonl");

    writeFileSync(
      hostsPath,
      JSON.stringify({
        auditLogPath: auditPath,
        hosts: {
          "aidj@10.0.0.9:17790": {
            become: "su",
          },
        },
      }),
      "utf8",
    );
    writeFileSync(
      secretsPath,
      JSON.stringify({
        hosts: {
          "aidj@10.0.0.9:17790": {
            password: "AidjLoginPw",
            becomePassword: "SuperSecretRootPw!2026",
          },
        },
      }),
      { encoding: "utf8", mode: 0o600 },
    );

    let currentExpectedRootPw = "SuperSecretRootPw!2026";
    const mockTransports: MockUnixBecomeTransport[] = [];
    const policyStore = new PolicyStore({ configPath: hostsPath, secretsPath });
    const pool = new ConnectionPool({
      policyStore,
      transportFactoryOptions: {
        createSsh2: (opts) => {
          const t = new MockUnixBecomeTransport(opts);
          t.useRealPosixSh = true;
          t.fakeRootHome = posixRootHome;
          t.expectedRootPw = currentExpectedRootPw;
          mockTransports.push(t);
          return t;
        },
      },
    });

    const ctx = createSshMcpServer({ pool });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new McpClient({ name: "become-test-client", version: "1.0.0" });
    await ctx.server.connect(serverTransport);
    await mcpClient.connect(clientTransport);

    try {
      const connRes = await mcpClient.callTool({
        name: "ssh_connect",
        arguments: { target: "aidj@10.0.0.9:17790" },
      });
      expect(connRes.isError).toBeFalsy();
      const connJson = JSON.parse((connRes.content as Array<{ text: string }>)[0]!.text);
      expect(connJson.home).toBe(posixRootHome);
      expect(connJson.become).toEqual({ mode: "su", user: "root" });
      expect(connJson.warnings).toEqual([]);

      const readRes = await mcpClient.callTool({
        name: "ssh_read",
        arguments: {
          target: "aidj@10.0.0.9:17790",
          path: posixStartupPath,
        },
      });
      expect(readRes.isError).toBeFalsy();
      const readText = (readRes.content as Array<{ text: string }>)[0]!.text;
      expect(readText).toContain('"env":"prod"');
      expect(mockTransports[0]!.sftpCalls).toBe(0);

      const shaMatch = /SHA256: ([a-f0-9]{64})/.exec(readText);
      expect(shaMatch).toBeTruthy();
      const editRes = await mcpClient.callTool({
        name: "ssh_edit",
        arguments: {
          target: "aidj@10.0.0.9:17790",
          path: posixStartupPath,
          expected_sha256: shaMatch![1],
          edits: [{ old_text: '"prod"', new_text: '"prod-hotfix"' }],
        },
      });
      expect(editRes.isError).toBeFalsy();
      expect(readFileSync(startupWinPath, "utf8")).toBe('{"env":"prod-hotfix"}\n');

      const localBin = join(dir, "payload.bin");
      const binBytes = Buffer.from([0x00, 0x03, 0x04, 0x0d, 0x0a, 0x89, 0x50, 0x4e, 0x47]);
      writeFileSync(localBin, binBytes);
      const remoteBinPosix = `${toPosixPath(fakeAppDir)}/payload.bin`;
      const upRes = await mcpClient.callTool({
        name: "ssh_upload",
        arguments: {
          target: "aidj@10.0.0.9:17790",
          local_path: localBin,
          remote_path: remoteBinPosix,
        },
      });
      expect(upRes.isError).toBeFalsy();
      const upJson = JSON.parse((upRes.content as Array<{ text: string }>)[0]!.text);
      expect(upJson.transport).toBe("pipe");
      expect(upJson.checksumVerified).toBe(true);
      expect(upJson.warnings).toEqual([]);
      expect(readFileSync(join(fakeAppDir, "payload.bin")).equals(binBytes)).toBe(true);

      // Hot-reload: rotate becomePassword in secrets.json and verify pool reconnects cleanly
      currentExpectedRootPw = "RotatedRootPassword!2027_Longer";
      writeFileSync(
        secretsPath,
        JSON.stringify({
          hosts: {
            "aidj@10.0.0.9:17790": {
              password: "AidjLoginPw",
              becomePassword: currentExpectedRootPw,
            },
          },
        }),
        { encoding: "utf8", mode: 0o600 },
      );
      const execRes = await mcpClient.callTool({
        name: "ssh_exec",
        arguments: {
          target: "aidj@10.0.0.9:17790",
          cwd: "~",
          command: "printf 'elevated-ok'",
        },
      });
      expect(execRes.isError).toBeFalsy();
      expect((execRes.content as Array<{ text: string }>)[0]!.text).toContain("elevated-ok");
      expect(mockTransports.length).toBe(2);

      mockTransports.at(-1)!.expectedRootPw = "ServerChangedRootPwUnexpectedly";
      const badRes = await mcpClient.callTool({
        name: "ssh_exec",
        arguments: {
          target: "aidj@10.0.0.9:17790",
          cwd: "~",
          command: "id",
        },
      });
      expect(badRes.isError).toBe(true);
      const badErrText = (badRes.content as Array<{ text: string }>)[0]!.text;
      expect(badErrText).toContain("[AUTH_OR_HOSTKEY_ERROR]");
      expect(badErrText).not.toContain("RotatedRootPassword!2027_Longer");

      await ctx.audit.flush();
      const auditContent = readFileSync(auditPath, "utf8");
      expect(auditContent).not.toContain("SuperSecretRootPw!2026");
      expect(auditContent).not.toContain("RotatedRootPassword!2027_Longer");
      expect(auditContent).not.toContain("AidjLoginPw");
      const auditLines = auditContent.trim().split("\n").map((l) => JSON.parse(l));
      expect(auditLines.filter((e) => e.ok).every((e) => !e.degraded)).toBe(true);
    } finally {
      await mcpClient.close();
      await ctx.dispose();
    }
  });
});
