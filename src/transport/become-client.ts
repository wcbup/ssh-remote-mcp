import { randomBytes } from "node:crypto";
import type { BecomeMode, EndpointIdentity } from "../config/hosts-policy.js";
import { shellQuote } from "../config/target.js";
import {
  InFlightTransportError,
  Ssh2CompatibilityError,
  Ssh2ConnectionError,
  type SshClientOptions,
  type SshDisconnectListener,
  type SshRemoteClient,
  type SshRunOptions,
  type SshRunResult,
  type TransportKind,
} from "./types.js";

const BECOME_AUTH_FAILED_PREFIX = "__SSH_MCP_BECOME_FAILED__:";

const SSH_TRANSPORT_AUTH_RE =
  /authentication (?:failed|failure)|all configured authentication methods failed|no supported authentication methods|unable to authenticate|permission denied|host key verification failed|remote host identification has changed|bad (?:owner or )?permissions|unprotected private key/i;

const SSH_TRANSPORT_CONN_RE =
  /connection (?:refused|reset|closed|timed out)|no route to host|network is unreachable|could not resolve hostname|name or service not known|kex_exchange_identification|ssh_exchange_identification|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|ENOTFOUND/i;

export class BecomeAuthError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "BecomeAuthError";
  }
}

export interface BecomeClientConfig {
  mode: BecomeMode;
  user: string;
  becomePassword?: string;
  loginPassword?: string;
  targetLabel: string;
}

/**
 * Python 3.6+ dual-pipe `su` bridge:
 * - Reads `<pwLen>\n<cmdLen>\n<pwBytes><cmdBytes><stdinPayload>` from raw FD 0 so neither the
 *   password nor the command ever appears in `python3` or `su` argv (`ps aux` / `/proc/<pid>/cmdline`).
 * - Remaps child pipes deterministically onto single-digit FDs 3..7 (compatible with `sh`, `dash`,
 *   `ash`, `bash`, `ksh`, and `zsh` login shells) and restores `SIGPIPE`/`SIGXFSZ` to `SIG_DFL`.
 * - Waits for PAM to disable `termios.ECHO` on the disposable PTY before feeding the password
 *   (locale-independent across English/Chinese/etc., immune to pre-prompt PAM timestamps with `:`,
 *   and prevents password echo leaks), with a 0.35s colon fallback for non-PAM `su` implementations.
 * - Uses `select.poll()` to watch FD 1 (`stdout`) for `POLLERR | POLLHUP` and closes `master_fd`
 *   on teardown so the kernel delivers `SIGHUP` to the elevated `su` session even across UID boundaries.
 * - Polls `os.waitpid(pid, os.WNOHANG)` with a bounded 50ms post-exit drain so background helpers
 *   inheriting descriptors during login profiles can never hang tool calls.
 */
export const PYTHON_SU_BRIDGE = [
  "import errno, fcntl, os, pty, select, signal, sys, termios, time",
  "os.environ['LC_ALL'] = 'C'",
  "target_user = sys.argv[1]",
  "buf = bytearray()",
  "def read_exact_header():",
  "    global buf",
  "    nl1 = -1",
  "    nl2 = -1",
  "    while True:",
  "        nl1 = buf.find(b'\\n')",
  "        if nl1 != -1:",
  "            nl2 = buf.find(b'\\n', nl1 + 1)",
  "            if nl2 != -1:",
  "                break",
  "        chunk = os.read(0, 65536)",
  "        if not chunk:",
  "            sys.stderr.buffer.write(b'Incomplete become header on stdin\\n')",
  "            sys.exit(74)",
  "        buf.extend(chunk)",
  "    pw_len = int(bytes(buf[:nl1]).decode('ascii'))",
  "    cmd_len = int(bytes(buf[nl1 + 1:nl2]).decode('ascii'))",
  "    need = nl2 + 1 + pw_len + cmd_len",
  "    while len(buf) < need:",
  "        chunk = os.read(0, 65536)",
  "        if not chunk:",
  "            sys.stderr.buffer.write(b'Incomplete become payload on stdin\\n')",
  "            sys.exit(74)",
  "        buf.extend(chunk)",
  "    p_start = nl2 + 1",
  "    c_start = p_start + pw_len",
  "    pw = bytes(buf[p_start:c_start])",
  "    cmd = bytes(buf[c_start:need])",
  "    rem = bytes(buf[need:])",
  "    buf.clear()",
  "    return pw, cmd, rem",
  "pw, cmd, initial_in = read_exact_header()",
  "r_in, w_in = os.pipe()",
  "r_out, w_out = os.pipe()",
  "r_err, w_err = os.pipe()",
  "r_cmd, w_cmd = os.pipe()",
  "r_ack, w_ack = os.pipe()",
  "pid, master_fd = pty.fork()",
  "if pid == 0:",
  "    for fd in (w_in, r_out, r_err, w_cmd, r_ack):",
  "        try: os.close(fd)",
  "        except OSError: pass",
  "    src_fds = (r_in, w_out, w_err, r_cmd, w_ack)",
  "    tmp_fds = [fcntl.fcntl(fd, fcntl.F_DUPFD, 8) for fd in src_fds]",
  "    for fd in src_fds:",
  "        if fd >= 3:",
  "            try: os.close(fd)",
  "            except OSError: pass",
  "    for idx, tfd in enumerate(tmp_fds):",
  "        dst = 3 + idx",
  "        os.dup2(tfd, dst)",
  "        os.set_inheritable(dst, True)",
  "        try: os.close(tfd)",
  "        except OSError: pass",
  "    for _sig in ('SIGPIPE', 'SIGXFSZ'):",
  "        if hasattr(signal, _sig):",
  "            signal.signal(getattr(signal, _sig), signal.SIG_DFL)",
  "    boot = 'exec 0<&3 1>&4 2>&5 3<&- 4>&- 5>&-; printf K >&7; exec 7>&-; __c=$(cat <&6; printf X); exec 6<&-; __c=${__c%X}; exec sh -c \"$__c\"'",
  "    os.execvp('su', ['su', '-', target_user, '-c', boot])",
  "for fd in (r_in, w_out, w_err, r_cmd, w_ack):",
  "    os.close(fd)",
  "master_open = True",
  "w_in_open = True",
  "w_cmd_open = True",
  "r_out_open = True",
  "r_err_open = True",
  "r_ack_open = True",
  "def close_master():",
  "    global master_open",
  "    if master_open:",
  "        master_open = False",
  "        try: os.close(master_fd)",
  "        except OSError: pass",
  "def teardown_and_exit(code):",
  "    close_master()",
  "    try: os.kill(pid, signal.SIGTERM)",
  "    except OSError: pass",
  "    try: os.killpg(pid, signal.SIGTERM)",
  "    except OSError: pass",
  "    for _ in range(10):",
  "        try:",
  "            wp, _ = os.waitpid(pid, os.WNOHANG)",
  "            if wp == pid: break",
  "        except OSError:",
  "            break",
  "        time.sleep(0.01)",
  "    os._exit(code)",
  "def on_term_sig(signum, _frame):",
  "    teardown_and_exit(128 + signum)",
  "signal.signal(signal.SIGTERM, on_term_sig)",
  "signal.signal(signal.SIGHUP, on_term_sig)",
  "signal.signal(signal.SIGINT, on_term_sig)",
  "for fd in (master_fd, r_out, r_err, r_ack, w_in, w_cmd, 0):",
  "    os.set_blocking(fd, False)",
  "cmd_view = memoryview(cmd)",
  "cmd_off = 0",
  "if len(cmd_view) == 0:",
  "    os.close(w_cmd)",
  "    w_cmd_open = False",
  "in_queue = bytearray(initial_in)",
  "stdin_open = True",
  "master_watch = True",
  "sent_pw = False",
  "ack_ok = False",
  "first_colon_at = None",
  "pw_write_buf = bytearray()",
  "pty_buf = bytearray()",
  "reaped = False",
  "child_status = 0",
  "drain_deadline = None",
  "POLLIN = select.POLLIN",
  "POLLOUT = select.POLLOUT",
  "POLLERR = select.POLLERR",
  "POLLHUP = select.POLLHUP",
  "POLLNVAL = getattr(select, 'POLLNVAL', 0)",
  "POLL_BAD = POLLERR | POLLHUP | POLLNVAL",
  "def write_all_out(fd_num, data):",
  "    mv = memoryview(data)",
  "    off = 0",
  "    while off < len(mv):",
  "        try:",
  "            n = os.write(fd_num, mv[off:])",
  "            off += n",
  "        except BlockingIOError:",
  "            p = select.poll()",
  "            p.register(fd_num, POLLOUT)",
  "            ev = p.poll(5000)",
  "            if ev and (ev[0][1] & POLL_BAD):",
  "                teardown_and_exit(141)",
  "        except OSError:",
  "            teardown_and_exit(141)",
  "def check_prompt():",
  "    global sent_pw, first_colon_at",
  "    if sent_pw or ack_ok or not master_open or len(pty_buf) == 0:",
  "        return",
  "    try:",
  "        echo_off = (termios.tcgetattr(master_fd)[3] & termios.ECHO) == 0",
  "    except Exception:",
  "        echo_off = False",
  "    has_colon = (b':' in pty_buf) or (b'\\xef\\xbc\\x9a' in pty_buf)",
  "    now = time.monotonic()",
  "    if has_colon and first_colon_at is None:",
  "        first_colon_at = now",
  "    if echo_off or (first_colon_at is not None and (now - first_colon_at) >= 0.35):",
  "        pw_write_buf.extend(pw + b'\\n')",
  "        sent_pw = True",
  "while True:",
  "    if not reaped:",
  "        try:",
  "            wp, st = os.waitpid(pid, os.WNOHANG)",
  "            if wp == pid:",
  "                reaped = True",
  "                child_status = st",
  "                drain_deadline = time.monotonic() + 0.05",
  "                if w_in_open:",
  "                    try: os.close(w_in)",
  "                    except OSError: pass",
  "                    w_in_open = False",
  "                    in_queue.clear()",
  "                if w_cmd_open:",
  "                    try: os.close(w_cmd)",
  "                    except OSError: pass",
  "                    w_cmd_open = False",
  "                stdin_open = False",
  "        except ChildProcessError:",
  "            reaped = True",
  "            drain_deadline = time.monotonic() + 0.05",
  "    if ack_ok and w_in_open and not stdin_open and len(in_queue) == 0:",
  "        try: os.close(w_in)",
  "        except OSError: pass",
  "        w_in_open = False",
  "    check_prompt()",
  "    poller = select.poll()",
  "    poller.register(1, 0)",
  "    watched = 0",
  "    if r_out_open:",
  "        poller.register(r_out, POLLIN)",
  "        watched += 1",
  "    if r_err_open:",
  "        poller.register(r_err, POLLIN)",
  "        watched += 1",
  "    if r_ack_open:",
  "        poller.register(r_ack, POLLIN)",
  "        watched += 1",
  "    if master_open and master_watch:",
  "        m_mask = POLLIN | (POLLOUT if len(pw_write_buf) > 0 else 0)",
  "        poller.register(master_fd, m_mask)",
  "        watched += 1",
  "    if not reaped:",
  "        if stdin_open and w_in_open and len(in_queue) < 262144:",
  "            poller.register(0, POLLIN)",
  "        if w_cmd_open:",
  "            poller.register(w_cmd, POLLOUT)",
  "            watched += 1",
  "        if ack_ok and w_in_open and len(in_queue) > 0:",
  "            poller.register(w_in, POLLOUT)",
  "            watched += 1",
  "    if watched == 0:",
  "        break",
  "    if reaped:",
  "        rem_ms = int(max(0.0, (drain_deadline - time.monotonic()) * 1000.0))",
  "        timeout_ms = rem_ms",
  "    elif first_colon_at is not None and not sent_pw and not ack_ok:",
  "        timeout_ms = 50",
  "    else:",
  "        timeout_ms = 200",
  "    try:",
  "        events = poller.poll(timeout_ms)",
  "    except InterruptedError:",
  "        continue",
  "    if reaped and (not events or time.monotonic() >= drain_deadline) and not any((ev & POLLIN) for _, ev in events):",
  "        break",
  "    for fd, ev in events:",
  "        if fd == 1:",
  "            if ev & POLL_BAD:",
  "                teardown_and_exit(141)",
  "            continue",
  "        if fd == w_cmd and w_cmd_open and (ev & (POLLOUT | POLL_BAD)):",
  "            try:",
  "                n = os.write(w_cmd, cmd_view[cmd_off:])",
  "                cmd_off += n",
  "                if cmd_off >= len(cmd_view):",
  "                    os.close(w_cmd)",
  "                    w_cmd_open = False",
  "            except BlockingIOError:",
  "                pass",
  "            except OSError:",
  "                try: os.close(w_cmd)",
  "                except OSError: pass",
  "                w_cmd_open = False",
  "            continue",
  "        if fd == w_in and w_in_open and (ev & (POLLOUT | POLL_BAD)):",
  "            if len(in_queue) > 0:",
  "                try:",
  "                    n = os.write(w_in, in_queue)",
  "                    del in_queue[:n]",
  "                except BlockingIOError:",
  "                    pass",
  "                except OSError:",
  "                    try: os.close(w_in)",
  "                    except OSError: pass",
  "                    w_in_open = False",
  "                    stdin_open = False",
  "                    in_queue.clear()",
  "            elif ev & POLL_BAD:",
  "                try: os.close(w_in)",
  "                except OSError: pass",
  "                w_in_open = False",
  "                stdin_open = False",
  "                in_queue.clear()",
  "            continue",
  "        if fd == master_fd and (ev & POLLOUT) and len(pw_write_buf) > 0 and master_open:",
  "            try:",
  "                n = os.write(master_fd, pw_write_buf)",
  "                del pw_write_buf[:n]",
  "            except BlockingIOError:",
  "                pass",
  "            except OSError:",
  "                pw_write_buf.clear()",
  "        if ev & (POLLIN | POLL_BAD):",
  "            try:",
  "                data = os.read(fd, 65536)",
  "            except BlockingIOError:",
  "                continue",
  "            except OSError:",
  "                data = b''",
  "            if not data:",
  "                if fd == 0:",
  "                    stdin_open = False",
  "                elif fd == r_out and r_out_open:",
  "                    r_out_open = False",
  "                    try: os.close(r_out)",
  "                    except OSError: pass",
  "                elif fd == r_err and r_err_open:",
  "                    r_err_open = False",
  "                    try: os.close(r_err)",
  "                    except OSError: pass",
  "                elif fd == r_ack and r_ack_open:",
  "                    r_ack_open = False",
  "                    try: os.close(r_ack)",
  "                    except OSError: pass",
  "                elif fd == master_fd:",
  "                    master_watch = False",
  "                continue",
  "            if fd == 0:",
  "                in_queue.extend(data)",
  "            elif fd == r_ack:",
  "                if b'K' in data:",
  "                    ack_ok = True",
  "                    master_watch = False",
  "                    pw_write_buf.clear()",
  "                    if r_ack_open:",
  "                        r_ack_open = False",
  "                        try: os.close(r_ack)",
  "                        except OSError: pass",
  "            elif fd == master_fd:",
  "                if len(pty_buf) < 4096:",
  "                    pty_buf.extend(data[:4096 - len(pty_buf)])",
  "                check_prompt()",
  "            elif fd == r_out:",
  "                write_all_out(1, data)",
  "            elif fd == r_err:",
  "                write_all_out(2, data)",
  "for flag, fd in ((w_in_open, w_in), (w_cmd_open, w_cmd), (r_out_open, r_out), (r_err_open, r_err), (r_ack_open, r_ack)):",
  "    if flag:",
  "        try: os.close(fd)",
  "        except OSError: pass",
  "close_master()",
  "if not reaped:",
  "    try:",
  "        _, child_status = os.waitpid(pid, 0)",
  "    except ChildProcessError:",
  "        child_status = 0",
  "if os.WIFEXITED(child_status):",
  "    rc = os.WEXITSTATUS(child_status)",
  "elif os.WIFSIGNALED(child_status):",
  "    rc = 128 + os.WTERMSIG(child_status)",
  "else:",
  "    rc = 1",
  "if not ack_ok:",
  "    clean_pty = bytes(pty_buf).replace(pw, b'[REDACTED]') if pw else bytes(pty_buf)",
  "    msg = clean_pty.decode('utf-8', 'replace').replace('\\r', ' ').replace('\\n', ' ').strip()",
  `    write_all_out(2, (${JSON.stringify(BECOME_AUTH_FAILED_PREFIX)} + (msg or f'su exited with status {rc}') + '\\n').encode('utf-8'))`,
  "    sys.exit(rc if rc != 0 else 1)",
  "sys.exit(rc)",
].join("\n");

export function validateBecomeUser(user: string): string {
  if (typeof user !== "string") {
    throw new Error(`Invalid becomeUser ${JSON.stringify(user)} (must be a string)`);
  }
  const trimmed = user.trim();
  if (!/^[a-zA-Z_][a-zA-Z0-9._-]{0,63}\$?$/.test(trimmed)) {
    throw new Error(
      `Invalid becomeUser ${JSON.stringify(user)} (must be a valid POSIX username such as "root")`,
    );
  }
  return trimmed;
}

function assertSingleLineSecret(secret: string, label: string): void {
  if (typeof secret !== "string") {
    throw new Error(`Invalid ${label}: password must be a string`);
  }
  if (secret.includes("\n") || secret.includes("\r") || secret.includes("\0")) {
    throw new Error(`Invalid ${label}: password cannot contain newline or NUL characters`);
  }
}

function toBuffer(input?: string | Buffer): Buffer {
  if (input === undefined) return Buffer.alloc(0);
  return Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
}

function createMarkerStripper(
  marker: Buffer,
  onChunk?: (chunk: Buffer) => void,
): {
  push: (chunk: Buffer) => void;
  flush: () => void;
  wasSeen: () => boolean;
} {
  let seen = false;
  let carry: Buffer = Buffer.alloc(0);

  const emit = (buf: Buffer) => {
    if (buf.length > 0 && onChunk) onChunk(buf);
  };

  return {
    push(chunk: Buffer) {
      if (chunk.length === 0) return;
      if (seen) {
        emit(chunk);
        return;
      }
      const combined = carry.length > 0 ? Buffer.concat([carry, chunk]) : chunk;
      const idx = combined.indexOf(marker);
      if (idx !== -1) {
        seen = true;
        carry = Buffer.alloc(0);
        if (idx > 0) emit(combined.subarray(0, idx));
        const after = combined.subarray(idx + marker.length);
        if (after.length > 0) emit(after);
        return;
      }
      const keep = Math.min(combined.length, marker.length - 1);
      const safeEnd = combined.length - keep;
      if (safeEnd > 0) emit(combined.subarray(0, safeEnd));
      carry = Buffer.from(combined.subarray(safeEnd));
    },
    flush() {
      if (carry.length > 0) {
        const out = carry;
        carry = Buffer.alloc(0);
        emit(out);
      }
    },
    wasSeen() {
      return seen;
    },
  };
}

export class BecomeSshClient implements SshRemoteClient {
  readonly mode: BecomeMode;
  readonly becomeUser: string;
  // Intentionally omit `withSftp`: default SFTP subsystem runs as the unprivileged SSH login
  // user. Omitting `withSftp` routes file/transfer ops seamlessly through the elevated UnixAdapter
  // binary pipe engine without emitting spurious SFTP fallback warnings.
  readonly withSftp = undefined;

  private readonly inner: SshRemoteClient;
  private readonly password?: string;
  private readonly sudoNeedsPassword: boolean;
  private readonly targetLabel: string;

  constructor(
    inner: SshRemoteClient,
    options: {
      mode: BecomeMode;
      becomeUser: string;
      password?: string;
      sudoNeedsPassword?: boolean;
      targetLabel: string;
    },
  ) {
    this.inner = inner;
    this.mode = options.mode;
    this.becomeUser = validateBecomeUser(options.becomeUser);
    this.password = options.password;
    this.sudoNeedsPassword = options.sudoNeedsPassword === true;
    this.targetLabel = options.targetLabel;
  }

  get options(): Readonly<SshClientOptions> {
    return this.inner.options;
  }

  get transport(): TransportKind {
    return this.inner.transport;
  }

  get reusesConnection(): boolean {
    return this.inner.reusesConnection;
  }

  get fallbackReason(): string | undefined {
    return this.inner.fallbackReason;
  }

  get compatibilityWarnings(): readonly string[] | undefined {
    return this.inner.compatibilityWarnings;
  }

  get configFingerprint(): string | undefined {
    return this.inner.configFingerprint;
  }

  get resolvedHost(): string | undefined {
    return this.inner.resolvedHost;
  }

  get resolvedIdentities(): readonly EndpointIdentity[] | undefined {
    return this.inner.resolvedIdentities;
  }

  isConnected(): boolean {
    return this.inner.isConnected();
  }

  connect(): Promise<void> {
    return this.inner.connect();
  }

  onDisconnect(listener: SshDisconnectListener): () => void {
    return this.inner.onDisconnect?.(listener) ?? (() => {});
  }

  drainTransientWarnings(): string[] {
    return this.inner.drainTransientWarnings?.() ?? [];
  }

  dispose(): Promise<void> {
    return this.inner.dispose();
  }

  private buildSuInvocation(command: string, input?: string | Buffer): {
    wireCommand: string;
    wireInput: Buffer;
  } {
    if (!this.password) {
      throw new BecomeAuthError(
        `Privilege escalation (become="su") on ${JSON.stringify(this.targetLabel)} requires "becomePassword" in secrets.json`,
      );
    }
    const pwBuf = Buffer.from(this.password, "utf8");
    const cmdBuf = Buffer.from(command, "utf8");
    const payloadBuf = toBuffer(input);
    const headerBuf = Buffer.from(`${pwBuf.length}\n${cmdBuf.length}\n`, "ascii");
    const wireInput = Buffer.concat([headerBuf, pwBuf, cmdBuf, payloadBuf]);
    const wireCommand = `exec python3 -u -c ${shellQuote(PYTHON_SU_BRIDGE)} ${shellQuote(this.becomeUser)}`;
    return { wireCommand, wireInput };
  }

  private buildSudoInvocation(
    command: string,
    ackToken: string,
    input?: string | Buffer,
  ): {
    wireCommand: string;
    wireInput?: Buffer | string;
  } {
    const userQ = shellQuote(this.becomeUser);
    const ackQ = shellQuote(ackToken);
    const cmdQ = shellQuote(command);

    if (!this.sudoNeedsPassword) {
      const elevatedRunner = 'printf "%s" "$1" >&2; shift; exec sh -c "$1"';
      return {
        wireCommand: `exec sudo -n -H -u ${userQ} -- sh -c ${shellQuote(elevatedRunner)} sh ${ackQ} ${cmdQ}`,
        wireInput: input,
      };
    }

    if (!this.password) {
      throw new BecomeAuthError(
        `Privilege escalation (become="sudo") on ${JSON.stringify(this.targetLabel)} requires a password; configure "becomePassword" in secrets.json`,
      );
    }

    const pwLine = Buffer.from(`${this.password}\n`, "utf8");
    const hasInput = input !== undefined;
    const payloadBuf = toBuffer(input);
    const wireInput = hasInput && payloadBuf.length > 0 ? Buffer.concat([pwLine, payloadBuf]) : pwLine;
    // When no payload stdin is supplied, `wireInput` is 1 password line + immediate EOF (capping
    // sudo password attempts at 1 even if sudoers passwd_tries=3) and elevated stdin is bound to
    // /dev/null so an unconsumed password can never leak. If NOPASSWD became active mid-session,
    // `IFS= read -r _` consumes the 1 password line byte-by-byte from the pipe without over-reading.
    const elevatedRunner = hasInput
      ? 'printf "%s" "$1" >&2; shift; exec sh -c "$1"'
      : 'printf "%s" "$1" >&2; shift; exec sh -c "$1" </dev/null';
    const script =
      `if sudo -n -H -u ${userQ} -- true 2>/dev/null; then `
      + "IFS= read -r _ || exit 74; "
      + `exec sudo -n -H -u ${userQ} -- sh -c ${shellQuote(elevatedRunner)} sh ${ackQ} ${cmdQ}; `
      + "else "
      + `exec sudo -k -S -p '' -H -u ${userQ} -- sh -c ${shellQuote(elevatedRunner)} sh ${ackQ} ${cmdQ}; `
      + "fi";
    return {
      wireCommand: `exec sh -c ${shellQuote(script)}`,
      wireInput,
    };
  }

  private inspectSuFailure(result: SshRunResult): void {
    if (result.exitCode === 0) return;
    const stderrText = result.stderr.toString("utf8");
    const idx = stderrText.indexOf(BECOME_AUTH_FAILED_PREFIX);
    if (idx !== -1) {
      const detail = stderrText
        .slice(idx + BECOME_AUTH_FAILED_PREFIX.length)
        .split(/\r?\n/)[0]
        ?.trim();
      throw new BecomeAuthError(
        `Privilege escalation (su -> ${this.becomeUser}) authentication failed on ${JSON.stringify(this.targetLabel)}${detail ? `: ${detail}` : ""}`,
      );
    }
  }

  async run(command: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    if (this.mode === "su") {
      const { wireCommand, wireInput } = this.buildSuInvocation(command, options.input);
      const res = await this.inner.run(wireCommand, {
        ...options,
        input: wireInput,
      });
      this.inspectSuFailure(res);
      return res;
    }

    const ackToken = `__SSH_MCP_SUDO_ACK_${randomBytes(12).toString("hex")}__`;
    const ackBuf = Buffer.from(ackToken, "utf8");
    const { wireCommand, wireInput } = this.buildSudoInvocation(command, ackToken, options.input);

    const stripper = createMarkerStripper(ackBuf, options.onStderr);
    const res = await this.inner.run(wireCommand, {
      ...options,
      ...(wireInput !== undefined ? { input: wireInput } : {}),
      onStderr: (chunk) => stripper.push(chunk),
    });
    stripper.flush();

    const ackIdx = res.stderr.indexOf(ackBuf);
    if (!stripper.wasSeen() && ackIdx === -1) {
      const detail = res.stderr.toString("utf8").trim().slice(0, 300);
      throw new BecomeAuthError(
        `Privilege escalation (sudo -> ${this.becomeUser}) authentication failed on ${JSON.stringify(this.targetLabel)}${detail ? `: ${detail}` : ""}`,
      );
    }

    const cleanedStderr =
      ackIdx === -1
        ? res.stderr
        : ackIdx === 0
          ? res.stderr.subarray(ackBuf.length)
          : Buffer.concat([
              res.stderr.subarray(0, ackIdx),
              res.stderr.subarray(ackIdx + ackBuf.length),
            ]);

    return {
      ...res,
      stderr: cleanedStderr,
    };
  }

  async runChecked(command: string, options: SshRunOptions = {}): Promise<SshRunResult> {
    const result = await this.run(command, options);
    if (result.exitCode === 0) return result;
    const detail = result.stderr.toString("utf8").trim().slice(0, 4_000);
    throw new Error(
      `SSH command failed (${result.exitCode ?? "signal"})${detail ? `: ${detail}` : ""}`,
    );
  }
}

function throwIfSshTransportProbeFailed(res: SshRunResult): void {
  const errText = (res.stderr.toString("utf8").trim() || res.stdout.toString("utf8").trim()).slice(
    0,
    360,
  );
  if (SSH_TRANSPORT_AUTH_RE.test(errText)) {
    throw new Ssh2ConnectionError(`SSH authentication failed: ${errText}`, {
      isAuthFailure: true,
      noFallback: true,
    });
  }
  if (SSH_TRANSPORT_CONN_RE.test(errText) || res.exitCode === 255) {
    throw new Error(`SSH connection failed (${res.exitCode ?? "signal"})${errText ? `: ${errText}` : ""}`);
  }
}

export async function createVerifiedBecomeClient(
  rawClient: SshRemoteClient,
  config: BecomeClientConfig,
): Promise<BecomeSshClient> {
  const user = validateBecomeUser(config.user);

  if (config.mode === "su") {
    if (!config.becomePassword) {
      throw new BecomeAuthError(
        `Host policy sets become="su" for ${JSON.stringify(config.targetLabel)}, which requires "becomePassword" in secrets.json (or SSH_REMOTE_MCP_BECOME_PASSWORD_<ALIAS>)`,
      );
    }
    assertSingleLineSecret(config.becomePassword, "becomePassword");
  } else {
    if (config.becomePassword !== undefined) {
      assertSingleLineSecret(config.becomePassword, "becomePassword");
    }
    if (config.loginPassword !== undefined) {
      assertSingleLineSecret(config.loginPassword, "password");
    }
  }

  // 1. Pre-flight environment & prerequisite binary check on the unprivileged SSH session.
  let prereqProbe: SshRunResult;
  try {
    prereqProbe = await rawClient.run(
      "sh -c 'printf \"unix:\"; "
        + "command -v su >/dev/null 2>&1 && printf \"su=1,\" || printf \"su=0,\"; "
        + "command -v python3 >/dev/null 2>&1 && printf \"py3=1,\" || printf \"py3=0,\"; "
        + "command -v sudo >/dev/null 2>&1 && printf \"sudo=1\" || printf \"sudo=0\"'",
      { timeoutSeconds: 10 },
    );
  } catch (error) {
    if (
      error instanceof Ssh2ConnectionError
      || error instanceof Ssh2CompatibilityError
      || error instanceof InFlightTransportError
    ) {
      throw error;
    }
    throw error;
  }

  if (prereqProbe.exitCode !== 0) {
    throwIfSshTransportProbeFailed(prereqProbe);
  }
  const probeText = prereqProbe.stdout.toString("utf8").replace(/\r/g, "").trim();
  const unixIdx = probeText.lastIndexOf("unix:");
  if (prereqProbe.exitCode !== 0 || unixIdx === -1) {
    throw new Error(
      `Invalid host policy: privilege escalation (become=${JSON.stringify(config.mode)}) is only supported on Unix targets (${config.targetLabel})`,
    );
  }
  const flags = new Map<string, boolean>(
    probeText
      .slice(unixIdx + "unix:".length)
      .split(",")
      .map((kv) => {
        const [k, v] = kv.split("=");
        return [k ?? "", v === "1"] as const;
      }),
  );

  if (config.mode === "su") {
    if (!flags.get("su")) {
      throw new Error(
        `Privilege escalation (become="su") failed on ${JSON.stringify(config.targetLabel)}: remote 'su' command not found`,
      );
    }
    if (!flags.get("py3")) {
      throw new Error(
        `Privilege escalation (become="su") failed on ${JSON.stringify(config.targetLabel)}: remote 'python3' is required for PTY-isolated su elevation`,
      );
    }

    const client = new BecomeSshClient(rawClient, {
      mode: "su",
      becomeUser: user,
      password: config.becomePassword,
      targetLabel: config.targetLabel,
    });
    const verify = await client.run("id -un", { timeoutSeconds: 15 });
    if (verify.exitCode !== 0) {
      const detail = verify.stderr.toString("utf8").trim().slice(0, 300);
      throw new BecomeAuthError(
        `Privilege escalation (su -> ${user}) verification failed on ${JSON.stringify(config.targetLabel)}${detail ? `: ${detail}` : ""}`,
      );
    }
    const actualUser = verify.stdout.toString("utf8").trim();
    if (actualUser !== user) {
      throw new BecomeAuthError(
        `Privilege escalation (su -> ${user}) verification mismatch on ${JSON.stringify(config.targetLabel)}: expected user ${JSON.stringify(user)}, got ${JSON.stringify(actualUser)}`,
      );
    }
    return client;
  }

  // mode === "sudo"
  if (!flags.get("sudo")) {
    throw new Error(
      `Privilege escalation (become="sudo") failed on ${JSON.stringify(config.targetLabel)}: remote 'sudo' command not found`,
    );
  }

  // Always probe passwordless `sudo -n` first — even if `becomePassword` is configured — so
  // `NOPASSWD` hosts never receive an unconsumed password line on stdin.
  const nopassProbe = await rawClient.run(
    `exec sudo -n -H -u ${shellQuote(user)} -- sh -c 'id -un'`,
    { timeoutSeconds: 10 },
  );
  if (nopassProbe.exitCode === 0 && nopassProbe.stdout.toString("utf8").trim() === user) {
    return new BecomeSshClient(rawClient, {
      mode: "sudo",
      becomeUser: user,
      sudoNeedsPassword: false,
      targetLabel: config.targetLabel,
    });
  }

  const effectiveSudoPassword = config.becomePassword ?? config.loginPassword;
  if (!effectiveSudoPassword) {
    throw new BecomeAuthError(
      `Privilege escalation (become="sudo") on ${JSON.stringify(config.targetLabel)} requires a password (NOPASSWD sudo not enabled); configure "becomePassword" in secrets.json`,
    );
  }

  const sudoClient = new BecomeSshClient(rawClient, {
    mode: "sudo",
    becomeUser: user,
    password: effectiveSudoPassword,
    sudoNeedsPassword: true,
    targetLabel: config.targetLabel,
  });
  const verify = await sudoClient.run("id -un", { timeoutSeconds: 15 });
  if (verify.exitCode !== 0) {
    const detail = verify.stderr.toString("utf8").trim().slice(0, 300);
    throw new BecomeAuthError(
      `Privilege escalation (sudo -> ${user}) verification failed on ${JSON.stringify(config.targetLabel)}${detail ? `: ${detail}` : ""}`,
    );
  }
  const actualUser = verify.stdout.toString("utf8").trim();
  if (actualUser !== user) {
    throw new BecomeAuthError(
      `Privilege escalation (sudo -> ${user}) verification mismatch on ${JSON.stringify(config.targetLabel)}: expected user ${JSON.stringify(user)}, got ${JSON.stringify(actualUser)}`,
    );
  }
  return sudoClient;
}
