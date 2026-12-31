# ssh-remote-mcp

[![CI](https://github.com/wcbup/ssh-remote-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/wcbup/ssh-remote-mcp/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/ssh-remote-mcp.svg)](https://www.npmjs.com/package/ssh-remote-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Production-grade SSH MCP server for coding agents (**Antigravity**, **Claude Code**, **Cursor**, etc.).

Connects your coding agent to multiple remote **Linux/Unix** (Bash, Zsh, POSIX `sh`, Alpine, BusyBox, OpenWrt) and **Windows** (PowerShell 7 / Windows PowerShell 5.1) servers over persistent SSH connections, without leaking file contents or secrets into the LLM context.

## Key Features

- **Multi-host connection pool**: Explicit `target` on every tool call (safe under parallel tool calls, zero hidden-host drift) with automatic idle cleanup.
- **Zero hidden `cwd` state**: File tools require explicit absolute or `~` paths; `ssh_exec` and `ssh_bg_start` require explicit `cwd` (use `"~"` for system-wide commands) and abort cleanly if `cwd` does not exist.
- **Production file safety**: Atomic same-directory temp-file writes, `overwrite: false` by default, CRLF/LF & permission preservation, `ssh_edit` with `expected_sha256` optimistic lock and `dry_run` unified diff preview, binary detection, and remote line-range slicing for large files (>2 MiB).
- **High-throughput SFTP upload / download**: Direct local disk ↔ remote disk transfers (never touches LLM context) using pipelined `ssh2` `fastPut` / `fastGet` (32 concurrent 32 KiB chunks), 60-second inactivity/stall watchdog (no arbitrary wall-clock cap on healthy large transfers), MCP `notifications/progress` streaming, clean `AbortSignal` cancellation with temp-file cleanup, automatic SSH pipe fallback for hosts without `sftp-server`, recursive directories with `exclude`, path-traversal protection, and SHA-256 verification.
- **Dual transport engine**: Persistent `ssh2` primary (resolving `~/.ssh/config` via `ssh -G`, recursive multi-hop `ProxyJump` chains, zero-subprocess native SOCKS5 tunneling plus `ProxyCommand` tunneling such as Cloudflare Tunnel `cloudflared` / AWS SSM / `nc` with full connection multiplexing & SFTP even on Windows, `StrictHostKeyChecking` including `accept-new`, OpenSSH Agent, encrypted key passphrases, and local password credentials) with automatic OpenSSH CLI fallback for `CertificateFile`, `ProxyUseFdpass`, hardware keys, etc.
- **Zero-restart hot-reload**: Edits to `~/.ssh/config`, `hosts.json` (supporting exact aliases and `*` / `?` wildcards), and `secrets.json` take effect automatically on the next tool call without restarting the MCP server or dropping unaffected connections.
- **Detached remote background jobs**: Survive SSH disconnects (`setsid` on Unix, hidden detached PowerShell on Windows), support incremental log tailing (`byte_offset`), and terminate the full remote process group / process tree cleanly.
- **Zero-LLM-secret policy, privilege escalation, error diagnostics & audit log**: Passwords and passphrases live strictly in local config/env vars (never in MCP tool parameters), optional automatic Unix privilege escalation (`become: "su" | "sudo"` across all 15 tools without remote config changes), optional per-host `readOnly: true` / `allowHosts` / `denyHosts`, structured error categories (`VALIDATION_ERROR`, `POLICY_BLOCKED`, `CONFLICT`, `AUTH_OR_HOSTKEY_ERROR`, `TRANSPORT_LOST_IN_FLIGHT`, `REMOTE_ERROR`, `MCP_INTERNAL_ERROR`) with `req-xxxxxx` correlation IDs, safe single-retry pre-flight reconnect on stale half-open sockets, and rotating redacted JSONL audit logs (10 MiB rotation).

---

## Requirements

- **Node.js >= 20**
- System **OpenSSH client** (`ssh` / `ssh.exe` and `ssh-keygen`) on `PATH`

---

## Quick Start

Published on npm as [`ssh-remote-mcp`](https://www.npmjs.com/package/ssh-remote-mcp) — run directly with `npx` (no clone or build required).

### Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "ssh-remote": {
      "command": "npx",
      "args": ["-y", "ssh-remote-mcp"],
      "timeoutSeconds": -1
    }
  }
}
```

> **Why `"timeoutSeconds": -1`?** Antigravity's default 180s MCP tool timeout can cut off healthy long-running commands (`ssh_exec` supports up to 600s) or large SFTP transfers. Every tool in `ssh-remote-mcp` enforces its own strict server-side timeout (or 60s stall watchdog for SFTP transfers), so setting `timeoutSeconds: -1` lets large transfers finish while hung operations still abort cleanly.

### Claude Code

```bash
claude mcp add ssh-remote -- npx -y ssh-remote-mcp
```

Or add to `.mcp.json`:

```json
{
  "mcpServers": {
    "ssh-remote": {
      "command": "npx",
      "args": ["-y", "ssh-remote-mcp"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "ssh-remote": {
      "command": "npx",
      "args": ["-y", "ssh-remote-mcp"]
    }
  }
}
```

### Build from Source

```bash
git clone https://github.com/wcbup/ssh-remote-mcp.git
cd ssh-remote-mcp
npm install
npm run build
npm test
```

Then point your MCP client to the compiled entry point:

```json
{
  "mcpServers": {
    "ssh-remote": {
      "command": "node",
      "args": ["/path/to/ssh-remote-mcp/dist/index.js"]
    }
  }
}
```

---

## Authentication & Host Policy

### 1. Zero-config with `~/.ssh/config` + SSH Keys / Agent

Any host alias configured in `~/.ssh/config` (including `Include`, `Match`, `Port`, `IdentityFile`, `ProxyJump`, and `ProxyCommand` such as `cloudflared access ssh`) works out of the box over a single persistent multiplexed `ssh2` connection. On Windows, the OpenSSH Authentication Agent (`\\.\pipe\openssh-ssh-agent`) is used automatically when running.

> **Host key verification is strict by default.** Before connecting to a new server, either connect once manually with `ssh <target>` to verify its fingerprint, or configure `StrictHostKeyChecking accept-new` in `~/.ssh/config` to enroll brand-new host keys on first connection while still rejecting subsequent key changes.

### 2. Passwords, Encrypted Key Passphrases & Production Guardrails (`hosts.json` / `secrets.json`)

Default config location:
- **Linux / macOS**: `~/.config/ssh-remote-mcp/hosts.json`
- **Windows**: `%USERPROFILE%\.config\ssh-remote-mcp\hosts.json`

Override with `SSH_REMOTE_MCP_CONFIG`. See [hosts.example.json](./hosts.example.json) for a starter template:

```json
{
  "defaultSshConfig": "~/.ssh/config",
  "defaultTransport": "auto",
  "idleTimeoutSeconds": 900,
  "auditLogPath": "~/.config/ssh-remote-mcp/audit.jsonl",
  "allowHosts": [],
  "denyHosts": [],
  "hosts": {
    "prod-db": {
      "description": "Production PostgreSQL primary (read-only inspection)",
      "readOnly": true,
      "transport": "ssh2"
    },
    "legacy-box": {
      "description": "Password-authenticated appliance",
      "password": "env:LEGACY_BOX_SSH_PASS"
    },
    "shared-prod-app": {
      "description": "PermitRootLogin=no host with automatic su -> root across all tools",
      "become": "su",
      "becomeUser": "root"
    },
    "sudo-app-host": {
      "description": "Automatic sudo -> root across all tools (NOPASSWD or becomePassword)",
      "become": "sudo",
      "becomeUser": "root"
    },
    "cert-auth-host": {
      "description": "Uses OpenSSH CertificateFile / hardware security key",
      "transport": "openssh"
    },
    "10.144.144.*": {
      "description": "Wildcard policy for overlay/jumpbox subnet via native SOCKS5",
      "socks5": "127.0.0.1:10808",
      "connectTimeoutSeconds": 20
    }
  }
}
```

Optional separate `secrets.json` (same directory, override with `SSH_REMOTE_MCP_SECRETS`; on Linux/macOS must be `chmod 600`):

```json
{
  "hosts": {
    "deploy@10.0.0.5:2201": {
      "password": "env:DEPLOY_SSH_PASS",
      "passphrase": "env:DEPLOY_KEY_PASSPHRASE"
    },
    "shared-prod-app": {
      "password": "env:SHARED_SSH_PASS",
      "becomePassword": "env:SHARED_ROOT_PASS"
    }
  }
}
```

You can also pass credentials purely via environment variables using the naming convention:
- `SSH_REMOTE_MCP_PASSWORD_<ALIAS>` (e.g. `SSH_REMOTE_MCP_PASSWORD_LEGACY_BOX`)
- `SSH_REMOTE_MCP_PASSPHRASE_<ALIAS>`
- `SSH_REMOTE_MCP_BECOME_PASSWORD_<ALIAS>`

**Passwords and passphrases are never accepted as MCP tool arguments and are automatically redacted from error messages and audit logs.**

#### Automatic Unix Privilege Escalation (`become: "su" | "sudo"`)

When a Unix target sets `"become": "su"` or `"become": "sudo"` (optional `"becomeUser"`, default `"root"`), all 15 MCP tools (`ssh_read`, `ssh_edit`, `ssh_write`, `ssh_ls`, `ssh_find`, `ssh_grep`, `ssh_upload`, `ssh_download`, `ssh_exec`, `ssh_bg_*`) run transparently as the elevated user without modifying remote `/etc/sudoers` or passing extra tool arguments:

- **`"become": "su"`**: Requires `python3` and `su` on the remote Unix host plus `"becomePassword"` in `secrets.json` (or `SSH_REMOTE_MCP_BECOME_PASSWORD_<ALIAS>`). Uses a short-lived isolated PTY strictly for PAM password entry while keeping `stdin`, `stdout`, and `stderr` on clean binary pipes.
- **`"become": "sudo"`**: Probes passwordless `sudo -n` automatically first; if a password is required, uses `"becomePassword"` (falling back to the host's SSH `"password"`).
- File and transfer operations on `become` hosts automatically use elevated binary SSH pipes (with atomic temp-file rename and SHA-256 verification) instead of the unprivileged login user's SFTP subsystem.

### Environment Variables

| Variable | Purpose |
|---|---|
| `SSH_REMOTE_MCP_CONFIG` | Custom path to `hosts.json` |
| `SSH_REMOTE_MCP_SECRETS` | Custom path to `secrets.json` |
| `SSH_REMOTE_MCP_SSH_CONFIG` | Override default OpenSSH config file (`-F`) |
| `SSH_REMOTE_MCP_AUDIT_LOG` | Custom audit JSONL path, or `off` to disable |
| `SSH_REMOTE_MCP_DEBUG` | Set to `1` to print diagnostic lifecycle logs to `stderr` |

---

## Tool Reference (15 Tools)

| Group | Tool | Summary |
|---|---|---|
| **Connection** | `ssh_hosts` | List `~/.ssh/config` aliases, local host policies, and active pooled connections |
| | `ssh_connect` | Explicitly connect, reconnect, or health-probe a target |
| | `ssh_disconnect` | Close one target's pooled connection or all connections |
| **Files** | `ssh_read` | Read remote text file with line numbers, EOL, SHA-256 (slices files >2 MiB remotely; rejects binary) |
| | `ssh_write` | Atomic temp-file write (`overwrite: false` default) |
| | `ssh_edit` | Exact-match multi-edit with `expected_sha256` optimistic lock, `dry_run` diff preview, EOL & mode preservation |
| **Search** | `ssh_ls` | List remote directory entries with type, size, mode, and mtime |
| | `ssh_find` | Find remote files by glob (excludes `.git` and `node_modules`; prefers `rg` on Unix) |
| | `ssh_grep` | Regex/literal content search across remote files (prefers `rg` on Unix) |
| **Shell** | `ssh_exec` | Synchronous remote command execution; requires explicit `cwd` (or `"~"`); kills remote process tree on timeout/cancel |
| **Transfer** | `ssh_upload` | Pipelined SFTP upload (with pipe fallback, 60s stall watchdog, progress notifications, `overwrite: false` default, SHA-256 verify) |
| | `ssh_download` | Pipelined SFTP download (path-traversal safe, 60s stall watchdog, progress notifications, `overwrite: false` default, SHA-256 verify, allowed on `readOnly` hosts) |
| **Background** | `ssh_bg_start` | Start detached remote job (`cwd` required); survives SSH disconnects |
| | `ssh_bg_status` | List jobs or inspect live status, exit code, and tail/incremental logs (`byte_offset`) |
| | `ssh_bg_kill` | Signal remote process group (Unix) or validated process tree (Windows `taskkill /T /F`) and clean up |

---

## Audit Logging & Diagnostics

Every MCP tool call is recorded locally in structured JSON Lines (`.jsonl`) format for operational auditing and troubleshooting.

- **Default path**:
  - **Linux / macOS**: `~/.config/ssh-remote-mcp/audit.jsonl` (created with `0600` permissions inside a `0700` directory)
  - **Windows**: `%USERPROFILE%\.config\ssh-remote-mcp\audit.jsonl`
- **Customize or disable**: Set `auditLogPath` in `hosts.json`, or pass `SSH_REMOTE_MCP_AUDIT_LOG=/custom/path.jsonl` (set `SSH_REMOTE_MCP_AUDIT_LOG=off` to disable logging).
- **Automatic rotation**: When `audit.jsonl` reaches **10 MiB**, it automatically rotates to `audit.jsonl.1` (keeping 1 backup).
- **Automatic redaction**: Configured passwords/passphrases and sensitive fields (`password`, `passphrase`, `secret`, `token`, `key`) are automatically replaced with `[REDACTED]`; long string values are truncated to prevent log bloat.

Example entries:

```json
{"timestamp":"2026-12-04T06:12:03.412Z","reqId":"req-9a4f1c","tool":"ssh_upload","target":"prod-app","platform":"unix","transport":"ssh2","ok":true,"durationMs":482,"summary":{"local_path":"./release.tar.gz","remote_path":"/srv/app/release.tar.gz","recursive":false,"overwrite":true,"transferTransport":"sftp","filesTransferred":1,"bytesTransferred":1572864}}
{"timestamp":"2026-12-04T06:15:18.905Z","reqId":"req-3b81e2","tool":"ssh_exec","target":"prod-app","platform":"unix","transport":"ssh2","ok":false,"durationMs":60012,"summary":{"cwd":"/srv/app","command":"./deploy.sh","timeout_seconds":60},"errorCategory":"REMOTE_ERROR","error":"timeout:60"}
```

### Troubleshooting with `reqId` & Debug Logs

- Every tool error includes a correlation ID (`ref: req-xxxxxx`) and structured category (e.g. `[REMOTE_ERROR]`, `[TRANSPORT_LOST_IN_FLIGHT]`, `[MCP_INTERNAL_ERROR]`). Search for that `reqId` in `audit.jsonl` to inspect exact timing, transport, warnings (`degraded: true`), and sanitized arguments.
- Set `SSH_REMOTE_MCP_DEBUG=1` in your MCP server `env` to also emit lifecycle logs to `stderr`.

---

## Acknowledgments

Special thanks to **[@99percentpeople](https://github.com/99percentpeople)** and **[@99percentpeople/pi-ssh-remote](https://github.com/99percentpeople/pi-extensions#ssh-remote)** (MIT License). Portions of this project's `ssh2` / OpenSSH dual-transport architecture, `ssh -G` config and `ProxyJump` resolution, strict `known_hosts` verification, and remote Unix/Windows shell adapter patterns were adapted from or inspired by `pi-ssh-remote`.

---

## License

[MIT](./LICENSE) © 2026 wcbup
