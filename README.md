# ssh-remote-mcp

Production-grade SSH MCP server for coding agents (Antigravity, Claude Code, Cursor, etc.).

Connects your agent to multiple remote **Linux/Unix** (Bash, Zsh, POSIX `sh`, Alpine, BusyBox, OpenWrt) and **Windows** (PowerShell 7 / Windows PowerShell 5.1) servers over persistent SSH connections, with:

- **Multi-host connection pool**: explicit `target` on every tool call (safe under parallel tool calls, zero hidden-host drift)
- **Zero hidden `cwd` state**: file tools require explicit absolute or `~` paths; `ssh_exec` / `ssh_bg_start` require explicit `cwd` (use `"~"` for system-wide commands) and abort if `cwd` does not exist
- **Production file safety**: atomic same-directory temp-file writes, `overwrite: false` by default, CRLF/LF & permission preservation, `ssh_edit` with `expected_sha256` optimistic lock and `dry_run` diff preview, binary detection, remote line-range slicing for large files
- **Streaming upload / download**: direct local disk ↔ remote disk transfers (never touches LLM context), SFTP over the pooled `ssh2` connection with automatic pipe fallback for minimal hosts lacking `sftp-server`, recursive directories with `exclude`, path-traversal protection, and SHA-256 verification
- **Dual transport engine**: persistent `ssh2` primary (resolving `~/.ssh/config` via `ssh -G`, multi-hop `ProxyJump`, strict `known_hosts`, OpenSSH Agent, encrypted key passphrases, and local password credentials) with automatic OpenSSH CLI fallback for `ProxyCommand`, `CertificateFile`, hardware keys, etc.
- **Detached remote background jobs**: survive SSH disconnects; support incremental log reading and real remote process-group / Windows process-tree termination
- **Zero-LLM-secret policy, error diagnostics & audit log**: passwords/passphrases live strictly in local config/env vars (never in tool parameters), optional per-host `readOnly: true` / `allowHosts` / `denyHosts`, structured error categories (`VALIDATION_ERROR`, `POLICY_BLOCKED`, `CONFLICT`, `AUTH_OR_HOSTKEY_ERROR`, `TRANSPORT_LOST_IN_FLIGHT`, `REMOTE_ERROR`, `MCP_INTERNAL_ERROR`) with `req-xxxxxx` correlation IDs, safe single-retry pre-flight reconnect on stale half-open sockets, and rotating redacted JSONL audit logging (10 MiB rotation)

---

## Requirements

- **Node.js >= 20** (tested on Node v24 on Windows)
- System **OpenSSH client** (`ssh` / `ssh.exe` and `ssh-keygen`) on `PATH`

## Build & Test

```bash
npm install
npm run build
npm test
```

## Configure in Antigravity (`mcp_config.json`)

Add `ssh-remote` to `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "ssh-remote": {
      "command": "node",
      "args": ["D:/Draft/RR/ssh-remote-mcp/dist/index.js"],
      "env": {
        "SSH_REMOTE_MCP_CONFIG": "~/.config/ssh-remote-mcp/hosts.json"
      }
    }
  }
}
```

## Authentication & Host Policy

### 1. Zero-config with `~/.ssh/config` + SSH Keys / Agent

Any alias configured in `~/.ssh/config` (including `Include`, `Match`, `Port`, `IdentityFile`, `ProxyJump`) works automatically. On Windows, the OpenSSH Authentication Agent (`\\.\pipe\openssh-ssh-agent`) is used automatically when running.

> **Host key verification is strict by default.** Before connecting to a new server, connect once manually with `ssh <target>` to verify its fingerprint and record it in `known_hosts`.

### 2. Passwords, Encrypted Key Passphrases & Production Guardrails (`hosts.json` / `secrets.json`)

Default location: `%USERPROFILE%\.config\ssh-remote-mcp\hosts.json` (Windows) or `~/.config/ssh-remote-mcp/hosts.json` (Linux/macOS). Override with `SSH_REMOTE_MCP_CONFIG`.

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
    "cf-tunnel-host": {
      "description": "Uses ProxyCommand cloudflared",
      "transport": "openssh"
    }
  }
}
```

Optional separate `%USERPROFILE%\.config\ssh-remote-mcp\secrets.json` (override with `SSH_REMOTE_MCP_SECRETS`; on Linux/macOS must be `chmod 600`):

```json
{
  "hosts": {
    "deploy@10.0.0.5:2201": {
      "password": "env:DEPLOY_SSH_PASS",
      "passphrase": "env:DEPLOY_KEY_PASSPHRASE"
    }
  }
}
```

You can also pass credentials purely via environment variables using the naming convention:
- `SSH_REMOTE_MCP_PASSWORD_<ALIAS>` (e.g. `SSH_REMOTE_MCP_PASSWORD_LEGACY_BOX`)
- `SSH_REMOTE_MCP_PASSPHRASE_<ALIAS>`

**Passwords and passphrases are never accepted as MCP tool arguments and are automatically redacted from error messages and audit logs.**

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
| **Transfer** | `ssh_upload` | Stream local file or directory to remote (SFTP primary + pipe fallback, `overwrite: false` default, SHA-256 verify) |
| | `ssh_download` | Stream remote file or directory to local (path-traversal safe, `overwrite: false` default, SHA-256 verify, allowed on `readOnly` hosts) |
| **Background** | `ssh_bg_start` | Start detached remote job (`cwd` required); survives SSH disconnects |
| | `ssh_bg_status` | List jobs or inspect live status, exit code, and tail/incremental logs (`byte_offset`) |
| | `ssh_bg_kill` | Signal remote process group (Unix) or validated process tree (Windows `taskkill /T /F`) and clean up |

## License

MIT
