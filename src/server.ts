import { createRequire } from "node:module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { AuditLogger } from "./audit/logger.js";
import { listSshConfigAliases } from "./config/ssh-config.js";
import { resolveExplicitRemotePath } from "./config/target.js";
import {
  classifyError,
  formatToolError,
  generateRequestId,
  MCP_REPO_URL,
  normalizeErrorMessage,
} from "./errors.js";
import { BackgroundJobManager } from "./ops/background.js";
import { editRemoteFile, readRemoteFile, writeRemoteFile } from "./ops/file-ops.js";
import { downloadFromRemote, type TransferProgress, uploadToRemote } from "./ops/transfer.js";
import {
  ConnectionPool,
  type ConnectionPoolOptions,
  type PooledConnection,
} from "./transport/pool.js";

const pkgJson = createRequire(import.meta.url)("../package.json") as { version?: string };

export const SERVER_NAME = "ssh-remote-mcp";
export const SERVER_VERSION = pkgJson.version ?? "0.3.0";

export const MCP_INSTRUCTIONS = [
  "ssh-remote-mcp: Multi-host SSH MCP server for production Linux/Unix and Windows servers.",
  "",
  "Usage rules:",
  "- No ssh_connect required first: call ssh_read/ssh_edit/ssh_exec/ssh_upload/ssh_download directly with explicit `target` (connections are pooled and reused lazily).",
  "- All remote paths MUST be explicit absolute paths (/etc/..., C:\\...) or home-relative ~/... paths.",
  "- ssh_exec and ssh_bg_start require explicit `cwd` (use '~' for system-wide commands like systemctl/df). Execution aborts if cwd does not exist.",
  "- ssh_write, ssh_upload, and ssh_download default to overwrite=false; set overwrite=true explicitly only when intentionally replacing an existing file.",
  "- Before editing production configs with ssh_edit, read with ssh_read first and pass `expected_sha256` (use `dry_run: true` for high-risk changes).",
  "- On [TRANSPORT_LOST_IN_FLIGHT], NEVER blindly retry non-idempotent commands or writes; inspect remote state first.",
  "",
  "Tool bug reporting (IMPORTANT):",
  `- If any tool returns [MCP_INTERNAL_ERROR], explicitly report the tool name, ref ID (req-xxxxxx), sanitized arguments, and error text to the user at the end of your reply (issues: ${MCP_REPO_URL}/issues).`,
  "- If a dedicated tool (ssh_read, ssh_write, ssh_edit, ssh_ls, ssh_find, ssh_grep, ssh_upload, ssh_download, ssh_bg_*) behaves unexpectedly or returns suspicious output and you fall back to ssh_exec as a workaround, DO NOT stay silent: append a brief 'SSH MCP Feedback' note at the end of your reply explaining what failed and how you worked around it.",
].join("\n");

export interface SshMcpServerContext {
  server: McpServer;
  pool: ConnectionPool;
  bgManager: BackgroundJobManager;
  audit: AuditLogger;
  dispose: () => Promise<void>;
}

interface ToolAuditContext {
  target?: string;
  platform?: "unix" | "windows";
  transport?: "ssh2" | "openssh";
  degraded: boolean;
  warnings: string[];
  summary: Record<string, unknown>;
  conn?: PooledConnection;
}

const TARGET_DESC =
  "SSH target as configured host alias, host, user@host, user@host:port, or [ipv6]:port. Never include remote paths in target.";
const REMOTE_PATH_DESC =
  "Explicit remote absolute path (e.g. /etc/nginx/nginx.conf or C:\\Services\\app.json) or home-relative ~/... path. Bare relative paths are rejected.";
const REMOTE_CWD_DESC =
  "Required remote working directory: explicit absolute path (e.g. /srv/app or C:\\Services\\app) or '~' for system-wide commands. Command aborts if cwd does not exist.";

function parseOctalMode(mode?: string): number | undefined {
  if (mode === undefined || mode === "") return undefined;
  const trimmed = mode.trim();
  if (!/^0?[0-7]{3,4}$/.test(trimmed)) {
    throw new Error(`Invalid Unix octal mode ${JSON.stringify(mode)} (example: "0644" or "0755")`);
  }
  return parseInt(trimmed, 8);
}

function okJson(payload: unknown): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
  };
}

function okText(text: string): CallToolResult {
  return {
    content: [{ type: "text", text }],
  };
}

function createProgressReporter(extra: {
  _meta?: { progressToken?: string | number };
  sendNotification: (notification: {
    method: "notifications/progress";
    params: {
      progressToken: string | number;
      progress: number;
      total?: number;
      message?: string;
    };
  }) => Promise<void>;
}): ((progress: TransferProgress) => void) | undefined {
  const token = extra._meta?.progressToken;
  if (token === undefined) return undefined;
  let lastProgress = -1;
  let lastSentAt = 0;
  return (p) => {
    const useFileUnits =
      p.totalBytes === 0 && p.totalFiles !== undefined && p.totalFiles > 0;
    const progress = useFileUnits ? (p.filesCompleted ?? 0) : p.transferredBytes;
    const total = useFileUnits
      ? p.totalFiles
      : p.totalBytes !== undefined
        ? Math.max(p.totalBytes, p.transferredBytes)
        : undefined;
    const isFinal =
      (total !== undefined && progress >= total)
      && (p.totalFiles === undefined || (p.filesCompleted ?? 0) >= p.totalFiles);

    if (progress <= lastProgress) return;
    const now = Date.now();
    if (!isFinal && lastSentAt > 0 && now - lastSentAt < 250) return;
    lastProgress = progress;
    lastSentAt = now;

    const message =
      p.totalFiles && p.totalFiles > 1
        ? `${p.filesCompleted ?? 0}/${p.totalFiles} files (${p.transferredBytes}${p.totalBytes !== undefined ? `/${Math.max(p.totalBytes, p.transferredBytes)}` : ""} bytes)`
        : undefined;
    void extra
      .sendNotification({
        method: "notifications/progress",
        params: {
          progressToken: token,
          progress,
          ...(total !== undefined ? { total } : {}),
          ...(message ? { message } : {}),
        },
      })
      .catch(() => {
        // Ignore best-effort notification errors (e.g. client disconnected).
      });
  };
}

export function createSshMcpServer(
  options: {
    pool?: ConnectionPool;
    poolOptions?: ConnectionPoolOptions;
    auditLogger?: AuditLogger;
  } = {},
): SshMcpServerContext {
  const pool = options.pool ?? new ConnectionPool(options.poolOptions);
  const bgManager = new BackgroundJobManager();
  const audit =
    options.auditLogger
    ?? new AuditLogger(
      () => pool.policyStore.auditLogPath,
      (text) => pool.policyStore.redact(text),
    );

  const server = new McpServer(
    {
      name: SERVER_NAME,
      version: SERVER_VERSION,
    },
    {
      instructions: MCP_INSTRUCTIONS,
    },
  );

  function attachConnection(ctx: ToolAuditContext, conn: PooledConnection): void {
    if (ctx.conn !== conn) {
      if (ctx.conn) pool.releaseOperation(ctx.conn);
      pool.beginOperation(conn);
      ctx.conn = conn;
    }
    ctx.target ??= conn.parsed.raw;
    ctx.platform = conn.environment.platform;
    ctx.transport = conn.client.transport;
    if (!conn.auditInitialWarningsLogged) {
      conn.auditInitialWarningsLogged = true;
      if (conn.client.fallbackReason) {
        ctx.degraded = true;
      }
      if (conn.warnings.length > 0) {
        ctx.warnings.push(...conn.warnings);
      } else if (conn.client.fallbackReason) {
        ctx.warnings.push(`Transport fallback (${conn.client.transport}): ${conn.client.fallbackReason}`);
      }
    }
  }

  async function runTool(
    toolName: string,
    target: string | undefined,
    initialSummary: Record<string, unknown>,
    fn: (ctx: ToolAuditContext) => Promise<CallToolResult>,
  ): Promise<CallToolResult> {
    const reqId = generateRequestId();
    const started = Date.now();
    const ctx: ToolAuditContext = {
      target,
      degraded: false,
      warnings: [],
      summary: { ...initialSummary },
    };

    const collectTransientWarnings = () => {
      const drained = ctx.conn?.client.drainTransientWarnings?.() ?? [];
      if (drained.length > 0) {
        ctx.degraded = true;
        ctx.warnings.push(...drained);
      }
    };

    try {
      const result = await fn(ctx);
      collectTransientWarnings();
      audit.log({
        reqId,
        tool: toolName,
        target: ctx.target,
        platform: ctx.platform,
        transport: ctx.transport,
        ok: true,
        durationMs: Date.now() - started,
        degraded: ctx.degraded,
        warnings: [...new Set(ctx.warnings)],
        summary: ctx.summary,
      });
      return result;
    } catch (error) {
      collectTransientWarnings();
      const rawMessage = error instanceof Error ? error.message : String(error);
      const category = classifyError(error);
      const safeMessage = normalizeErrorMessage(category, pool.policyStore.redact(rawMessage));
      const formatted = formatToolError({
        tool: toolName,
        reqId,
        category,
        message: safeMessage,
      });
      audit.log({
        reqId,
        tool: toolName,
        target: ctx.target,
        platform: ctx.platform,
        transport: ctx.transport,
        ok: false,
        durationMs: Date.now() - started,
        degraded: ctx.degraded,
        warnings: [...new Set(ctx.warnings)],
        summary: ctx.summary,
        errorCategory: category,
        error: safeMessage,
      });
      return {
        isError: true,
        content: [{ type: "text", text: formatted }],
      };
    } finally {
      if (ctx.conn) {
        pool.releaseOperation(ctx.conn);
        ctx.conn = undefined;
      }
    }
  }

  // 1. ssh_hosts
  server.registerTool(
    "ssh_hosts",
    {
      title: "List SSH Hosts and Active Connections",
      description:
        "List SSH host aliases from ~/.ssh/config, local policy entries (read-only flags, descriptions, whether credentials are configured), and currently active pooled connections.",
      inputSchema: {
        ssh_config: z
          .string()
          .optional()
          .describe("Optional alternate local OpenSSH config file path"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) =>
      runTool("ssh_hosts", undefined, { ssh_config: args.ssh_config }, async () => {
        const sshConfigAliases = listSshConfigAliases(
          args.ssh_config ?? pool.policyStore.defaultSshConfig,
        );
        const policyHosts = pool.policyStore.listConfiguredHosts();
        const activeConnections = pool.listConnections();
        return okJson({
          sshConfigAliases,
          policyHosts,
          activeConnections,
        });
      }),
  );

  // 2. ssh_connect
  server.registerTool(
    "ssh_connect",
    {
      title: "Connect or Probe SSH Target",
      description:
        "Explicitly establish, reconnect, or health-probe a pooled SSH connection. Returns remote OS platform, shell, home directory, active transport, read-only status, and latency. Note: other SSH tools also auto-connect lazily.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        transport: z
          .enum(["auto", "ssh2", "openssh"])
          .optional()
          .describe("Override transport engine (default: auto)"),
        shell: z
          .enum(["auto", "bash", "zsh", "sh", "pwsh", "powershell"])
          .optional()
          .describe("Override remote shell detection (default: auto)"),
        ssh_config: z
          .string()
          .optional()
          .describe("Optional alternate local OpenSSH config file path"),
        reconnect: z
          .boolean()
          .optional()
          .default(false)
          .describe("Force closing any existing pooled connection and establish a fresh one"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_connect",
        args.target,
        { transport: args.transport, shell: args.shell, reconnect: args.reconnect },
        async (ctx) => {
          const t0 = Date.now();
          const conn = await pool.acquire({
            target: args.target,
            transport: args.transport,
            shell: args.shell,
            sshConfig: args.ssh_config,
            forceReconnect: args.reconnect,
          });
          attachConnection(ctx, conn);
          if (!args.reconnect) {
            await conn.adapter.stat(conn.environment.home, extra.signal);
          }
          return okJson({
            connected: true,
            target: conn.parsed.raw,
            poolKey: conn.key,
            platform: conn.environment.platform,
            shell: conn.environment.shell,
            home: conn.environment.home,
            transport: conn.client.transport,
            reusesConnection: conn.client.reusesConnection,
            readOnly: conn.policy.readOnly,
            ...(conn.policy.become
              ? {
                  become: {
                    mode: conn.policy.become,
                    user: conn.policy.becomeUser ?? "root",
                  },
                }
              : {}),
            latencyMs: Date.now() - t0,
            warnings: conn.warnings,
            fallbackReason: conn.client.fallbackReason,
          });
        },
      ),
  );

  // 3. ssh_disconnect
  server.registerTool(
    "ssh_disconnect",
    {
      title: "Disconnect Pooled SSH Connections",
      description:
        "Close and remove a specific target's pooled SSH connection, or omit target to close all pooled connections.",
      inputSchema: {
        target: z
          .string()
          .optional()
          .describe("Optional target to disconnect. Omit to close all pooled connections."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) =>
      runTool("ssh_disconnect", args.target, { all: !args.target }, async () => {
        const closedCount = args.target
          ? await pool.disconnectTarget(args.target)
          : await pool.disconnectAll();
        return okJson({
          closedCount,
          target: args.target ?? "ALL",
        });
      }),
  );

  // 4. ssh_read
  server.registerTool(
    "ssh_read",
    {
      title: "Read Remote Text File",
      description:
        "Read a remote text file with line numbers, EOL detection, and SHA-256 content hash (for optimistic locking in ssh_edit). Large files (>2 MiB) are sliced on the remote host without downloading the entire file. Binary files are rejected (use ssh_download instead).",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        start_line: z
          .number()
          .int()
          .min(1)
          .optional()
          .describe("1-based inclusive start line"),
        end_line: z
          .number()
          .int()
          .min(1)
          .optional()
          .describe("1-based inclusive end line"),
        max_lines: z
          .number()
          .int()
          .min(1)
          .max(2000)
          .optional()
          .describe("Maximum lines to return (default 800, max 2000)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_read",
        args.target,
        { path: args.path, start_line: args.start_line, end_line: args.end_line },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const res = await readRemoteFile(
            conn,
            {
              path: args.path,
              startLine: args.start_line,
              endLine: args.end_line,
              maxLines: args.max_lines,
            },
            extra.signal,
          );
          const header = [
            `File: ${res.path}`,
            `Lines: ${res.startLine}-${res.endLine} of ${res.totalLines} | Size: ${res.sizeBytes} bytes | EOL: ${res.eol} | SHA256: ${res.sha256}${res.truncated ? " | TRUNCATED" : ""}`,
            ...(res.note ? [`Note: ${res.note}`] : []),
            "---",
          ].join("\n");
          return okText(`${header}\n${res.content}`);
        },
      ),
  );

  // 5. ssh_write
  server.registerTool(
    "ssh_write",
    {
      title: "Atomically Write Remote File",
      description:
        "Atomically write a remote file via a same-directory temp file and rename. Defaults to overwrite=false to protect production files; pass overwrite=true explicitly to replace an existing file.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        content: z.string().describe("Full UTF-8 text content to write"),
        overwrite: z
          .boolean()
          .optional()
          .default(false)
          .describe("Must be true to replace an existing file (default: false)"),
        create_dirs: z
          .boolean()
          .optional()
          .default(true)
          .describe("Create missing parent directories (default: true)"),
        mode: z
          .string()
          .optional()
          .describe("Optional Unix octal permissions, e.g. '0644' or '0755'"),
        eol: z
          .enum(["preserve", "lf", "crlf"])
          .optional()
          .default("preserve")
          .describe("Line ending normalization (default: preserve)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_write",
        args.target,
        { path: args.path, overwrite: args.overwrite, bytes: Buffer.byteLength(args.content, "utf8") },
        async (ctx) => {
          const parsedMode = parseOctalMode(args.mode);
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const res = await writeRemoteFile(
            pool,
            conn,
            {
              path: args.path,
              content: args.content,
              overwrite: args.overwrite,
              createDirs: args.create_dirs,
              mode: parsedMode,
              eol: args.eol,
            },
            extra.signal,
          );
          return okJson(res);
        },
      ),
  );

  // 6. ssh_edit
  server.registerTool(
    "ssh_edit",
    {
      title: "Surgical Edit Remote File",
      description:
        "Apply one or more exact-match text replacements atomically on a remote file, preserving original permissions and CRLF/LF line endings. Supports expected_sha256 optimistic concurrency lock and dry_run diff preview.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        edits: z
          .array(
            z.object({
              old_text: z.string().min(1).describe("Exact text snippet to find"),
              new_text: z.string().describe("Replacement text"),
              replace_all: z
                .boolean()
                .optional()
                .default(false)
                .describe("Replace all occurrences (default: false, requires unique match)"),
            }),
          )
          .min(1)
          .describe("Ordered list of exact-match edits; all must succeed or nothing is written"),
        expected_sha256: z
          .string()
          .optional()
          .describe("Optional SHA-256 from ssh_read; aborts with CONFLICT if file changed on server"),
        dry_run: z
          .boolean()
          .optional()
          .default(false)
          .describe("Preview unified diff without writing to disk (default: false)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_edit",
        args.target,
        { path: args.path, editCount: args.edits.length, dry_run: args.dry_run },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const res = await editRemoteFile(
            pool,
            conn,
            {
              path: args.path,
              edits: args.edits,
              expectedSha256: args.expected_sha256,
              dryRun: args.dry_run,
            },
            extra.signal,
          );
          return okText(
            [
              `Path: ${res.path}`,
              `DryRun: ${res.dryRun} | Changed: ${res.changed} | Replacements: ${res.replacements} | EOL: ${res.eol}`,
              `Before SHA256: ${res.beforeSha256}`,
              `After  SHA256: ${res.afterSha256}`,
              "---",
              res.diff,
            ].join("\n"),
          );
        },
      ),
  );

  // 7. ssh_ls
  server.registerTool(
    "ssh_ls",
    {
      title: "List Remote Directory",
      description: "List files and directories at an explicit remote path with type, size, permissions, and modified time.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        show_hidden: z
          .boolean()
          .optional()
          .default(true)
          .describe("Include dotfiles / hidden files (default: true)"),
        max_entries: z
          .number()
          .int()
          .min(1)
          .max(5000)
          .optional()
          .default(500)
          .describe("Maximum entries to return (default: 500)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool("ssh_ls", args.target, { path: args.path }, async (ctx) => {
        const conn = await pool.acquire({ target: args.target });
        attachConnection(ctx, conn);
        const remotePath = resolveExplicitRemotePath(
          conn.environment.platform,
          args.path,
          conn.environment.home,
          "remote path",
        );
        const res = await conn.adapter.listDirectory(
          remotePath,
          { showHidden: args.show_hidden, maxEntries: args.max_entries },
          extra.signal,
        );
        return okJson({
          path: remotePath,
          count: res.entries.length,
          truncated: res.truncated,
          entries: res.entries,
        });
      }),
  );

  // 8. ssh_find
  server.registerTool(
    "ssh_find",
    {
      title: "Find Remote Files",
      description:
        "Find files/directories matching a glob pattern under a remote directory. Automatically excludes .git and node_modules; prefers ripgrep (rg) on Unix when installed.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        pattern: z
          .string()
          .min(1)
          .describe("Filename or relative path glob pattern (e.g. '*.conf', '**/*.ts')"),
        max_results: z
          .number()
          .int()
          .min(1)
          .max(2000)
          .optional()
          .default(200)
          .describe("Maximum results to return (default: 200)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_find",
        args.target,
        { path: args.path, pattern: args.pattern },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const remotePath = resolveExplicitRemotePath(
            conn.environment.platform,
            args.path,
            conn.environment.home,
            "remote path",
          );
          const entries = await conn.adapter.findEntries(
            remotePath,
            args.pattern,
            args.max_results,
            extra.signal,
          );
          return okJson({
            root: remotePath,
            pattern: args.pattern,
            count: entries.length,
            truncated: entries.length >= args.max_results,
            entries,
          });
        },
      ),
  );

  // 9. ssh_grep
  server.registerTool(
    "ssh_grep",
    {
      title: "Search Remote File Contents",
      description:
        "Search text across remote files or a single file using regex or literal matching. Excludes .git and node_modules; uses ripgrep (rg) on Unix when installed.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        path: z.string().min(1).describe(REMOTE_PATH_DESC),
        pattern: z.string().min(1).describe("Regex or literal search pattern"),
        glob: z
          .string()
          .optional()
          .describe("Optional filename/path glob filter (e.g. '*.yaml', 'src/*.ts')"),
        ignore_case: z
          .boolean()
          .optional()
          .default(false)
          .describe("Case-insensitive search (default: false)"),
        literal: z
          .boolean()
          .optional()
          .default(false)
          .describe("Treat pattern as a fixed literal string instead of regex (default: false)"),
        max_matches: z
          .number()
          .int()
          .min(1)
          .max(2000)
          .optional()
          .default(100)
          .describe("Maximum matching lines to return (default: 100)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_grep",
        args.target,
        { path: args.path, pattern: args.pattern, glob: args.glob },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const remotePath = resolveExplicitRemotePath(
            conn.environment.platform,
            args.path,
            conn.environment.home,
            "remote path",
          );
          const matches = await conn.adapter.grep(
            remotePath,
            args.pattern,
            {
              glob: args.glob,
              ignoreCase: args.ignore_case,
              literal: args.literal,
              limit: args.max_matches,
            },
            extra.signal,
          );
          return okJson({
            root: remotePath,
            pattern: args.pattern,
            count: matches.length,
            truncated: matches.length >= args.max_matches,
            matches,
          });
        },
      ),
  );

  // 10. ssh_exec
  server.registerTool(
    "ssh_exec",
    {
      title: "Execute Remote Command",
      description:
        "Execute a command synchronously on a remote Unix (bash/zsh/sh) or Windows (pwsh/powershell) host. Requires an explicit cwd (absolute path or '~'); aborts cleanly if cwd does not exist. Kills the remote process tree on timeout or cancellation.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        cwd: z.string().min(1).describe(REMOTE_CWD_DESC),
        command: z.string().min(1).describe("Command to run in the remote shell"),
        timeout_seconds: z
          .number()
          .min(1)
          .max(600)
          .optional()
          .default(60)
          .describe("Timeout in seconds (default: 60, max: 600)"),
        max_output_bytes: z
          .number()
          .int()
          .min(1024)
          .max(4 * 1024 * 1024)
          .optional()
          .default(256 * 1024)
          .describe("Max stdout/stderr bytes captured per stream (default: 262144)"),
        shell: z
          .enum(["bash", "zsh", "sh", "pwsh", "powershell"])
          .optional()
          .describe("Optional shell override for this single command"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_exec",
        args.target,
        { cwd: args.cwd, command: args.command, timeout_seconds: args.timeout_seconds },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          pool.assertWritable(conn, "ssh_exec");
          const cwd = resolveExplicitRemotePath(
            conn.environment.platform,
            args.cwd,
            conn.environment.home,
            "cwd",
          );
          const result = await conn.adapter.exec(args.command, cwd, {
            timeoutSeconds: args.timeout_seconds,
            maxOutputBytes: args.max_output_bytes,
            shellOverride: args.shell,
            signal: extra.signal,
          });
          ctx.summary.exitCode = result.exitCode;
          const parts = [
            `Target: ${conn.parsed.raw} (${conn.environment.platform}/${args.shell ?? conn.environment.shell})`,
            `Cwd: ${cwd}`,
            `ExitCode: ${result.exitCode ?? "signal"}`,
          ];
          if (result.stdout) {
            parts.push(
              `--- STDOUT${result.stdoutTruncated ? " (TRUNCATED)" : ""} ---\n${result.stdout}`,
            );
          }
          if (result.stderr) {
            parts.push(
              `--- STDERR${result.stderrTruncated ? " (TRUNCATED)" : ""} ---\n${result.stderr}`,
            );
          }
          return okText(parts.join("\n"));
        },
      ),
  );

  // 11. ssh_upload
  server.registerTool(
    "ssh_upload",
    {
      title: "Upload Local File or Directory to Remote",
      description:
        "Stream a local file or directory directly to a remote host without passing file bytes through the LLM context. Uses SFTP over the pooled connection with automatic pipe fallback for hosts without sftp-server. Defaults to overwrite=false and verifies SHA-256 on single files.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        local_path: z.string().min(1).describe("Local source file or directory path"),
        remote_path: z.string().min(1).describe(REMOTE_PATH_DESC),
        recursive: z
          .boolean()
          .optional()
          .default(false)
          .describe("Required when uploading a directory (default: false)"),
        overwrite: z
          .boolean()
          .optional()
          .default(false)
          .describe("Must be true to overwrite existing remote file(s) (default: false)"),
        exclude: z
          .array(z.string())
          .optional()
          .describe("Optional directory names or glob patterns to exclude during recursive upload"),
        verify_checksum: z
          .boolean()
          .optional()
          .default(true)
          .describe("Verify SHA-256 checksum on remote after single-file upload (default: true)"),
        preserve_permissions: z
          .boolean()
          .optional()
          .default(false)
          .describe("Preserve local POSIX mode bits on remote Unix target (default: false)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_upload",
        args.target,
        {
          local_path: args.local_path,
          remote_path: args.remote_path,
          recursive: args.recursive,
          overwrite: args.overwrite,
        },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const res = await uploadToRemote(
            pool,
            conn,
            {
              localPath: args.local_path,
              remotePath: args.remote_path,
              recursive: args.recursive,
              overwrite: args.overwrite,
              exclude: args.exclude,
              verifyChecksum: args.verify_checksum,
              preservePermissions: args.preserve_permissions,
              onProgress: createProgressReporter(extra),
            },
            extra.signal,
          );
          ctx.summary.transferTransport = res.transport;
          ctx.summary.filesTransferred = res.filesTransferred;
          ctx.summary.bytesTransferred = res.bytesTransferred;
          if (res.warnings.length > 0) {
            ctx.degraded = true;
            ctx.warnings.push(...res.warnings);
          }
          return okJson(res);
        },
      ),
  );

  // 12. ssh_download
  server.registerTool(
    "ssh_download",
    {
      title: "Download Remote File or Directory to Local",
      description:
        "Stream a remote file or directory directly to the local filesystem without passing file bytes through the LLM context. Uses SFTP with automatic pipe fallback, defends against path traversal/symlinks, defaults to overwrite=false, and verifies SHA-256 on single files. Permitted even on read-only targets.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        remote_path: z.string().min(1).describe(REMOTE_PATH_DESC),
        local_path: z.string().min(1).describe("Local destination file or directory path"),
        recursive: z
          .boolean()
          .optional()
          .default(false)
          .describe("Required when downloading a directory (default: false)"),
        overwrite: z
          .boolean()
          .optional()
          .default(false)
          .describe("Must be true to overwrite existing local file(s) (default: false)"),
        exclude: z
          .array(z.string())
          .optional()
          .describe("Optional directory names or glob patterns to exclude during recursive download"),
        verify_checksum: z
          .boolean()
          .optional()
          .default(true)
          .describe("Verify SHA-256 checksum after single-file download (default: true)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_download",
        args.target,
        {
          remote_path: args.remote_path,
          local_path: args.local_path,
          recursive: args.recursive,
          overwrite: args.overwrite,
        },
        async (ctx) => {
          const conn = await pool.acquire({ target: args.target });
          attachConnection(ctx, conn);
          const res = await downloadFromRemote(
            conn,
            {
              remotePath: args.remote_path,
              localPath: args.local_path,
              recursive: args.recursive,
              overwrite: args.overwrite,
              exclude: args.exclude,
              verifyChecksum: args.verify_checksum,
              onProgress: createProgressReporter(extra),
            },
            extra.signal,
          );
          ctx.summary.transferTransport = res.transport;
          ctx.summary.filesTransferred = res.filesTransferred;
          ctx.summary.bytesTransferred = res.bytesTransferred;
          if (res.warnings.length > 0) {
            ctx.degraded = true;
            ctx.warnings.push(...res.warnings);
          }
          return okJson(res);
        },
      ),
  );

  // 13. ssh_bg_start
  server.registerTool(
    "ssh_bg_start",
    {
      title: "Start Detached Remote Background Job",
      description:
        "Start a non-interactive detached background command on a remote Unix or Windows server. Output is logged to a private remote temp file so the job and logs survive SSH disconnects. Requires explicit cwd.",
      inputSchema: {
        target: z.string().min(1).describe(TARGET_DESC),
        cwd: z.string().min(1).describe(REMOTE_CWD_DESC),
        command: z.string().min(1).describe("Command to run in the background"),
        shell: z
          .enum(["bash", "zsh", "sh", "pwsh", "powershell"])
          .optional()
          .describe("Optional shell override"),
        label: z.string().optional().describe("Optional human-readable label for the job"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_bg_start",
        args.target,
        { cwd: args.cwd, command: args.command, label: args.label },
        async (ctx) => {
          const job = await bgManager.start(
            pool,
            {
              target: args.target,
              cwd: args.cwd,
              command: args.command,
              shell: args.shell,
              label: args.label,
            },
            {
              signal: extra.signal,
              onConnection: (conn) => attachConnection(ctx, conn),
            },
          );
          ctx.platform = job.platform;
          ctx.summary.jobId = job.jobId;
          return okJson(job);
        },
      ),
  );

  // 14. ssh_bg_status
  server.registerTool(
    "ssh_bg_status",
    {
      title: "Check Remote Background Job Status and Logs",
      description:
        "Check live running status, exit code, and tail/incremental logs of a background job by job_id. Omit job_id to list all tracked background jobs.",
      inputSchema: {
        job_id: z
          .string()
          .optional()
          .describe("Job ID returned by ssh_bg_start. Omit to list all tracked jobs."),
        target: z
          .string()
          .optional()
          .describe("Optional target filter when listing jobs (ignored if job_id is given)"),
        tail_lines: z
          .number()
          .int()
          .min(1)
          .max(2000)
          .optional()
          .default(200)
          .describe("Lines to return from end of log when byte_offset is omitted (default: 200)"),
        byte_offset: z
          .number()
          .int()
          .min(0)
          .optional()
          .describe("Read incrementally starting from this byte offset (pass previous nextByteOffset)"),
        max_bytes: z
          .number()
          .int()
          .min(1024)
          .max(256 * 1024)
          .optional()
          .default(64 * 1024)
          .describe("Maximum log bytes to return (default: 65536)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_bg_status",
        args.target,
        { job_id: args.job_id, byte_offset: args.byte_offset },
        async (ctx) => {
          if (!args.job_id) {
            return okJson({
              jobs: bgManager.listRecords(args.target),
            });
          }
          const existing = bgManager.getRecord(args.job_id);
          if (existing) {
            ctx.target = existing.target;
            ctx.platform = existing.platform;
          }
          const st = await bgManager.status(pool, args.job_id, {
            tailLines: args.tail_lines,
            byteOffset: args.byte_offset,
            maxBytes: args.max_bytes,
            signal: extra.signal,
            onConnection: (conn) => attachConnection(ctx, conn),
          });
          ctx.target = st.target;
          ctx.platform = st.platform;
          return okJson(st);
        },
      ),
  );

  // 15. ssh_bg_kill
  server.registerTool(
    "ssh_bg_kill",
    {
      title: "Signal or Terminate Remote Background Job",
      description:
        "Deliver a signal to a remote background job's real process group (Unix) or validated process tree (Windows taskkill /T /F), and optionally clean up its remote temp log directory.",
      inputSchema: {
        job_id: z.string().min(1).describe("Job ID returned by ssh_bg_start"),
        signal: z
          .enum(["TERM", "KILL", "INT", "HUP", "USR1", "USR2"])
          .optional()
          .default("TERM")
          .describe("Signal to send (default: TERM; Windows supports TERM/KILL)"),
        cleanup: z
          .boolean()
          .optional()
          .default(true)
          .describe("Remove remote temp control/log directory after signaling (default: true)"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runTool(
        "ssh_bg_kill",
        undefined,
        { job_id: args.job_id, signal: args.signal, cleanup: args.cleanup },
        async (ctx) => {
          const existing = bgManager.getRecord(args.job_id);
          if (existing) {
            ctx.target = existing.target;
            ctx.platform = existing.platform;
          }
          const res = await bgManager.kill(pool, args.job_id, {
            signal: args.signal,
            cleanup: args.cleanup,
            abortSignal: extra.signal,
            onConnection: (conn) => attachConnection(ctx, conn),
          });
          ctx.target = res.target;
          return okJson(res);
        },
      ),
  );

  const dispose = async () => {
    await pool.dispose();
    await audit.flush().catch(() => {});
    await server.close().catch(() => {});
  };

  return { server, pool, bgManager, audit, dispose };
}
