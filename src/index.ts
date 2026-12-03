#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createSshMcpServer, SERVER_NAME, SERVER_VERSION } from "./server.js";

async function main(): Promise<void> {
  const ctx = createSshMcpServer();
  const transport = new StdioServerTransport();

  let shuttingDown = false;
  const shutdown = async (reason: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (process.env.SSH_REMOTE_MCP_DEBUG === "1") {
      process.stderr.write(`[${SERVER_NAME}] shutting down (${reason})\n`);
    }
    try {
      await ctx.dispose();
    } catch (error) {
      process.stderr.write(
        `[${SERVER_NAME}] error during shutdown: ${error instanceof Error ? error.message : String(error)}\n`,
      );
    }
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.stdin.on("close", () => void shutdown("stdin-close"));

  await ctx.server.connect(transport);
  if (process.env.SSH_REMOTE_MCP_DEBUG === "1") {
    process.stderr.write(`[${SERVER_NAME}] v${SERVER_VERSION} ready on stdio\n`);
  }
}

main().catch((error) => {
  process.stderr.write(
    `[${SERVER_NAME}] fatal startup error: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`,
  );
  process.exit(1);
});
