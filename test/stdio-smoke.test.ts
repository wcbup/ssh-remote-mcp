import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { describe, expect, it } from "vitest";

const DIST_ENTRY = resolve("dist/index.js");

describe.skipIf(!existsSync(DIST_ENTRY))("Compiled dist/index.js stdio MCP smoke test", () => {
  it("starts over stdio without corrupting stdout, lists all 15 tools, calls ssh_hosts, and exits cleanly", async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [DIST_ENTRY],
      env: {
        ...process.env,
        SSH_REMOTE_MCP_AUDIT_LOG: "off",
      },
    });
    const client = new McpClient({ name: "stdio-smoke-client", version: "1.0.0" });
    try {
      await client.connect(transport);
      const instructions = client.getInstructions();
      expect(instructions).toContain("MCP_INTERNAL_ERROR");
      expect(instructions).toContain("SSH MCP Feedback");

      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(15);

      const hostsRes = await client.callTool({ name: "ssh_hosts", arguments: {} });
      expect(hostsRes.isError).not.toBe(true);
      const text = (hostsRes.content as Array<{ text?: string }>).map((c) => c.text ?? "").join("");
      const parsed = JSON.parse(text);
      expect(Array.isArray(parsed.sshConfigAliases)).toBe(true);
      expect(Array.isArray(parsed.activeConnections)).toBe(true);
    } finally {
      await client.close();
    }
  }, 15_000);
});
