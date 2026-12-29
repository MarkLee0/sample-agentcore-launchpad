import type { McpEntry } from "../../../lib/api/mcpConnect";

/** The Kiro `mcp.json` block for the two catalogs (remote servers sign in with OAuth). */
export function kiroConfig(entries: McpEntry[]): string {
  const servers: Record<string, { url: string }> = {};
  for (const e of entries) {
    if (e.name === "all") continue;
    servers[`launchpad-${e.name}`] = { url: e.url };
  }
  return JSON.stringify({ mcpServers: servers }, null, 2);
}

/** The same block for Kiro Web or CI, which send a personal access token instead. */
export function kiroTokenConfig(entries: McpEntry[]): string {
  const servers: Record<string, { url: string; headers: Record<string, string> }> = {};
  for (const e of entries) {
    if (e.name === "all") continue;
    servers[`launchpad-${e.name}`] = { url: e.url, headers: { Authorization: "Bearer ${LAUNCHPAD_MCP_TOKEN}" } };
  }
  return JSON.stringify({ mcpServers: servers }, null, 2);
}
