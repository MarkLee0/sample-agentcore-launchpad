/**
 * Typed client of `GET /api/mcp/connect` (`routers/mcp_connect.py`): how to reach this
 * console's companion MCP server. Read-only and hub-global; every signed-in account
 * reads it, and only an administrator gets `setup` (key ids, never a key).
 */
import { getJson } from "../api";

export interface McpEntry {
  /** `platform`, `adlc` or `all` (both catalogs on one endpoint) */
  name: "platform" | "adlc" | "all";
  url: string;
}

export interface McpConnect {
  enabled: boolean;
  base_url: string | null;
  entries: McpEntry[];
  tokens_url: string | null;
  metadata_url: string | null;
  /** SSO-linked accounts can sign in too (their IdP is allow-listed on the backend) */
  sso_accounts: boolean;
  you: { username: string; can_sign_in: boolean };
  setup?: {
    assertion_key_ids: string[];
    assertion_enabled: boolean;
    redirect_uris: string[];
    sso_providers: string[];
  };
}

export const mcpConnectApi = {
  get: () => getJson<McpConnect>("/api/mcp/connect"),
};
