import { describe, expect, it } from "vitest";

import { kiroConfig, kiroTokenConfig } from "./mcpConfig";

const entries = [
  { name: "platform" as const, url: "https://lp.example.com/mcp/platform" },
  { name: "adlc" as const, url: "https://lp.example.com/mcp/adlc" },
  { name: "all" as const, url: "https://lp.example.com/mcp" },
];

describe("kiroConfig", () => {
  it("lists the two catalogs by URL only (Kiro signs in with OAuth)", () => {
    expect(JSON.parse(kiroConfig(entries))).toEqual({
      mcpServers: {
        "launchpad-platform": { url: "https://lp.example.com/mcp/platform" },
        "launchpad-adlc": { url: "https://lp.example.com/mcp/adlc" },
      },
    });
  });

  it("puts a token placeholder, never a token, in the header variant", () => {
    const cfg = JSON.parse(kiroTokenConfig(entries));
    expect(cfg.mcpServers["launchpad-adlc"].headers.Authorization).toBe("Bearer ${LAUNCHPAD_MCP_TOKEN}");
    expect(Object.keys(cfg.mcpServers)).toEqual(["launchpad-platform", "launchpad-adlc"]);
  });
});
