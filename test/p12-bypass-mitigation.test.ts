import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assessBypassPosture, isolateCredentialsFromConfig, SecretVaultStore } from "../src/p12/bypass-mitigation.js";
import type { McpServerRecord } from "../src/p12/types.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-byp-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Milestone F: Direct-Upstream Bypass Mitigations & Secret Vault", () => {
  it("flags direct unrouted servers, duplicate bypass entries, inline credentials, and permissive config modes", () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, "{}");
    if (process.platform !== "win32") chmodSync(cfg, 0o644);

    const servers: McpServerRecord[] = [
      {
        id: "s1",
        name: "fs-protected",
        category: "filesystem",
        agentId: "antigravity",
        agentDisplayName: "Antigravity",
        configPath: cfg,
        transport: "stdio",
        transportSupportedForProtection: true,
        command: process.execPath,
        args: ["pincullis"],
        upstreamCommand: "/usr/bin/fs-mcp",
        upstreamArgs: ["--ws", dir],
        envKeys: [],
        tools: [],
        behindPincullis: true,
        pinned: true,
        locked: true,
        liveVerified: true,
        protectionStatus: "PROTECTED",
        statusReason: "ok",
        policyStatus: "configured",
        warnings: [],
        knownLimitations: [],
        source: "discovered",
      },
      {
        id: "s2",
        name: "fs-bypass",
        category: "filesystem",
        agentId: "cursor",
        agentDisplayName: "Cursor",
        configPath: cfg,
        transport: "stdio",
        transportSupportedForProtection: true,
        command: "/usr/bin/fs-mcp",
        args: ["--ws", dir],
        envKeys: [],
        tools: [],
        behindPincullis: false,
        pinned: false,
        locked: false,
        liveVerified: false,
        protectionStatus: "UNPROTECTED",
        statusReason: "direct",
        policyStatus: "missing",
        warnings: [],
        knownLimitations: [],
        source: "discovered",
      },
      {
        id: "s3",
        name: "api-leaky",
        category: "api-http",
        agentId: "cursor",
        agentDisplayName: "Cursor",
        configPath: cfg,
        transport: "stdio",
        transportSupportedForProtection: true,
        command: process.execPath,
        args: ["--token=SECRET1234567890"],
        envKeys: [],
        tools: [],
        behindPincullis: true,
        pinned: true,
        locked: true,
        liveVerified: true,
        protectionStatus: "PARTIALLY_PROTECTED",
        statusReason: "ok",
        policyStatus: "configured",
        warnings: [],
        knownLimitations: [],
        source: "discovered",
      },
    ];

    const report = assessBypassPosture(servers);
    expect(report.scoreLabel).toBe("EXPOSED");
    expect(report.directUnroutedCount).toBe(1);
    expect(report.duplicateDirectCount).toBe(1);
    expect(report.exposedCredentialsCount).toBe(1);
    if (process.platform !== "win32") expect(report.permissiveConfigCount).toBe(1);
    expect(report.residualRisks.length).toBeGreaterThan(0);
  });

  it("isolates literal env secrets out of IDE config into owner-only vault", () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, JSON.stringify({ mcpServers: { gh: { command: "npx", args: [], env: { GITHUB_TOKEN: "ghp_FAKE_CANARY_TOKEN_12345" } } } }, null, 2));
    const vault = new SecretVaultStore(join(dir, "state"));

    const res = isolateCredentialsFromConfig(cfg, "gh", vault);
    expect(res.isolatedKeys).toEqual(["GITHUB_TOKEN"]);
    expect(readFileSync(cfg, "utf8")).not.toContain("ghp_FAKE_CANARY_TOKEN_12345");
    expect(readFileSync(cfg, "utf8")).toContain("<vault:");
    expect(vault.getValues(res.refId).GITHUB_TOKEN).toBe("ghp_FAKE_CANARY_TOKEN_12345");
  });
});
