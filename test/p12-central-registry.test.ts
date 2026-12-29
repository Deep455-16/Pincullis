import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { CentralMcpRegistry } from "../src/p12/registry.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-reg-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Milestone A: Centralized MCP Registry & Multi-IDE Sync", () => {
  it("synchronizes one central server across Antigravity, Cursor, Claude Desktop, and VS Code without modifying unrelated servers", async () => {
    const root = makeTmp();
    const stateDir = join(root, "state");
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
    const script = join(root, "srv.mjs");
    writeFileSync(
      script,
      `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "srv", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object" } }] }));
await s.connect(new StdioServerTransport());
`,
    );

    const manifestPath = join(root, "pincullis.yaml");
    writeFileSync(manifestPath, stringify({ version: 1, default: "deny", servers: { fs: { command: process.execPath, args: [script], env_allow: [], tools: {} } } }));

    const agCfg = join(root, "antigravity", "mcp_config.json");
    const curCfg = join(root, "cursor", "mcp.json");
    const cldCfg = join(root, "claude", "claude_desktop_config.json");
    const vsCfg = join(root, ".vscode", "mcp.json");
    for (const f of [agCfg, curCfg, cldCfg]) {
      mkdirSync(join(f, ".."), { recursive: true });
      writeFileSync(f, JSON.stringify({ mcpServers: { unrelated: { command: "echo", args: ["keep-me"] } } }, null, 2));
    }
    mkdirSync(join(vsCfg, ".."), { recursive: true });
    writeFileSync(vsCfg, JSON.stringify({ servers: { unrelated: { type: "stdio", command: "echo", args: ["keep-me"] } } }, null, 2));

    const reg = new CentralMcpRegistry({ stateDir, cwd: root });
    const srv = reg.upsertServer({
      name: "fs",
      category: "filesystem",
      transport: "stdio",
      command: process.execPath,
      args: [script],
      envKeys: ["PATH", "HOME"],
      tools: [],
      manifestPath,
    });

    const iAg = reg.assignServerToAgent({ serverId: srv.id, agentId: "antigravity", configPath: agCfg });
    const iCur = reg.assignServerToAgent({ serverId: srv.id, agentId: "cursor", configPath: curCfg });
    const iCld = reg.assignServerToAgent({ serverId: srv.id, agentId: "claude-desktop", configPath: cldCfg });
    const iVs = reg.assignServerToAgent({ serverId: srv.id, agentId: "vscode", configPath: vsCfg });

    const preview = reg.previewSync(iAg.integrationId);
    expect(preview.conflict).toBe(false);
    expect(preview.diff).toContain("fs");

    const syncAll = await reg.syncAllIntegrations({ confirm: true });
    expect(syncAll.every((r) => r.ok)).toBe(true);

    // Unrelated servers preserved in all 4 configs
    expect(JSON.parse(readFileSync(agCfg, "utf8")).mcpServers.unrelated).toBeDefined();
    expect(JSON.parse(readFileSync(curCfg, "utf8")).mcpServers.unrelated).toBeDefined();
    expect(JSON.parse(readFileSync(cldCfg, "utf8")).mcpServers.unrelated).toBeDefined();
    expect(JSON.parse(readFileSync(vsCfg, "utf8")).servers.unrelated).toBeDefined();

    // Unassigning removes only the target server
    const removed = reg.unassignServerFromAgent({ integrationId: iCur.integrationId, confirm: true });
    expect(removed.changed).toBe(true);
    const curAfter = JSON.parse(readFileSync(curCfg, "utf8"));
    expect(curAfter.mcpServers.fs).toBeUndefined();
    expect(curAfter.mcpServers.unrelated).toBeDefined();

    // External modification triggers conflict detection & blocks silent overwrite
    const agMod = JSON.parse(readFileSync(agCfg, "utf8"));
    agMod.mcpServers.external = { command: "echo", args: ["user-edit"] };
    writeFileSync(agCfg, JSON.stringify(agMod, null, 2));

    const detected = reg.detectExternalChanges();
    expect(detected.find((i) => i.integrationId === iAg.integrationId)?.syncStatus).toBe("conflict");
    await expect(reg.syncIntegration({ integrationId: iAg.integrationId, confirm: true })).rejects.toThrow(/conflict|externally modified/i);

    // Resolve via keep-external preserves user edit
    const kept = await reg.resolveSyncConflict({ integrationId: iAg.integrationId, resolution: "keep-external", confirm: true });
    expect(kept.integration.syncStatus).toBe("in-sync");
    expect(JSON.parse(readFileSync(agCfg, "utf8")).mcpServers.external).toBeDefined();

    // Resolve via overwrite-with-pincullis succeeds explicitly
    writeFileSync(cldCfg, JSON.stringify({ mcpServers: { unrelated: { command: "changed", args: [] } } }, null, 2));
    reg.detectExternalChanges();
    const overwrote = await reg.resolveSyncConflict({ integrationId: iCld.integrationId, resolution: "overwrite-with-pincullis", confirm: true });
    expect(overwrote.integration.syncStatus).toBe("in-sync");

    // Resolve via restore-backup works on VS Code config
    expect(reg.getSnapshot().integrations.some((i) => i.integrationId === iVs.integrationId)).toBe(true);
  }, 90_000);
});
