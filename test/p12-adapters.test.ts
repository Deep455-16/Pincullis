import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { AgentAdapterRegistry } from "../src/p12/adapters.js";
import { loadManifest } from "../src/manifest.js";
import { createLock } from "../src/lock.js";
import { stringify } from "yaml";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-adp-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12 AgentAdapterRegistry", () => {
  it("registers all 4 built-in IDE adapters plus custom adapter", () => {
    const reg = new AgentAdapterRegistry();
    const ids = reg.list().map((a) => a.id);
    expect(ids).toEqual(expect.arrayContaining(["antigravity", "cursor", "claude-desktop", "vscode", "custom"]));
  });

  it("discovers configs across simulated home/cwd for Antigravity, Cursor, Claude Desktop, and VS Code", () => {
    const root = makeTmp();
    const home = join(root, "home");
    const cwd = join(root, "proj");
    mkdirSync(join(home, ".gemini", "config"), { recursive: true });
    mkdirSync(join(home, ".cursor"), { recursive: true });
    mkdirSync(join(home, "Library", "Application Support", "Claude"), { recursive: true });
    mkdirSync(join(cwd, ".vscode"), { recursive: true });

    writeFileSync(
      join(home, ".gemini", "config", "mcp_config.json"),
      JSON.stringify({
        mcpServers: {
          fs: { command: process.execPath, args: ["-v"], env: { API_TOKEN: "secret-val" } },
        },
      }),
    );
    writeFileSync(
      join(home, ".cursor", "mcp.json"),
      JSON.stringify({
        mcpServers: {
          db: { command: "npx", args: ["-y", "pg-mcp@1.0.0"] },
        },
      }),
    );
    writeFileSync(
      join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      JSON.stringify({
        mcpServers: {
          remote: { url: "https://example.com/mcp?api_key=should-redact" },
        },
      }),
    );
    writeFileSync(
      join(cwd, ".vscode", "mcp.json"),
      JSON.stringify({
        servers: {
          git: { type: "stdio", command: "npx", args: ["-y", "git-mcp@1.2.3"] },
        },
      }),
    );

    const reg = new AgentAdapterRegistry();
    const discovered = reg.discoverAll({ home, cwd, platform: "darwin", env: {} });
    const byId = new Map(discovered.map((d) => [d.record.id, d]));

    expect(byId.get("antigravity")!.record.installed).toBe(true);
    expect(byId.get("antigravity")!.servers[0].envKeys).toEqual(["API_TOKEN"]);
    expect(JSON.stringify(byId.get("antigravity")!.servers)).not.toContain("secret-val");

    expect(byId.get("cursor")!.record.installed).toBe(true);
    expect(byId.get("cursor")!.servers[0].name).toBe("db");

    expect(byId.get("claude-desktop")!.record.installed).toBe(true);
    expect(byId.get("claude-desktop")!.servers[0].transport).toBe("streamable-http");
    expect(byId.get("claude-desktop")!.servers[0].endpoint).not.toContain("should-redact");

    expect(byId.get("vscode")!.record.installed).toBe(true);
    expect(byId.get("vscode")!.servers[0].name).toBe("git");
  });

  it("handles missing, corrupted, and malformed config files gracefully", () => {
    const dir = makeTmp();
    const reg = new AgentAdapterRegistry();
    const custom = reg.get("custom")!;

    const missing = custom.readServers(join(dir, "does-not-exist.json"));
    expect(missing.config.exists).toBe(false);
    expect(missing.servers).toEqual([]);

    const corruptPath = join(dir, "corrupt.json");
    writeFileSync(corruptPath, "{not-valid-json");
    const corrupt = custom.readServers(corruptPath);
    expect(corrupt.config.exists).toBe(true);
    expect(corrupt.config.parseError).toContain("invalid JSON");
    expect(corrupt.servers).toEqual([]);

    const arrayRoot = join(dir, "array.json");
    writeFileSync(arrayRoot, "[]");
    const arr = custom.readServers(arrayRoot);
    expect(arr.config.parseError).toContain("must be a JSON object");
  });

  it("supports registering a custom agent and running preview, protect activation, concurrent-edit detection, and rollback", async () => {
    const dir = makeTmp();
    const cfgPath = join(dir, "my-agent.json");
    const manifestPath = join(dir, "pincullis.yaml");
    const tinyScript = join(dir, "tiny.mjs");
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
    writeFileSync(
      tinyScript,
      `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "tiny", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object" } }] }));
await s.connect(new StdioServerTransport());
`,
    );
    writeFileSync(
      manifestPath,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          tiny: { command: process.execPath, args: [tinyScript], env_allow: [], tools: {} },
        },
      }),
    );
    await createLock(loadManifest(manifestPath));

    writeFileSync(
      cfgPath,
      JSON.stringify({ mcpServers: { tiny: { command: process.execPath, args: [tinyScript] } } }, null, 2),
    );

    const reg = new AgentAdapterRegistry();
    const adapter = reg.registerCustomAgent({
      id: "my-custom-ide",
      displayName: "My Custom IDE",
      configPath: cfgPath,
      configFormat: "json-mcpServers",
      supportedTransports: ["stdio"],
    });

    const preview = await adapter.previewMigration({
      configPath: cfgPath,
      serverName: "tiny",
      manifestPath,
      cwd: dir,
      lock: false,
      verify: true,
    });
    expect(preview.dryRun).toBe(true);
    expect(preview.diff).toContain("tiny");

    const activated = await adapter.activateProtection({
      configPath: cfgPath,
      serverName: "tiny",
      manifestPath,
      cwd: dir,
      lock: false,
      verify: true,
    });
    expect(activated.status).toBe("PROTECTED");
    expect(activated.backupId).toBeDefined();

    // Concurrent edit detection blocks rollback when config is modified externally.
    const modified = JSON.parse(
      `{"mcpServers":{"tiny":{"command":"${process.execPath.replace(/\\/g, "\\\\")}","args":["tampered.mjs"]}}}`,
    );
    const originalAfterProtect = JSON.parse(
      (await import("node:fs")).readFileSync(cfgPath, "utf8"),
    );
    writeFileSync(cfgPath, JSON.stringify(modified, null, 2));
    await expect(
      adapter.rollbackConfiguration({ configPath: cfgPath, serverName: "tiny", backupId: activated.backupId, cwd: dir }),
    ).rejects.toThrow();

    // Restore protected content so rollback succeeds cleanly.
    writeFileSync(cfgPath, JSON.stringify(originalAfterProtect, null, 2));
    const rolledBack = await adapter.rollbackConfiguration({
      configPath: cfgPath,
      serverName: "tiny",
      backupId: activated.backupId,
      cwd: dir,
    });
    expect(rolledBack.status).toBe("UNPROTECTED");
  });
});
