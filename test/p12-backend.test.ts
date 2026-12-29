import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { PincullisDesktopBackend } from "../src/p12/backend.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-be-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12 PincullisDesktopBackend", () => {
  it("runs system check, engine status, discovery, overview, settings, and refuses unconfirmed activation", async () => {
    const root = makeTmp();
    const home = join(root, "home");
    const stateDir = join(root, "state");
    mkdirSync(join(home, ".cursor"), { recursive: true });
    writeFileSync(
      join(home, ".cursor", "mcp.json"),
      JSON.stringify({
        mcpServers: {
          fs: { command: process.execPath, args: ["server.js"], env: { MY_TOKEN: "secret" } },
        },
      }),
    );

    const backend = new PincullisDesktopBackend({ stateDir, home, cwd: root });
    try {
      const info = backend.getApplicationInfo();
      expect(info.name).toBe("Pincullis Desktop");
      expect(info.limitations.length).toBeGreaterThan(0);

      const sys = backend.getSystemCheck();
      expect(sys.ok).toBe(true);

      const eng = backend.getEngineStatus();
      expect(eng.supportedTransports.find((t) => t.type === "stdio")?.supported).toBe(true);
      expect(eng.supportedTransports.find((t) => t.type === "streamable-http")?.supported).toBe(false);
      expect(eng.supportedTransports.find((t) => t.type === "sse")?.supported).toBe(false);

      const overview = await backend.getOverview();
      expect(overview.mcpServerCount).toBe(1);
      expect(overview.unprotectedServers).toBe(1);

      const updatedSettings = backend.updateSettings({ theme: "dark", firstRunStep: 3 });
      expect(updatedSettings.theme).toBe("dark");
      expect(updatedSettings.firstRunStep).toBe(3);

      // Must reject activateProtection without confirm: true
      await expect(
        backend.activateProtection({
          configPath: join(home, ".cursor", "mcp.json"),
          serverName: "fs",
          confirm: false,
        }),
      ).rejects.toThrow(/confirmation/);

      // Must reject unknown RPC method
      await expect(backend.dispatch("execShell", { cmd: "id" })).rejects.toThrow(/unsupported management method/);
    } finally {
      await backend.shutdown();
    }
  });

  it("adds a manual stdio server, probes tools, generates/validates/saves policy, and activates + restores", async () => {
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
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "read_text_file", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } }] }));
await s.connect(new StdioServerTransport());
`,
    );
    const cfgPath = join(root, "client.json");
    writeFileSync(cfgPath, JSON.stringify({ mcpServers: { srv: { command: process.execPath, args: [script] } } }, null, 2));

    const backend = new PincullisDesktopBackend({ stateDir, home: root, cwd: root });
    try {
      const added = await backend.addMcpServer({
        displayName: "srv",
        agentId: "custom",
        transport: "stdio",
        command: process.execPath,
        args: [script],
        cwd: root,
        probeLive: true,
        configPath: cfgPath,
      });
      expect(added.server.tools.map((t) => t.name)).toEqual(["read_text_file"]);

      const strictGen = backend.generatePolicy({
        serverName: "srv",
        command: process.execPath,
        args: [script],
        preset: "strict",
        workspacePaths: [root],
        tools: added.server.tools,
      });
      expect(strictGen.validation.valid).toBe(true);
      expect(strictGen.visual.sandboxMode).toBe("required");

      const gen = backend.generatePolicy({
        serverName: "srv",
        command: process.execPath,
        args: [script],
        preset: "balanced",
        workspacePaths: [root],
        tools: added.server.tools,
      });
      expect(gen.validation.valid).toBe(true);

      const manifestPath = join(root, "pincullis.yaml");
      const snap = backend.savePolicy({ manifestPath, yaml: gen.yaml, preset: "balanced", reason: "initial" });
      expect(snap.snapshotId).toMatch(/^pol-/);

      const act = await backend.activateProtection({
        configPath: cfgPath,
        serverName: "srv",
        manifestPath,
        lock: true,
        verify: false,
        confirm: true,
      });
      expect(act.status).toBe("PROTECTED");

      const restored = await backend.deactivateProtection({
        configPath: cfgPath,
        serverName: "srv",
        backupId: act.backupId,
        confirm: true,
      });
      expect(restored.status).toBe("UNPROTECTED");
    } finally {
      await backend.shutdown();
    }
  });
});
