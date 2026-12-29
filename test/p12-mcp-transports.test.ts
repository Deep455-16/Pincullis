import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { DesktopStateStore, importMcpConfiguration, inferMcpCategory } from "../src/p12/mcp.js";
import { TransportRegistry } from "../src/p12/transports.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-tr-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12 TransportRegistry & MCP management", () => {
  it("infers all 9 MCP server categories", () => {
    expect(inferMcpCategory({ name: "filesystem", command: "npx", args: ["@modelcontextprotocol/server-filesystem@2.6.0"] })).toBe("filesystem");
    expect(inferMcpCategory({ name: "browser", command: "npx", args: ["playwright-mcp@1.0.0"] })).toBe("browser");
    expect(inferMcpCategory({ name: "pg", command: "npx", args: ["postgres-mcp@1.0.0"] })).toBe("database");
    expect(inferMcpCategory({ name: "gh", command: "npx", args: ["@modelcontextprotocol/server-github@1.0.0"] })).toBe("github");
    expect(inferMcpCategory({ name: "repo", command: "npx", args: ["server-git@1.0.0"] })).toBe("git");
    expect(inferMcpCategory({ name: "infra", command: "npx", args: ["terraform-mcp@1.0.0"] })).toBe("cloud");
    expect(inferMcpCategory({ name: "term", command: "npx", args: ["terminal-mcp@1.0.0"] })).toBe("terminal");
    expect(inferMcpCategory({ name: "rest", endpoint: "https://api.example.com/mcp" })).toBe("api-http");
    expect(inferMcpCategory({ name: "notes", command: "node", args: ["notes.js"] })).toBe("custom");
  });

  it("validates stdio configs and rejects command injection / shell wrappers", () => {
    const reg = new TransportRegistry();
    const stdio = reg.get("stdio");

    const ok = stdio.validateConfig({ transport: "stdio", command: process.execPath, args: ["server.js"] });
    expect(ok.valid).toBe(true);
    expect(ok.supportedForProtection).toBe(true);

    const shellC = stdio.validateConfig({ transport: "stdio", command: "sh", args: ["-c", "echo evil"] });
    expect(shellC.valid).toBe(false);
    expect(shellC.errors.join(" ")).toContain("command injection");

    const chained = stdio.validateConfig({ transport: "stdio", command: process.execPath, args: ["a.js; rm -rf /"] });
    expect(chained.valid).toBe(false);

    const cmdC = stdio.validateConfig({ transport: "stdio", command: "cmd.exe", args: ["/c", "dir"] });
    expect(cmdC.valid).toBe(false);

    const nullByte = stdio.validateConfig({ transport: "stdio", command: "node\0evil", args: [] });
    expect(nullByte.valid).toBe(false);
  });

  it("discovers tools live from a local stdio MCP server", async () => {
    const dir = makeTmp();
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
    const script = join(dir, "probe-server.mjs");
    writeFileSync(
      script,
      `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "probe", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: [
    { name: "read_text_file", description: "Read a file", inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] } },
    { name: "delete_file", description: "Delete a file", inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] } },
  ],
}));
await s.connect(new StdioServerTransport());
`,
    );

    const reg = new TransportRegistry();
    const res = await reg.get("stdio").inspectLive({ transport: "stdio", command: process.execPath, args: [script], cwd: dir }, 10_000);
    expect(res.ok).toBe(true);
    expect(res.tools.map((t) => t.name)).toEqual(["read_text_file", "delete_file"]);
    expect(res.tools[0].riskHint).toBe("read");
    expect(res.tools[1].riskHint).toBe("destructive");
  });

  it("classifies Streamable HTTP and Legacy SSE as UNSUPPORTED / UNPROTECTED and enforces TLS/no-creds", async () => {
    const reg = new TransportRegistry();
    for (const type of ["streamable-http", "sse"] as const) {
      const adapter = reg.get(type);
      expect(adapter.supportedForProtection).toBe(false);

      const httpsOk = adapter.validateConfig({ transport: type, endpoint: "https://mcp.example.com/v1" });
      expect(httpsOk.valid).toBe(true);
      expect(httpsOk.protectionLabel).toBe("UNSUPPORTED / UNPROTECTED");

      const httpRemote = adapter.validateConfig({ transport: type, endpoint: "http://mcp.example.com/v1" });
      expect(httpRemote.valid).toBe(false);

      const withCreds = adapter.validateConfig({ transport: type, endpoint: "https://user:pass@mcp.example.com/v1" });
      expect(withCreds.valid).toBe(false);

      const live = await adapter.inspectLive({ transport: type, endpoint: "https://mcp.example.com/v1" }, 1000);
      expect(live.ok).toBe(false);
    }
  });

  it("imports JSON and YAML configurations with preview, duplicate detection, and secret redaction", () => {
    const jsonRaw = JSON.stringify({
      mcpServers: {
        fs: { command: process.execPath, args: ["--token=super-secret-value"], env: { SECRET_KEY: "do-not-expose" } },
        remote: { url: "https://api.example.com/sse?token=url-secret" },
      },
    });
    const resJson = importMcpConfiguration({ content: jsonRaw, format: "json", dryRun: true }, new Set(["fs"]));
    expect(resJson.servers).toHaveLength(2);
    expect(resJson.duplicateCount).toBe(1);
    expect(resJson.servers[0].envKeys).toEqual(["SECRET_KEY"]);
    expect(JSON.stringify(resJson.servers[0].argsRedacted)).not.toContain("super-secret-value");
    expect(resJson.servers[1].supportedForProtection).toBe(false);
    expect(resJson.servers[1].endpoint).not.toContain("url-secret");

    const yamlRaw = stringify({
      version: 1,
      default: "deny",
      servers: {
        myfs: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "."],
          env_allow: ["PATH"],
          tools: {},
        },
      },
    });
    const resYaml = importMcpConfiguration({ content: yamlRaw, format: "yaml", dryRun: true });
    expect(resYaml.errors).toEqual([]);
    expect(resYaml.servers[0].name).toBe("myfs");
    expect(resYaml.servers[0].category).toBe("filesystem");

    const badJson = importMcpConfiguration({ content: "{broken", format: "json" });
    expect(badJson.errors.length).toBeGreaterThan(0);
  });

  it("persists desktop state atomically", () => {
    const dir = makeTmp();
    const stateDir = join(dir, "state");
    mkdirSync(stateDir, { recursive: true });
    const store = new DesktopStateStore(stateDir);
    const state = store.load();
    state.settings.theme = "dark";
    store.save(state);
    expect(store.load().settings.theme).toBe("dark");
  });
});
