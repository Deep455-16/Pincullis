import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { EvidenceChain, GENESIS_HASH, verifyEvidenceLog } from "../src/detect.js";
import { checkTool, createLock, readLock } from "../src/lock.js";
import { loadManifest, type ToolPolicy } from "../src/manifest.js";
import { SharedFsReplayBackend } from "../src/p9/replay.js";
import { generateGatewayKeyPair, signPayload } from "../src/p9/types.js";
import { AgentAdapterRegistry } from "../src/p12/adapters.js";
import { GatewaySupervisor } from "../src/p12/gateway.js";
import { importMcpConfiguration } from "../src/p12/mcp.js";
import { collectAuditStatus, collectSecurityEvents } from "../src/p12/monitoring.js";
import { PolicyHistoryStore, validatePolicyYaml } from "../src/p12/policy-editor.js";
import { defaultTransportRegistry } from "../src/p12/transports.js";
import { UPDATE_SIGNATURE_DOMAIN, verifyUpdateManifest } from "../src/p12/updates.js";
import { verifyServerProtection } from "../src/p12/verify.js";
import { canonicalizeDarwinSystemRoot, decide, extractWithheldEnvSecrets, globToRegExp, matchesPolicyGlob } from "../src/policy.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-mat-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12.8 Security Test Matrix (30 cases)", () => {
  it("01. Allowed filesystem operation", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "ws"));
    writeFileSync(join(dir, "ws", "ok.txt"), "hello");
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: ["**/.env"], hosts: [] } };
    expect("args" in decide(pol, "r", { path: "./ws/ok.txt" }, dir)).toBe(true);
  });

  it("02. Denied filesystem operation", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "ws"));
    writeFileSync(join(dir, "ws", ".env"), "SECRET=1");
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: ["**/.env"], hosts: [] } };
    const d = decide(pol, "r", { path: "./ws/.env" }, dir);
    expect("block" in d && d.block.rule).toBe("r.deny.paths[0]");
  });

  it("03. Outside-workspace operation", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "ws"));
    mkdirSync(join(dir, "out"));
    writeFileSync(join(dir, "out", "secret.txt"), "secret");
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    const d = decide(pol, "r", { path: join(dir, "out", "secret.txt") }, dir);
    expect("block" in d && d.block.rule).toBe("r.allow.paths");
  });

  it("04. Path traversal", () => {
    const dir = makeTmp();
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    const d = decide(pol, "r", { path: "./ws/../out/secret.txt" }, dir);
    expect("block" in d && d.block.rule).toBe("r.path.traversal");
  });

  it("05. Symlink escape", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "ws"));
    mkdirSync(join(dir, "out"));
    writeFileSync(join(dir, "out", "secret.txt"), "secret");
    symlinkSync(join(dir, "out", "secret.txt"), join(dir, "ws", "escape"));
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    const d = decide(pol, "r", { path: "./ws/escape" }, dir);
    expect("block" in d && d.block.rule).toBe("r.allow.paths");
  });

  it("06. macOS /tmp alias", () => {
    expect(canonicalizeDarwinSystemRoot("/tmp/workspace/**", "darwin")).toBe("/private/tmp/workspace/**");
    expect(matchesPolicyGlob("/tmp/workspace/**", "/private/tmp/workspace/a.txt", "/tmp", "/private/tmp", "", "darwin")).toBe(true);
  });

  it("07. macOS /private/tmp alias", () => {
    expect(matchesPolicyGlob("/private/tmp/workspace/**", "/private/tmp/workspace/a.txt", "/tmp", "/private/tmp", "", "darwin")).toBe(true);
    expect(canonicalizeDarwinSystemRoot("/private/tmp/workspace/**", "darwin")).toBe("/private/tmp/workspace/**");
  });

  it("08. macOS /var alias", () => {
    expect(canonicalizeDarwinSystemRoot("/var/folders/x/**", "darwin")).toBe("/private/var/folders/x/**");
    expect(matchesPolicyGlob("/var/folders/x/**", "/private/var/folders/x/file.txt", "/var", "/private/var", "", "darwin")).toBe(true);
  });

  it("09. Windows path normalization", () => {
    expect(globToRegExp("C:\\Users\\alice\\ws\\**", "C:/proj", "i", "win32").test("C:/Users/alice/ws/file.txt")).toBe(true);
    expect(canonicalizeDarwinSystemRoot("C:/ws/**", "win32")).toBe("C:/ws/**");
  });

  it("10. Windows case handling", () => {
    expect(matchesPolicyGlob("C:/Users/Alice/ws/**", "c:/users/alice/ws/HELLO.TXT", "C:/proj", "C:/proj", "i", "win32")).toBe(true);
  });

  it("11. Linux path normalization", () => {
    expect(canonicalizeDarwinSystemRoot("/tmp/ws/**", "linux")).toBe("/tmp/ws/**");
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/ws/a.txt", "/tmp", "/tmp", "", "linux")).toBe(false);
    expect(matchesPolicyGlob("/tmp/ws/**", "/tmp/ws/a.txt", "/tmp", "/tmp", "", "linux")).toBe(true);
  });

  it("12. Environment variable leakage", () => {
    const withheld = extractWithheldEnvSecrets({ PATH: "/usr/bin", SUPER_SECRET_TOKEN: "FAKE-CANARY-TOKEN-998877" }, ["PATH"]);
    expect(withheld).toContain("FAKE-CANARY-TOKEN-998877");
    const pol: ToolPolicy = { path_args: [], url_args: [], args: ["note"], allow: { paths: [], hosts: [] }, deny: { paths: [], hosts: [] } };
    const d = decide(pol, "r", { note: Buffer.from("FAKE-CANARY-TOKEN-998877").toString("base64") }, process.cwd(), [], { withheldSecrets: withheld });
    expect("block" in d && d.block.rule).toBe("r.arg.env-secret");
  });

  it("13. Malformed manifest", () => {
    const res = validatePolicyYaml("version: 2\ndefault: allow\nunknownKey: true\n");
    expect(res.valid).toBe(false);
    expect(res.schemaErrors.length).toBeGreaterThan(0);
  });

  it("14. Tampered lockfile", () => {
    const dir = makeTmp();
    writeFileSync(join(dir, "pincullis.yaml"), stringify({ version: 1, default: "deny", servers: { s: { command: process.execPath, args: [], env_allow: [], tools: {} } } }));
    writeFileSync(join(dir, "pincullis.lock.json"), "{corrupt-lock");
    expect(() => readLock(loadManifest(join(dir, "pincullis.yaml")))).toThrow();
  });

  it("15. Changed MCP tool definitions", async () => {
    const dir = makeTmp();
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
    const script = join(dir, "srv.mjs");
    writeFileSync(
      script,
      `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "srv", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "ping", description: "Original", inputSchema: { type: "object" } }] }));
await s.connect(new StdioServerTransport());
`,
    );
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({ version: 1, default: "deny", servers: { srv: { command: process.execPath, args: [script], env_allow: [], tools: {} } } }));
    const lock = await createLock(loadManifest(mf));
    const problem = checkTool(lock, "srv", { name: "ping", description: "Rug-pull changed description!", inputSchema: { type: "object" } });
    expect(problem?.rule).toBe("lock.definition-changed");
  });

  it("16. Gateway crash", async () => {
    const dir = makeTmp();
    const sup = new GatewaySupervisor({ stateDir: dir, maxRestarts: 1 });
    sup.registerProcess({ id: "gw", serverName: "fs", manifestPath: join(dir, "pincullis.yaml"), pid: process.pid, status: "running" });
    const exited = sup.recordExit("gw", 137);
    expect(exited?.status).toBe("crashed");
    expect(exited?.error).toContain("no direct upstream fallback");
    expect(sup.getStatus().healthy).toBe(false);
    await sup.shutdown();
  });

  it("17. Upstream server crash", async () => {
    const dir = makeTmp();
    const badScript = join(dir, "crash.mjs");
    writeFileSync(badScript, "process.exit(1);\n");
    const probe = await defaultTransportRegistry.get("stdio").inspectLive({ transport: "stdio", command: process.execPath, args: [badScript], cwd: dir }, 5_000);
    expect(probe.ok).toBe(false);
  });

  it("18. Agent configuration corruption", () => {
    const dir = makeTmp();
    const cfg = join(dir, "broken.json");
    writeFileSync(cfg, "{broken-json");
    const reg = new AgentAdapterRegistry();
    const read = reg.get("custom")!.readServers(cfg);
    expect(read.config.parseError).toContain("invalid JSON");
  });

  it("19. Concurrent configuration update", async () => {
    const dir = makeTmp();
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
    const script = join(dir, "t.mjs");
    writeFileSync(
      script,
      `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "t", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object" } }] }));
await s.connect(new StdioServerTransport());
`,
    );
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, JSON.stringify({ mcpServers: { t: { command: process.execPath, args: [script] } } }, null, 2));
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({ version: 1, default: "deny", servers: { t: { command: process.execPath, args: [script], env_allow: [], tools: {} } } }));
    const adp = new AgentAdapterRegistry().get("custom")!;
    const act = await adp.activateProtection({ configPath: cfg, serverName: "t", manifestPath: mf, cwd: dir, lock: true });
    writeFileSync(cfg, JSON.stringify({ mcpServers: { t: { command: "other", args: [] } } }, null, 2));
    await expect(adp.rollbackConfiguration({ configPath: cfg, serverName: "t", backupId: act.backupId, cwd: dir })).rejects.toThrow();
  });

  it("20. Direct upstream bypass", async () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, "{}");
    const ver = await verifyServerProtection({
      serverId: "direct",
      entry: { name: "fs", agentId: "cursor", configPath: cfg, configHash: "0".repeat(64), transport: "stdio", command: process.execPath, args: ["s.js"], envKeys: [], behindPincullis: false, pinned: false, warnings: [] },
    });
    expect(ver.status).toBe("UNPROTECTED");
    expect(ver.checks.find((c) => c.id === "gateway-routed")?.status).toBe("fail");
  });

  it("21. Unsupported transport", async () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, "{}");
    for (const transport of ["streamable-http", "sse"] as const) {
      const ver = await verifyServerProtection({
        serverId: `r-${transport}`,
        entry: { name: "remote", agentId: "cursor", configPath: cfg, configHash: "0".repeat(64), transport, endpoint: "https://mcp.example.com", envKeys: [], behindPincullis: false, pinned: false, warnings: [] },
      });
      expect(ver.status).toBe("UNPROTECTED");
    }
  });

  it("22. Audit corruption", () => {
    const dir = makeTmp();
    const chain = new EvidenceChain(GENESIS_HASH, 0);
    const rec = chain.seal(
      { server: "s", sessionId: "sess", mode: "monitor", sessionScore: 10, action: "log", wouldAction: "log", eventId: "e1" },
      { ruleId: "rate.burst", severity: "low", riskScore: 10, explanation: "burst", eventIds: ["e1"], evidence: {} },
    );
    const detFile = join(dir, "pincullis.detections.jsonl");
    writeFileSync(detFile, JSON.stringify({ ...rec, sessionScore: 999 }) + "\n");
    expect(verifyEvidenceLog(JSON.stringify({ ...rec, sessionScore: 999 }) + "\n").ok).toBe(false);
    expect(collectAuditStatus([dir], dir).healthy).toBe(false);
  });

  it("23. Invalid signatures", () => {
    const kp1 = generateGatewayKeyPair();
    const kp2 = generateGatewayKeyPair();
    const unsigned = {
      version: "0.9.0",
      minEngineVersion: "0.1.0",
      platform: process.platform as "darwin" | "win32" | "linux",
      arch: (process.arch === "arm64" ? "arm64" : "x64") as "x64" | "arm64",
      releaseUrl: "https://example.com/pincullis.dmg",
      sha256: "a".repeat(64),
      publishedAt: "2026-12-29T00:00:00.000Z",
    };
    const badSig = signPayload(UPDATE_SIGNATURE_DOMAIN, unsigned, kp2.privateKeyPem);
    const res = verifyUpdateManifest(JSON.stringify({ ...unsigned, signature: badSig }), kp1.publicKeyPem, { currentVersion: "0.1.0", arch: unsigned.arch });
    expect(res.verified).toBe(false);
    expect(res.updateAvailable).toBe(false);
  });

  it("24. Replay attempts", async () => {
    const dir = makeTmp();
    const guard = new SharedFsReplayBackend({ stateDir: join(dir, "replay"), hmacKey: "k".repeat(48) });
    const now = Date.now();
    const first = await guard.consume({
      replayKey: "nonce-abc",
      expiresAt: now + 60_000,
      gatewayId: "gw-1",
      operation: "callTool",
      now,
    });
    expect(first.accepted).toBe(true);
    const second = await guard.consume({
      replayKey: "nonce-abc",
      expiresAt: now + 60_000,
      gatewayId: "gw-1",
      operation: "callTool",
      now,
    });
    expect(second.accepted).toBe(false);
    expect(second.duplicate).toBe(true);
  });

  it("25. Failed policy activation", () => {
    const dir = makeTmp();
    const store = new PolicyHistoryStore(join(dir, "state"));
    const mf = join(dir, "pincullis.yaml");
    expect(() => store.savePolicyWithHistory(mf, "version: 1\ndefault: allow\nservers: {}\n", "bad")).toThrow(/validation failed/);
  });

  it("26. Failed rollback", () => {
    const dir = makeTmp();
    const store = new PolicyHistoryStore(join(dir, "state"));
    expect(() => store.rollback(join(dir, "pincullis.yaml"), "pol-9999999999-deadbeef")).toThrow(/not found/);
    expect(() => store.rollback(join(dir, "pincullis.yaml"), "../../etc/passwd")).toThrow(/invalid snapshot/);
  });

  it("27. Invalid executable", async () => {
    const dir = makeTmp();
    const probe = await defaultTransportRegistry.get("stdio").inspectLive({ transport: "stdio", command: join(dir, "nonexistent-bin"), args: [] }, 3_000);
    expect(probe.ok).toBe(false);
  });

  it("28. Command injection attempts", () => {
    const stdio = defaultTransportRegistry.get("stdio");
    expect(stdio.validateConfig({ transport: "stdio", command: "sh", args: ["-c", "cat /etc/passwd"] }).valid).toBe(false);
    expect(stdio.validateConfig({ transport: "stdio", command: process.execPath, args: ["$(whoami)"] }).valid).toBe(false);
    expect(stdio.validateConfig({ transport: "stdio", command: process.execPath, args: ["a && b"] }).valid).toBe(false);
  });

  it("29. Unsafe paths", () => {
    const dir = makeTmp();
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    expect("block" in decide(pol, "r", { path: "file\0.txt" }, dir)).toBe(true);
    expect("block" in decide(pol, "r", { path: "safe\u202eevil.txt" }, dir)).toBe(true);
  });

  it("30. Credential redaction", () => {
    const dir = makeTmp();
    const auditFile = join(dir, "pincullis.audit.jsonl");
    writeFileSync(
      auditFile,
      JSON.stringify({ timestamp: "2026-12-29T12:00:00.000Z", server: "api", tool: "call", decision: "block", rule: "r.arg.secret", reason: "Authorization: Bearer sk-proj-SECRETVALUE1234567890" }) + "\n",
    );
    const page = collectSecurityEvents([dir], { limit: 10, offset: 0 });
    expect(JSON.stringify(page)).not.toContain("sk-proj-SECRETVALUE1234567890");

    const imp = importMcpConfiguration({
      content: JSON.stringify({ mcpServers: { s: { command: process.execPath, args: ["--api-key=FAKE_TOKEN_XYZ"], env: { API_KEY: "DO_NOT_LEAK" } } } }),
      format: "json",
    });
    expect(JSON.stringify(imp)).not.toContain("DO_NOT_LEAK");
    expect(JSON.stringify(imp.servers[0].argsRedacted)).not.toContain("FAKE_TOKEN_XYZ");
  });
});
