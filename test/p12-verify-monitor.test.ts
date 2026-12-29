import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { EvidenceChain, GENESIS_HASH } from "../src/detect.js";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { generateGatewayKeyPair, signPayload } from "../src/p9/types.js";
import { GatewaySupervisor, isNodeVersionCompatible } from "../src/p12/gateway.js";
import { collectAuditStatus, collectSecurityEvents, exportEvidenceBundle } from "../src/p12/monitoring.js";
import { UPDATE_SIGNATURE_DOMAIN, verifyDownloadedArtifact, verifyUpdateManifest } from "../src/p12/updates.js";
import { verifyServerProtection } from "../src/p12/verify.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-vm-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12 verification, gateway supervision, monitoring & updates", () => {
  it("classifies direct, remote, static-routed, and live-verified servers accurately", async () => {
    const dir = makeTmp();
    const cfgPath = join(dir, "mcp_config.json");
    writeFileSync(cfgPath, "{}");

    // 1. Remote HTTP -> UNPROTECTED
    const remoteVer = await verifyServerProtection({
      serverId: "srv-remote",
      entry: {
        name: "remote",
        agentId: "cursor",
        configPath: cfgPath,
        configHash: "a".repeat(64),
        transport: "streamable-http",
        endpoint: "https://mcp.example.com/v1",
        envKeys: [],
        behindPincullis: false,
        pinned: false,
        warnings: [],
      },
      live: false,
    });
    expect(remoteVer.status).toBe("UNPROTECTED");

    // 2. Direct stdio -> UNPROTECTED
    const directVer = await verifyServerProtection({
      serverId: "srv-direct",
      entry: {
        name: "direct",
        agentId: "cursor",
        configPath: cfgPath,
        configHash: "a".repeat(64),
        transport: "stdio",
        command: process.execPath,
        args: ["server.js"],
        envKeys: [],
        behindPincullis: false,
        pinned: false,
        warnings: [],
      },
      live: false,
    });
    expect(directVer.status).toBe("UNPROTECTED");

    // 3. Real stdio behind Pincullis: static -> PARTIALLY_PROTECTED, live -> PROTECTED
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
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "read", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } }] }));
await s.connect(new StdioServerTransport());
`,
    );
    const manifestPath = join(dir, "pincullis.yaml");
    writeFileSync(
      manifestPath,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          srv: {
            command: process.execPath,
            args: [script],
            env_allow: [],
            tools: { read: { path_args: ["path"], allow: { paths: [join(dir, "**")] }, deny: { paths: ["**/.env"] } } },
          },
        },
      }),
    );
    await createLock(loadManifest(manifestPath));

    const staticVer = await verifyServerProtection({
      serverId: "srv-ok",
      entry: {
        name: "srv",
        agentId: "antigravity",
        configPath: cfgPath,
        configHash: "a".repeat(64),
        transport: "stdio",
        command: process.execPath,
        upstreamCommand: process.execPath,
        upstreamArgs: [script],
        manifestPath,
        envKeys: [],
        behindPincullis: true,
        pinned: true,
        warnings: [],
      },
      live: false,
    });
    expect(staticVer.status).toBe("PARTIALLY_PROTECTED");

    const liveVer = await verifyServerProtection({
      serverId: "srv-ok",
      entry: {
        name: "srv",
        agentId: "antigravity",
        configPath: cfgPath,
        configHash: "a".repeat(64),
        transport: "stdio",
        command: process.execPath,
        upstreamCommand: process.execPath,
        upstreamArgs: [script],
        manifestPath,
        envKeys: [],
        behindPincullis: true,
        pinned: true,
        warnings: [],
      },
      live: true,
    });
    expect(liveVer.status).toBe("PROTECTED");
  });

  it("tracks gateway supervisor processes, detects stale PIDs, and enforces bounded restarts", async () => {
    const dir = makeTmp();
    const sup = new GatewaySupervisor({ stateDir: dir, maxRestarts: 2 });
    expect(isNodeVersionCompatible("20.0.0")).toBe(true);
    expect(isNodeVersionCompatible("18.19.0")).toBe(false);

    sup.registerProcess({ id: "gw-1", serverName: "fs", manifestPath: join(dir, "pincullis.yaml"), pid: 999999, status: "running" });
    const status = sup.getStatus();
    expect(status.staleProcessCount).toBe(1);
    expect(status.processes[0].status).toBe("stale");

    expect(sup.canRestart("gw-1")).toBe(true);
    sup.recordRestart("gw-1", process.pid);
    sup.recordRestart("gw-1", process.pid);
    expect(sup.canRestart("gw-1")).toBe(false);

    sup.recordExit("gw-1", 1);
    expect(sup.getStatus().healthy).toBe(false);
    await sup.shutdown();
  });

  it("aggregates, filters, redacts security events, verifies hash chains, and exports evidence", async () => {
    const dir = makeTmp();
    const auditFile = join(dir, "pincullis.audit.jsonl");
    writeFileSync(
      auditFile,
      [
        JSON.stringify({ timestamp: "2026-12-29T10:00:00.000Z", server: "fs", tool: "read_text_file", decision: "allow", rule: "servers.fs.tools.read_text_file", reason: "all arguments passed" }),
        JSON.stringify({ timestamp: "2026-12-29T10:05:00.000Z", server: "fs", tool: "read_text_file", decision: "block", rule: "servers.fs.tools.read_text_file.deny.paths[0]", reason: "path .env sk-proj-SECRET1234567890abcdef" }),
      ].join("\n") + "\n",
    );

    const chain = new EvidenceChain(GENESIS_HASH, 0);
    const rec = chain.seal(
      { server: "fs", sessionId: "s1", mode: "monitor", sessionScore: 15, action: "log", wouldAction: "log", eventId: "e1" },
      { ruleId: "process.unexpected-child", severity: "medium", riskScore: 15, explanation: "unexpected child", eventIds: ["e1"], evidence: {} },
    );
    const detFile = join(dir, "pincullis.detections.jsonl");
    writeFileSync(detFile, JSON.stringify(rec) + "\n");

    const page = collectSecurityEvents([dir], { severity: "medium", limit: 10, offset: 0 });
    expect(page.total).toBe(2);
    expect(JSON.stringify(page.events)).not.toContain("sk-proj-SECRET1234567890abcdef");

    const auditOk = collectAuditStatus([dir], dir);
    expect(auditOk.healthy).toBe(true);

    // Tamper detection log -> unhealthy
    writeFileSync(detFile, JSON.stringify({ ...rec, explanation: "tampered" }) + "\n");
    const auditBad = collectAuditStatus([dir], dir);
    expect(auditBad.healthy).toBe(false);

    // Export evidence bundle
    mkdirSync(join(dir, "out"), { recursive: true });
    const outPath = join(dir, "out", "evidence.json");
    const exp = await exportEvidenceBundle({ outputPath: outPath, format: "json", auditPath: auditFile, runSuite: false, cwd: dir });
    expect(existsSync(exp.outputPath)).toBe(true);
    expect(exp.bytesWritten).toBeGreaterThan(0);
  });

  it("verifies signed update manifests, rejects tampering/downgrades, and checks artifact SHA-256", () => {
    const kp = generateGatewayKeyPair();
    const unsigned = {
      version: "0.2.0",
      minEngineVersion: "0.1.0",
      platform: process.platform as "darwin" | "win32" | "linux",
      arch: (process.arch === "arm64" ? "arm64" : "x64") as "x64" | "arm64",
      releaseUrl: "https://github.com/Deep455-16/Pincullis/releases/download/v0.2.0/pincullis.dmg",
      sha256: "a".repeat(64),
      publishedAt: "2026-12-29T00:00:00.000Z",
    };
    const sig = signPayload(UPDATE_SIGNATURE_DOMAIN, unsigned, kp.privateKeyPem);
    const validManifest = JSON.stringify({ ...unsigned, signature: sig });

    const ok = verifyUpdateManifest(validManifest, kp.publicKeyPem, { currentVersion: "0.1.0", arch: unsigned.arch });
    expect(ok.verified).toBe(true);
    expect(ok.updateAvailable).toBe(true);

    const noKey = verifyUpdateManifest(validManifest, undefined, { currentVersion: "0.1.0", arch: unsigned.arch });
    expect(noKey.updateAvailable).toBe(false);
    expect(noKey.verified).toBe(false);

    const tampered = JSON.stringify({ ...unsigned, version: "9.9.9", signature: sig });
    expect(verifyUpdateManifest(tampered, kp.publicKeyPem, { currentVersion: "0.1.0", arch: unsigned.arch }).verified).toBe(false);

    const downgrade = verifyUpdateManifest(validManifest, kp.publicKeyPem, { currentVersion: "0.5.0", arch: unsigned.arch });
    expect(downgrade.updateAvailable).toBe(false);
    expect(downgrade.reason).toContain("downgrade");

    const buf = Buffer.from("pincullis-binary");
    const art = verifyDownloadedArtifact(buf, "0".repeat(64));
    expect(art.ok).toBe(false);
    expect(verifyDownloadedArtifact(buf, art.actualSha256).ok).toBe(true);
  });
});
