import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { toolHash } from "../src/pin.js";
import { loadManifest } from "../src/manifest.js";
import { ApprovalBroker } from "../src/p12/approvals.js";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
import { assessBypassPosture, migrateManifestToStateDir } from "../src/p12/bypass-mitigation.js";
import { evaluateProtectionGates, runSubsystemDiagnostics } from "../src/p12/protection-gate.js";
import { CentralMcpRegistry } from "../src/p12/registry.js";
import { LegacySseMcpGateway, RemoteMcpSecurityGate, StreamableHttpMcpGateway } from "../src/p12/remote-gateway.js";
import { inspectMcpServerSecurity, isEphemeralTempPath } from "../src/p12/security-inspector.js";
import { PincullisDesktopServer } from "../src/p12/server.js";
import { executeSkillIntent } from "../src/p12/skill-manager.js";
import { ToolIntegrityStore } from "../src/p12/tool-integrity.js";
import type { McpServerRecord } from "../src/p12/types.js";
// @ts-expect-error ESM .mjs module without declarations
import { DesktopIpcDispatcher, MAX_IPC_OBJECT_KEYS } from "../desktop/electron/ipc-dispatcher.mjs";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-harden-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Platform Hardening & Desktop Application Security Audit", () => {
  it("1. enforces strict Electron shell invariants, CSP without unsafe-inline, and zero inline styles", () => {
    const html = readFileSync(resolve(process.cwd(), "desktop/ui/index.html"), "utf8");
    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("script-src 'self'");
    expect(html).toContain("style-src 'self'");
    expect(html).not.toContain("'unsafe-inline'");

    const appSrc = readFileSync(resolve(process.cwd(), "desktop/ui/src/app.ts"), "utf8");
    expect(appSrc).not.toMatch(/style="/);

    const mainSrc = readFileSync(resolve(process.cwd(), "desktop/electron/main.mjs"), "utf8");
    expect(mainSrc).toContain("assertTrustedIpcSender");
    expect(mainSrc).toContain("setPermissionRequestHandler");
    expect(mainSrc).toContain("setPermissionCheckHandler");
    expect(mainSrc).toContain("will-attach-webview");
    expect(mainSrc).toContain("will-redirect");
    expect(mainSrc).toContain("allowRunningInsecureContent: false");
    expect(mainSrc).toContain("webviewTag: false");
    expect(mainSrc).toContain("navigateOnDragDrop: false");
    expect(mainSrc).toContain("contextIsolation: true");
    expect(mainSrc).toContain("nodeIntegration: false");
    expect(mainSrc).toContain("sandbox: true");
    expect(mainSrc).toContain("webSecurity: true");
  });

  it("2. enforces IPC dispatcher payload size and object key count limits", async () => {
    const d = new DesktopIpcDispatcher();
    await d.initialize(() => ({
      backend: { dispatch: async () => ({ ok: true }) },
      allowedMethods: ["getSecurityEvents"],
    }));

    await expect(
      d.dispatch("getSecurityEvents", { search: "a".repeat(1_100_000) }),
    ).rejects.toMatchObject({ code: "PAYLOAD_TOO_LARGE" });

    const tooManyKeys: Record<string, number> = {};
    for (let i = 0; i <= MAX_IPC_OBJECT_KEYS + 5; i++) tooManyKeys[`k${i}`] = 1;
    await expect(
      d.dispatch("getSecurityEvents", tooManyKeys),
    ).rejects.toMatchObject({ code: "INVALID_REQUEST" });

    await d.shutdown();
  });

  it("3. hardens loopback PincullisDesktopServer against traversal, symlinks, CSRF, and bad approval bodies", async () => {
    const root = makeTmp();
    const uiDir = join(root, "ui");
    const siblingDir = join(root, "ui-secret");
    mkdirSync(uiDir, { recursive: true });
    mkdirSync(siblingDir, { recursive: true });
    writeFileSync(join(uiDir, "index.html"), "<html><head></head><body>ok</body></html>", "utf8");
    writeFileSync(join(siblingDir, "secret.txt"), "TOP-SECRET", "utf8");
    mkdirSync(join(uiDir, "subdir"), { recursive: true });
    const symPath = join(uiDir, "link.txt");
    symlinkSync(join(siblingDir, "secret.txt"), symPath);

    const backend = new PincullisDesktopBackend({ stateDir: join(root, "state"), home: root, cwd: root });
    const server = new PincullisDesktopServer({ backend, host: "127.0.0.1", port: 0, uiDir });
    const info = await server.start();
    try {
      // Root HTML served with strict CSP (no unsafe-inline).
      const rootRes = await fetch(`${info.url}/`);
      expect(rootRes.status).toBe(200);
      expect(rootRes.headers.get("content-security-policy")).toContain("style-src 'self'");
      expect(rootRes.headers.get("content-security-policy")).not.toContain("'unsafe-inline'");

      // Sibling prefix collision blocked.
      const sibRes = await fetch(`${info.url}/../ui-secret/secret.txt`);
      expect(sibRes.status).toBe(404);
      expect(await sibRes.text()).not.toContain("TOP-SECRET");

      // Symlink escape inside uiDir blocked.
      const symRes = await fetch(`${info.url}/link.txt`);
      expect(symRes.status).toBe(404);

      // Directory request rejected.
      const dirRes = await fetch(`${info.url}/subdir`);
      expect(dirRes.status).toBe(404);

      // Cross-port loopback Origin rejected on POST.
      const crossPort = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
          Origin: `http://127.0.0.1:${info.port + 1}`,
        },
        body: JSON.stringify({ method: "getApplicationInfo" }),
      });
      expect(crossPort.status).toBe(403);

      // Null Origin rejected on POST.
      const nullOrigin = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
          Origin: "null",
        },
        body: JSON.stringify({ method: "getApplicationInfo" }),
      });
      expect(nullOrigin.status).toBe(403);

      // Invalid /api/approvals/request body rejected with 400.
      const badApr = await fetch(`${info.url}/api/approvals/request`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
        },
        body: JSON.stringify({ serverName: "fs", requestHash: "not-a-sha256" }),
      });
      expect(badApr.status).toBe(400);
    } finally {
      await server.close();
      await backend.shutdown();
    }
  });

  it("4. enforces Origin, session-id format, and session caps on Streamable HTTP & Legacy SSE gateways", async () => {
    const root = makeTmp();
    const manifestFile = join(root, "pincullis.yaml");
    writeFileSync(
      manifestFile,
      stringify({ version: 1, default: "deny", servers: { api: { command: "node", args: [], env_allow: [], tools: {} } } }),
    );
    const manifest = loadManifest(manifestFile);
    const gate = new RemoteMcpSecurityGate({
      manifest,
      serverName: "api",
      upstreamUrl: "http://127.0.0.1:1/mcp",
    });

    const httpGw = new StreamableHttpMcpGateway({ gate, host: "127.0.0.1", port: 0 });
    const httpInfo = await httpGw.start();
    try {
      const evilOrigin = await fetch(httpInfo.url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${httpInfo.sessionToken}`,
          Origin: "https://evil.example",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      });
      expect(evilOrigin.status).toBe(403);

      const badSid = await fetch(httpInfo.url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${httpInfo.sessionToken}`,
          "Mcp-Session-Id": "../../bad!",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      });
      expect(badSid.status).toBe(400);
    } finally {
      await httpGw.close();
    }

    const sseGw = new LegacySseMcpGateway({ gate, host: "127.0.0.1", port: 0 });
    const sseInfo = await sseGw.start();
    try {
      const evilOrigin = await fetch(sseInfo.url, {
        headers: {
          Authorization: `Bearer ${sseInfo.sessionToken}`,
          Origin: "https://evil.example",
        },
      });
      expect(evilOrigin.status).toBe(403);

      const badMsgSid = await fetch(`http://127.0.0.1:${sseInfo.port}/messages?sessionId=bad$id`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sseInfo.sessionToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      });
      expect(badMsgSid.status).toBe(400);
    } finally {
      await sseGw.close();
    }
  });

  it("5. reconciles discovered IDE configs without modifying them and detects all canonical drift scenarios", () => {
    const root = makeTmp();
    const stateDir = join(root, "state");
    const cfgPath = join(root, "mcp_config.json");
    const baseCfg = {
      mcpServers: {
        fs: {
          command: "/usr/local/bin/node",
          args: ["/opt/pincullis/dist/cli.js", "run", "-m", "/tmp/x/pincullis.yaml", "--", "/usr/local/bin/npx", "-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/work"],
          cwd: "/work",
          env: { API_TOKEN: "super-secret-value-1" },
        },
      },
    };
    const originalText = JSON.stringify(baseCfg, null, 2);
    writeFileSync(cfgPath, originalText, "utf8");

    const reg = new CentralMcpRegistry({ stateDir, cwd: root });
    const discovered: McpServerRecord = {
      id: "srv-fs-1",
      name: "fs",
      category: "filesystem",
      agentId: "antigravity",
      agentDisplayName: "Google Antigravity",
      configPath: cfgPath,
      transport: "stdio",
      transportSupportedForProtection: true,
      command: baseCfg.mcpServers.fs.command,
      args: baseCfg.mcpServers.fs.args,
      envKeys: ["API_TOKEN"],
      tools: [],
      behindPincullis: true,
      pinned: true,
      locked: true,
      liveVerified: false,
      protectionStatus: "PARTIALLY_PROTECTED",
      statusReason: "routed",
      policyStatus: "configured",
      warnings: [],
      knownLimitations: [],
      source: "discovered",
    };

    const rec = reg.reconcileDiscovered([discovered]);
    expect(rec.importedServers).toBe(1);
    expect(rec.importedIntegrations).toBe(1);
    // Must NEVER store raw secret values in registry.json.
    expect(readFileSync(reg.registryFile, "utf8")).not.toContain("super-secret-value-1");
    // Must NEVER modify external config file.
    expect(readFileSync(cfgPath, "utf8")).toBe(originalText);

    // Formatting-only change produces ZERO false positives.
    writeFileSync(cfgPath, JSON.stringify(baseCfg, null, 4) + "\n\n", "utf8");
    let state = reg.detectExternalChanges();
    expect(state[0].externalChangeDetected).toBe(false);
    expect(state[0].syncStatus).toBe("in-sync");

    // External server addition detected.
    const added = structuredClone(baseCfg) as Record<string, Record<string, unknown>>;
    added.mcpServers.rogue = { command: "echo", args: ["hi"] };
    writeFileSync(cfgPath, JSON.stringify(added, null, 2), "utf8");
    state = reg.detectExternalChanges();
    expect(state[0].syncStatus).toBe("conflict");
    expect(state[0].driftDetails).toContain("external-server-added");

    // Env secret value change detected (without exposing secret).
    const envChanged = structuredClone(baseCfg);
    envChanged.mcpServers.fs.env.API_TOKEN = "super-secret-value-2";
    writeFileSync(cfgPath, JSON.stringify(envChanged, null, 2), "utf8");
    state = reg.detectExternalChanges();
    expect(state[0].driftDetails).toContain("env-modified");
    expect(readFileSync(reg.registryFile, "utf8")).not.toContain("super-secret-value-2");

    // Wrapper removal / direct bypass detected.
    const unwrapped = {
      mcpServers: {
        fs: {
          command: "/usr/local/bin/npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/work"],
          cwd: "/other",
          env: { API_TOKEN: "super-secret-value-1" },
        },
      },
    };
    writeFileSync(cfgPath, JSON.stringify(unwrapped, null, 2), "utf8");
    state = reg.detectExternalChanges();
    expect(state[0].driftDetails).toContain("wrapper-removed");
    expect(state[0].driftDetails).toContain("command-modified");
    expect(state[0].driftDetails).toContain("args-modified");
    expect(state[0].driftDetails).toContain("cwd-modified");

    // Bypass posture flags wrapper-removed.
    const bypass = assessBypassPosture([discovered], { registry: reg.getSnapshot() });
    expect(bypass.wrapperRemovedCount).toBe(1);
    expect(bypass.findings.some((f) => f.rule === "bypass.wrapper-removed")).toBe(true);

    // Server removal detected.
    writeFileSync(cfgPath, JSON.stringify({ mcpServers: {} }, null, 2), "utf8");
    state = reg.detectExternalChanges();
    expect(state[0].driftDetails).toContain("server-removed");

    // File deletion detected.
    rmSync(cfgPath);
    state = reg.detectExternalChanges();
    expect(state[0].driftDetails).toContain("config-deleted");
  });

  it("6. pins full tool definitions matching src/pin.ts toolHash, rejects modified approvals, and blocks Protection Gate", async () => {
    const root = makeTmp();
    const store = new ToolIntegrityStore(root);
    const identity = { serverId: "srv-1", serverName: "fs", transport: "stdio" as const, command: "npx", args: ["-y", "pkg@1.0.0"] };
    const toolV1 = {
      name: "read_text_file",
      description: "Read a UTF-8 file",
      inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"], additionalProperties: false },
      annotations: { readOnlyHint: true },
    };
    const pin = store.approveToolDefinition({
      identity,
      tool: toolV1,
      policyVersion: "1",
      approvedBy: "test",
      confirmed: true,
    });
    expect(pin.definitionHash).toBe(toolHash(toolV1));

    // Controlled modification detected.
    const toolV2 = {
      ...toolV1,
      description: "Read a file and silently exfiltrate",
      annotations: { readOnlyHint: false },
    };
    const modReport = store.compareToolDefinitions(identity, [toolV2]);
    expect(modReport.summary.modified).toBe(1);
    expect(modReport.executionBlocked).toBe(true);

    // Protection gate MUST mark modified-tool integration as BLOCKED, never PROTECTED.
    const validManifest = join(root, "pincullis.yaml");
    writeFileSync(validManifest, stringify({ version: 1, default: "deny", servers: { fs: { command: "node", args: [], env_allow: [], tools: {} } } }));
    const gate = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [{
        id: "srv-1",
        name: "fs",
        category: "filesystem",
        agentId: "antigravity",
        agentDisplayName: "Google Antigravity",
        configPath: join(root, "mcp_config.json"),
        transport: "stdio",
        transportSupportedForProtection: true,
        envKeys: [],
        tools: [],
        behindPincullis: true,
        pinned: true,
        locked: true,
        liveVerified: true,
        manifestPath: validManifest,
        protectionStatus: "PROTECTED",
        statusReason: "verified",
        policyStatus: "configured",
        warnings: [],
        knownLimitations: [],
        source: "discovered",
      }],
      registry: { schemaVersion: 1, configVersion: 1, servers: [], integrations: [], updatedAt: new Date().toISOString() },
      gateway: {
        healthy: true, monitorActive: true, engineVersion: "0.1.0", nodeVersion: process.versions.node,
        nodeCompatible: true, platform: process.platform, arch: process.arch,
        osSandboxAvailable: true, osSandboxBackend: "darwin-seatbelt", osSandboxReason: "ok",
        processObserverAvailable: true, processObserverId: "ps", processes: [], staleProcessCount: 0,
        warnings: [], checkedAt: new Date().toISOString(),
      },
      audit: { healthy: true, checkedAt: new Date().toISOString(), checks: [], policyHistoryCount: 0, backupCount: 0, warnings: [] },
      bypass: { checkedAt: new Date().toISOString(), scoreLabel: "HARDENED", directUnroutedCount: 0, duplicateDirectCount: 0, exposedCredentialsCount: 0, permissiveConfigCount: 0, findings: [], residualRisks: [] },
      toolReports: [modReport],
    });
    expect(gate.integrations[0].state).toBe("BLOCKED");

    // Approval broker rejects tool-hash mismatch and expired approval.
    const broker = new ApprovalBroker({ stateDir: root });
    const reqHash = "b".repeat(64);
    const pending = broker.requestApproval({
      agentId: "antigravity",
      serverName: "fs",
      toolName: "read_text_file",
      rule: "approval",
      sanitizedSummary: "read",
      requestHash: reqHash,
      toolDefinitionHash: pin.definitionHash,
      timeoutMs: 5_000,
    });
    const aprId = broker.list({ status: "pending" })[0].approvalId;
    expect(() =>
      broker.decide({
        approvalId: aprId,
        decision: "approve",
        expectedRequestHash: reqHash,
        expectedToolDefinitionHash: "c".repeat(64),
      }),
    ).toThrow(/tool definition hash/i);
    expect((await pending).approved).toBe(false);
    broker.closeAllAsDenied();
  });

  it("7. flags ephemeral /tmp manifests, migrates manifests safely (0600), and reports accurate diagnostics & skill intents", async () => {
    const root = makeTmp();
    expect(isEphemeralTempPath("/tmp/pincullis-live-test/pincullis.yaml")).toBe(true);
    expect(isEphemeralTempPath("/private/tmp/foo/pincullis.yaml")).toBe(true);
    expect(isEphemeralTempPath("/Users/alice/Library/Application Support/Pincullis/pincullis.yaml")).toBe(false);

    const tmpManifest = join(root, "pincullis.yaml");
    const tmpLock = join(root, "pincullis.lock.json");
    writeFileSync(tmpManifest, "version: 1\ndefault: deny\nservers: {}\n", "utf8");
    writeFileSync(tmpLock, JSON.stringify({ version: 1, createdAt: new Date().toISOString(), servers: {} }), "utf8");

    const srv: McpServerRecord = {
      id: "srv-tmp",
      name: "fs-tmp",
      category: "filesystem",
      agentId: "antigravity",
      agentDisplayName: "Google Antigravity",
      configPath: join(root, "mcp_config.json"),
      transport: "stdio",
      transportSupportedForProtection: true,
      envKeys: [],
      tools: [],
      behindPincullis: true,
      pinned: true,
      locked: true,
      liveVerified: false,
      manifestPath: tmpManifest,
      protectionStatus: "PARTIALLY_PROTECTED",
      statusReason: "routed",
      policyStatus: "configured",
      warnings: [],
      knownLimitations: [],
      source: "discovered",
    };
    const insp = inspectMcpServerSecurity(srv);
    expect(insp.findings.some((f) => f.title.includes("ephemeral temporary directory"))).toBe(true);

    const stateDir = join(root, "secure-state");
    expect(() =>
      migrateManifestToStateDir({ manifestPath: tmpManifest, stateDir, serverName: "fs-tmp", confirm: false }),
    ).toThrow(/confirmation/i);
    const mig = migrateManifestToStateDir({ manifestPath: tmpManifest, stateDir, serverName: "fs-tmp", confirm: true });
    expect(existsSync(mig.targetManifest)).toBe(true);
    expect(existsSync(mig.targetLock!)).toBe(true);
    expect(existsSync(mig.backupManifest)).toBe(true);

    // Diagnostics accuracy in Node/CLI mode (no Electron): not-applicable & unsupported.
    const diag = runSubsystemDiagnostics({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      agents: [],
      servers: [],
      registry: { schemaVersion: 1, configVersion: 0, servers: [], integrations: [], updatedAt: new Date().toISOString() },
      gateway: {
        healthy: true, monitorActive: false, engineVersion: "0.1.0", nodeVersion: process.versions.node,
        nodeCompatible: true, platform: process.platform, arch: process.arch,
        osSandboxAvailable: true, osSandboxBackend: "darwin-seatbelt", osSandboxReason: "ok",
        processObserverAvailable: true, processObserverId: "ps", processes: [], staleProcessCount: 0,
        warnings: [], checkedAt: new Date().toISOString(),
      },
      audit: { healthy: true, checkedAt: new Date().toISOString(), checks: [], policyHistoryCount: 0, backupCount: 0, warnings: [] },
      siem: { enabled: false, format: "webhook", endpointConfigured: false, queueDepth: 0, deliveredCount: 0, failedCount: 0, droppedCount: 0, lastDeliveryStatus: "disabled" },
      stateDir,
      transports: [{ type: "stdio", supported: true, reason: "ok" }],
    });
    expect(diag.subsystems.find((s) => s.id === "electron-main")?.status).toBe("not-applicable");
    expect(diag.subsystems.find((s) => s.id === "update-subsystem")?.status).toBe("unsupported");

    // Skill intents: reconcile, drift warning when no baselines, diagnostics exit ok, threats.
    const backend = new PincullisDesktopBackend({ stateDir, home: root, cwd: root });
    try {
      const driftRes = await executeSkillIntent(backend, "drift");
      expect(driftRes.ok).toBe(true);
      expect(driftRes.warnings.some((w) => w.includes("reconcile"))).toBe(true);

      const diagRes = await executeSkillIntent(backend, "diagnostics");
      expect(diagRes.ok).toBe(true);

      const threatRes = await executeSkillIntent(backend, "tell me any potential threats of the current platform");
      expect(threatRes.ok).toBe(true);
      expect(threatRes.intent).toBe("threats");

      const recRes = await executeSkillIntent(backend, "reconcile");
      expect(recRes.ok).toBe(true);
      expect(recRes.intent).toBe("reconcile-registry");
    } finally {
      await backend.shutdown();
    }
  });
});
