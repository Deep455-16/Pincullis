import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
import { evaluateProtectionGates, PROTECTION_GATE_STATES } from "../src/p12/protection-gate.js";
import type { BypassPostureReport } from "../src/p12/bypass-mitigation.js";
import type { DesktopAuditStatus, GatewayStatusSnapshot, McpServerRecord } from "../src/p12/types.js";

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-gate-")));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

const healthyGateway: GatewayStatusSnapshot = {
  healthy: true,
  monitorActive: true,
  engineVersion: "0.1.0",
  nodeVersion: process.versions.node,
  nodeCompatible: true,
  platform: process.platform,
  arch: process.arch,
  osSandboxAvailable: true,
  osSandboxBackend: "darwin-seatbelt",
  osSandboxReason: "ok",
  processObserverAvailable: true,
  processObserverId: "ps",
  processes: [],
  staleProcessCount: 0,
  warnings: [],
  checkedAt: new Date().toISOString(),
};

const healthyAudit: DesktopAuditStatus = {
  healthy: true,
  checkedAt: new Date().toISOString(),
  checks: [{ source: "p6-audit", path: "/tmp/audit.jsonl", ok: true, records: 1 }],
  policyHistoryCount: 0,
  backupCount: 0,
  warnings: [],
};

const cleanBypass: BypassPostureReport = {
  scoreLabel: "HARDENED",
  directUnroutedCount: 0,
  duplicateDirectCount: 0,
  exposedCredentialsCount: 0,
  permissiveConfigCount: 0,
  findings: [],
  residualRisks: [],
};

const emptyRegistry = {
  schemaVersion: 1 as const,
  configVersion: 1,
  servers: [],
  integrations: [],
  updatedAt: new Date().toISOString(),
};

function makeServer(overrides: Partial<McpServerRecord>): McpServerRecord {
  return {
    id: "srv-1",
    name: "fs",
    category: "filesystem",
    agentId: "antigravity",
    agentDisplayName: "Google Antigravity",
    configPath: "/tmp/mcp_config.json",
    transport: "stdio",
    transportSupportedForProtection: true,
    envKeys: [],
    tools: [],
    behindPincullis: true,
    pinned: true,
    locked: true,
    liveVerified: true,
    protectionStatus: "PROTECTED",
    statusReason: "verified",
    policyStatus: "configured",
    warnings: [],
    knownLimitations: [],
    source: "discovered",
    ...overrides,
  };
}

describe("Centralized Fail-Closed Protection Gate & Diagnostics", () => {
  it("evaluates all 7 explicit protection gate states accurately without false PROTECTED claims", () => {
    const dir = makeTmp();
    const validManifest = join(dir, "valid.yaml");
    writeFileSync(
      validManifest,
      "version: 1\ndefault: deny\nservers:\n  fs:\n    command: node\n    args: [\"srv.js\"]\n    env_allow: [PATH]\n    tools: {}\n",
      "utf8",
    );
    const badManifest = join(dir, "corrupt.yaml");
    writeFileSync(badManifest, "not: [valid: yaml:::", "utf8");

    expect(PROTECTION_GATE_STATES).toHaveLength(7);

    // 1. INITIALIZING
    const init = evaluateProtectionGates({
      initializing: true,
      backendReady: false,
      ipcReady: false,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(init.globalState).toBe("INITIALIZING");
    expect(init.integrations[0].state).toBe("INITIALIZING");

    // 2. PROTECTED (requires routing + valid manifest + lock + live verification + healthy gateway)
    const prot = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(prot.globalState).toBe("PROTECTED");
    expect(prot.integrations[0].state).toBe("PROTECTED");
    expect(prot.criteriaChecks).toHaveLength(12);

    // 3. PARTIALLY_PROTECTED (routed + locked, NOT live verified)
    const partial = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest, liveVerified: false, protectionStatus: "PARTIALLY_PROTECTED" })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(partial.globalState).toBe("PARTIALLY_PROTECTED");
    expect(partial.integrations[0].state).toBe("PARTIALLY_PROTECTED");

    // 4. UNPROTECTED (direct upstream / unsupported remote transport)
    const unprot = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ behindPincullis: false, transport: "streamable-http", transportSupportedForProtection: false })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(unprot.globalState).toBe("UNPROTECTED");
    expect(unprot.integrations[0].state).toBe("UNPROTECTED");

    // 5. BLOCKED (corrupt manifest / emergency shutdown / revoked integration)
    const corrupt = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: badManifest })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(corrupt.integrations[0].state).toBe("BLOCKED");

    const lockdown = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: true,
      emergencyReason: "Suspected bypass",
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest })],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(lockdown.globalState).toBe("BLOCKED");
    expect(lockdown.operationalMode).toBe("emergency-lockdown");

    // 6. DEGRADED (gateway crash / unhealthy or external config conflict)
    const crashed = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest })],
      registry: emptyRegistry,
      gateway: { ...healthyGateway, healthy: false, warnings: ["gateway exited"] },
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(crashed.globalState).toBe("DEGRADED");
    expect(crashed.integrations[0].state).toBe("DEGRADED");

    const drift = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [makeServer({ manifestPath: validManifest })],
      registry: {
        ...emptyRegistry,
        integrations: [
          {
            integrationId: "i1",
            agentId: "antigravity",
            serverId: "srv-1",
            serverName: "fs",
            configPath: "/tmp/mcp_config.json",
            syncStatus: "conflict",
            externalChangeDetected: true,
          },
        ],
      },
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(drift.integrations[0].state).toBe("DEGRADED");
    expect(drift.integrations[0].configStatus).toBe("conflict");

    // 7. UNKNOWN (no integrations or unlinked manual server)
    const empty = evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: false,
      revokedServerIds: new Set(),
      agents: [],
      servers: [],
      registry: emptyRegistry,
      gateway: healthyGateway,
      audit: healthyAudit,
      bypass: cleanBypass,
    });
    expect(empty.globalState).toBe("UNKNOWN");
  });

  it("enforces emergency shutdown, revocation, diagnostics, recovery, and threat summary on real backend", async () => {
    const dir = makeTmp();
    const backend = new PincullisDesktopBackend({ stateDir: dir, home: dir, cwd: dir });
    try {
      // Emergency shutdown requires explicit confirm: true.
      expect(() => backend.emergencyShutdown({ confirm: false })).toThrow();

      // Seed a pending approval and confirm lockdown denies it automatically.
      const pendingPromise = backend.requestApprovalFromProxy({
        agentId: "antigravity",
        serverName: "fs",
        toolName: "delete_file",
        rule: "servers.fs.tools.delete_file.approval",
        requestHash: "a".repeat(64),
        sanitizedSummary: "delete /tmp/x",
        reason: "policy requires approval",
        timeoutMs: 5_000,
      });

      const lock = backend.emergencyShutdown({ reason: "Incident test", confirm: true });
      expect(lock.emergencyShutdown).toBe(true);
      const outcome = await pendingPromise;
      expect(outcome.approved).toBe(false);
      expect(outcome.status).toBe("denied");

      const gatesLocked = await backend.evaluateProtectionGates();
      expect(gatesLocked.globalState).toBe("BLOCKED");
      expect(gatesLocked.emergencyShutdown).toBe(true);

      // Clear lockdown resets cached verification state.
      const cleared = backend.clearEmergencyShutdown({ confirm: true });
      expect(cleared.emergencyShutdown).toBe(false);

      // Revoke and restore a specific integration authorization.
      backend.revokeIntegrationAuthorization({ serverId: "s-rev", confirm: true });
      expect((await backend.getThreatDetectionSummary()).revokedCount).toBe(1);
      backend.restoreIntegrationAuthorization({ serverId: "s-rev", confirm: true });
      expect((await backend.getThreatDetectionSummary()).revokedCount).toBe(0);

      // Diagnostics covers all 15 subsystems.
      const diag = await backend.runDiagnostics();
      expect(diag.subsystems).toHaveLength(15);

      // Controlled recovery actions never weaken policies.
      const rec = await backend.runRecoveryAction({ action: "revalidate-policies" });
      expect(rec.ok).toBe(true);
      const rec2 = await backend.runRecoveryAction({ action: "rediscover-agents" });
      expect(rec2.ok).toBe(true);
    } finally {
      await backend.shutdown();
    }
  });
});
