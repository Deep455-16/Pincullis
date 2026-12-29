import { existsSync } from "node:fs";
import { loadManifest } from "../manifest.js";
import { detectCapabilities } from "../platform.js";
import type { BypassPostureReport } from "./bypass-mitigation.js";
import type { RegistrySnapshot } from "./registry.js";
import type { SiemStatusSnapshot } from "./siem.js";
import type { ToolComparisonReport } from "./tool-integrity.js";
import type {
  AgentRecord,
  DesktopAuditStatus,
  DesktopSecurityEvent,
  GatewayStatusSnapshot,
  McpServerRecord,
} from "./types.js";

export type ProtectionGateState =
  | "PROTECTED"
  | "PARTIALLY_PROTECTED"
  | "UNPROTECTED"
  | "INITIALIZING"
  | "DEGRADED"
  | "BLOCKED"
  | "UNKNOWN";

export const PROTECTION_GATE_STATES: readonly ProtectionGateState[] = [
  "PROTECTED",
  "PARTIALLY_PROTECTED",
  "UNPROTECTED",
  "INITIALIZING",
  "DEGRADED",
  "BLOCKED",
  "UNKNOWN",
] as const;

export interface GateCriteriaCheck {
  id: string;
  label: string;
  status: "pass" | "warn" | "fail" | "unknown";
  detail: string;
}

export interface IntegrationGateRecord {
  integrationKey: string;
  agentId: string;
  agentDisplayName: string;
  serverId: string;
  serverName: string;
  category: string;
  transport: string;
  state: ProtectionGateState;
  discoveryStatus: "discovered" | "manual" | "imported";
  configStatus: "valid" | "missing" | "drift" | "conflict";
  gatewayRoutingStatus: "routed" | "direct" | "unsupported" | "unknown";
  policyStatus: "valid" | "invalid" | "missing";
  verificationStatus: "verified" | "partial" | "failed" | "unverified";
  manifestPath?: string;
  lastHealthCheckAt: string;
  lastVerifiedAt?: string;
  lastFailure?: string;
  riskExplanation: string;
  remediations: string[];
  revoked: boolean;
}

export interface ProtectionGateOverview {
  globalState: ProtectionGateState;
  operationalMode: "enforce" | "emergency-lockdown";
  emergencyShutdown: boolean;
  emergencyReason?: string;
  evaluatedAt: string;
  criteriaChecks: GateCriteriaCheck[];
  summaryCounts: Record<ProtectionGateState, number>;
  integrations: IntegrationGateRecord[];
}

export interface SubsystemDiagnosticRecord {
  id: string;
  name: string;
  status: "pass" | "warn" | "fail" | "unknown" | "not-applicable" | "unsupported";
  lastCheck: string;
  detail: string;
  error?: string;
  recoveryAction?: "restart-gateway-monitor" | "rediscover-agents" | "revalidate-policies" | "reconcile-registry" | "reverify-all" | "clear-lockdown";
}

export interface DiagnosticsReport {
  overallStatus: "healthy" | "degraded" | "critical";
  checkedAt: string;
  subsystems: SubsystemDiagnosticRecord[];
}

export interface ThreatDetectionSummary {
  generatedAt: string;
  totalEvents: number;
  blockedCalls: number;
  policyViolations: number;
  p7Detections: number;
  configDriftCount: number;
  bypassRiskCount: number;
  revokedCount: number;
  pendingApprovals: number;
  recentThreats: DesktopSecurityEvent[];
  notes: string[];
}

export interface ProtectionGateContext {
  initializing?: boolean;
  backendReady: boolean;
  ipcReady: boolean;
  emergencyShutdown: boolean;
  emergencyReason?: string;
  revokedServerIds: Set<string>;
  agents: AgentRecord[];
  servers: McpServerRecord[];
  registry: RegistrySnapshot;
  gateway: GatewayStatusSnapshot;
  audit: DesktopAuditStatus;
  bypass: BypassPostureReport;
  toolReports?: ToolComparisonReport[];
}

function emptyCounts(): Record<ProtectionGateState, number> {
  return {
    PROTECTED: 0,
    PARTIALLY_PROTECTED: 0,
    UNPROTECTED: 0,
    INITIALIZING: 0,
    DEGRADED: 0,
    BLOCKED: 0,
    UNKNOWN: 0,
  };
}

function isManifestLoadable(manifestPath: string | undefined): { status: "valid" | "invalid" | "missing"; error?: string } {
  if (!manifestPath) return { status: "missing" };
  if (!existsSync(manifestPath)) return { status: "invalid", error: `Manifest file not found: ${manifestPath}` };
  try {
    loadManifest(manifestPath);
    return { status: "valid" };
  } catch (e) {
    return { status: "invalid", error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Authoritative, fail-closed protection gate evaluator.
 * Never authorizes or reports PROTECTED without verified routing, valid manifest,
 * lock integrity, healthy gateway, and live verification evidence.
 */
export function evaluateProtectionGates(ctx: ProtectionGateContext): ProtectionGateOverview {
  const evaluatedAt = new Date().toISOString();
  const caps = detectCapabilities();
  const counts = emptyCounts();

  const driftedCount = ctx.registry.integrations.filter(
    (i) => i.externalChangeDetected || i.syncStatus === "conflict" || i.syncStatus === "drifted",
  ).length;

  let invalidPolicyCount = 0;
  let validPolicyCount = 0;
  const manifestCache = new Map<string, { status: "valid" | "invalid" | "missing"; error?: string }>();
  for (const s of ctx.servers) {
    if (!s.manifestPath) continue;
    if (!manifestCache.has(s.manifestPath)) {
      manifestCache.set(s.manifestPath, isManifestLoadable(s.manifestPath));
    }
    const res = manifestCache.get(s.manifestPath)!;
    if (res.status === "valid") validPolicyCount++;
    else if (res.status === "invalid") invalidPolicyCount++;
  }

  const integrations: IntegrationGateRecord[] = ctx.servers.map((s) => {
    const revoked = ctx.revokedServerIds.has(s.id);
    const regMatch = ctx.registry.integrations.find(
      (i) => i.agentId === s.agentId && (i.serverName === s.name || i.serverId === s.id),
    );
    const hasConflict = Boolean(regMatch && (regMatch.externalChangeDetected || regMatch.syncStatus === "conflict"));
    const hasDrift = Boolean(regMatch && regMatch.syncStatus === "drifted");
    const manifestCheck = s.manifestPath
      ? (manifestCache.get(s.manifestPath) ?? isManifestLoadable(s.manifestPath))
      : { status: "missing" as const };
    const toolReport = ctx.toolReports?.find((r) => r.serverId === s.id);
    const pinStoreTampered = Boolean(toolReport && !toolReport.storeIntegrityOk);
    const hasModifiedTool = Boolean(toolReport && toolReport.summary.modified > 0);

    const configStatus: IntegrationGateRecord["configStatus"] = hasConflict
      ? "conflict"
      : hasDrift
        ? "drift"
        : !s.configPath && s.source === "discovered"
          ? "missing"
          : "valid";

    const gatewayRoutingStatus: IntegrationGateRecord["gatewayRoutingStatus"] = !s.transportSupportedForProtection
      ? (s.behindPincullis ? "routed" : "unsupported")
      : s.behindPincullis
        ? "routed"
        : s.configPath
          ? "direct"
          : "unknown";

    const verificationStatus: IntegrationGateRecord["verificationStatus"] = s.liveVerified
      ? "verified"
      : s.protectionStatus === "PARTIALLY_PROTECTED"
        ? "partial"
        : s.protectionStatus === "UNPROTECTED"
          ? "failed"
          : "unverified";

    let state: ProtectionGateState;
    let lastFailure: string | undefined;
    let riskExplanation: string;
    const remediations: string[] = [];

    if (ctx.initializing) {
      state = "INITIALIZING";
      riskExplanation = "Backend and gateway initialization are still in progress; execution is not yet authorized.";
    } else if (!ctx.backendReady || !ctx.ipcReady) {
      state = "DEGRADED";
      lastFailure = !ctx.backendReady ? "Backend unavailable" : "IPC dispatcher unavailable";
      riskExplanation = "Management backend or IPC channel is unavailable; security state cannot be confirmed.";
      remediations.push("Reinitialize the backend from the recovery screen or Diagnostics.");
    } else if (ctx.emergencyShutdown) {
      state = "BLOCKED";
      lastFailure = ctx.emergencyReason ?? "Emergency lockdown active";
      riskExplanation = "Global emergency shutdown is active. All authorizations are held fail-closed.";
      remediations.push("Investigate the incident, then explicitly clear Emergency Lockdown and re-verify.");
    } else if (revoked) {
      state = "BLOCKED";
      lastFailure = "Integration authorization revoked by administrator";
      riskExplanation = "This integration is explicitly revoked and blocked from authorized execution.";
      remediations.push("Restore authorization only after reviewing policy and running live verification.");
    } else if (pinStoreTampered) {
      state = "BLOCKED";
      lastFailure = toolReport?.storeError ?? "Tool pin store integrity check failed";
      riskExplanation = "tool-pins.json failed integrity verification; fail-closed gate denies execution.";
      remediations.push("Investigate unexpected edits to tool-pins.json and re-approve trusted tools.");
    } else if (hasModifiedTool) {
      state = "BLOCKED";
      lastFailure = `${toolReport!.summary.modified} tool definition(s) modified since approval`;
      riskExplanation = "Tool definition SHA-256 mismatch detected (potential rug-pull); execution is blocked until reapproved.";
      remediations.push("Review the exact field-by-field diff in MCP Server Registry and explicitly reapprove.");
    } else if (manifestCheck.status === "invalid") {
      state = "BLOCKED";
      lastFailure = manifestCheck.error ?? "Policy manifest invalid or missing";
      riskExplanation = "Referenced policy manifest failed validation; fail-closed gate denies execution.";
      remediations.push("Fix or regenerate the manifest in Security Policies and re-verify.");
    } else if (!ctx.gateway.healthy) {
      state = "DEGRADED";
      lastFailure = ctx.gateway.warnings[0] ?? "Gateway supervisor reports unhealthy state";
      riskExplanation = "Gateway health check failed; protected integrations cannot guarantee enforcement.";
      remediations.push("Inspect Gateway Operations and restart the gateway monitor.");
    } else if (hasConflict) {
      state = "DEGRADED";
      lastFailure = "External IDE configuration edit conflicts with central registry";
      riskExplanation = "Configuration drift detected outside Pincullis; routing integrity may have changed.";
      remediations.push("Resolve the conflict in IDEs & Agents without silently overwriting external changes.");
    } else if (!s.transportSupportedForProtection && !s.behindPincullis) {
      state = "UNPROTECTED";
      lastFailure = `Direct ${s.transport} endpoint bypasses Pincullis`;
      riskExplanation = `Remote "${s.transport}" endpoint is not routed through a loopback Pincullis remote gateway.`;
      remediations.push("Route the endpoint through `pincullis proxy-http` or `pincullis proxy-sse`.");
    } else if (!s.behindPincullis) {
      if (s.configPath) {
        state = "UNPROTECTED";
        lastFailure = "Direct upstream launch without Pincullis gateway";
        riskExplanation = "Agent invokes the upstream MCP server directly (direct upstream bypass).";
        remediations.push("Activate protection in MCP Server Registry (preview, backup, lock, and verify).");
      } else {
        state = "UNKNOWN";
        riskExplanation = "Server is registered in Pincullis but not yet linked to a verified IDE configuration.";
        remediations.push("Assign this server to an IDE and activate protection.");
      }
    } else if (s.protectionStatus === "PROTECTED" && s.locked && s.liveVerified && manifestCheck.status === "valid") {
      state = "PROTECTED";
      riskExplanation = "Routed behind Pincullis, pinned, locked, manifest valid, and live verification passed.";
    } else if (s.behindPincullis && s.locked) {
      state = "PARTIALLY_PROTECTED";
      lastFailure = s.liveVerified ? "One or more verification checks incomplete" : "Live verification not yet completed";
      riskExplanation = "Routed and locked behind Pincullis, but full live enforcement verification is incomplete.";
      remediations.push("Run live verification in Protection Gates to confirm end-to-end enforcement.");
    } else if (s.behindPincullis) {
      state = "PARTIALLY_PROTECTED";
      lastFailure = "Lockfile missing or unverified";
      riskExplanation = "Server routes through Pincullis, but tool definitions are not yet verified against a valid lockfile.";
      remediations.push("Lock tool definitions and run live verification.");
    } else {
      state = "UNKNOWN";
      riskExplanation = "Insufficient trustworthy evidence to determine actual protection posture.";
      remediations.push("Run Verify Protection to collect live evidence.");
    }

    counts[state] += 1;
    return {
      integrationKey: `${s.agentId}:${s.id}`,
      agentId: s.agentId,
      agentDisplayName: s.agentDisplayName,
      serverId: s.id,
      serverName: s.name,
      category: s.category,
      transport: s.transport,
      state,
      discoveryStatus: s.source,
      configStatus,
      gatewayRoutingStatus,
      policyStatus: manifestCheck.status,
      verificationStatus,
      manifestPath: s.manifestPath,
      lastHealthCheckAt: evaluatedAt,
      lastVerifiedAt: s.lastVerifiedAt,
      lastFailure,
      riskExplanation,
      remediations,
      revoked,
    };
  });

  // 12 authoritative global gate criteria.
  const criteriaChecks: GateCriteriaCheck[] = [
    {
      id: "backend-ready",
      label: "1. Backend readiness",
      status: ctx.initializing ? "warn" : ctx.backendReady ? "pass" : "fail",
      detail: ctx.initializing ? "Initializing" : ctx.backendReady ? "Management backend ready" : "Backend unavailable",
    },
    {
      id: "ipc-ready",
      label: "2. IPC readiness",
      status: ctx.ipcReady ? "pass" : "fail",
      detail: ctx.ipcReady ? "IPC dispatcher accepting validated calls" : "IPC dispatcher unavailable",
    },
    {
      id: "gateway-health",
      label: "3. Gateway health",
      status: ctx.gateway.healthy ? "pass" : "fail",
      detail: ctx.gateway.healthy ? `Healthy (${ctx.gateway.processes.length} tracked process(es))` : (ctx.gateway.warnings[0] ?? "Gateway unhealthy"),
    },
    {
      id: "policy-validity",
      label: "4. Policy validity",
      status: invalidPolicyCount > 0 ? "fail" : validPolicyCount > 0 ? "pass" : "warn",
      detail: invalidPolicyCount > 0
        ? `${invalidPolicyCount} invalid manifest(s) detected`
        : `${validPolicyCount} valid manifest(s) loaded`,
    },
    {
      id: "policy-integrity",
      label: "5. Audit & lock integrity",
      status: ctx.audit.healthy ? "pass" : "fail",
      detail: ctx.audit.healthy
        ? `${ctx.audit.checks.length} audit source(s) verified`
        : `${ctx.audit.checks.filter((c) => !c.ok).length} audit check(s) failed`,
    },
    {
      id: "ide-integration",
      label: "6. IDE integration status",
      status: ctx.agents.some((a) => a.installed) ? "pass" : "warn",
      detail: `${ctx.agents.filter((a) => a.installed).length} IDE/agent installation(s) detected`,
    },
    {
      id: "mcp-registration",
      label: "7. MCP server registration",
      status: ctx.servers.length > 0 ? "pass" : "warn",
      detail: `${ctx.servers.length} server(s) discovered or registered`,
    },
    {
      id: "transport-compatibility",
      label: "8. Transport compatibility",
      status: ctx.servers.some((s) => !s.transportSupportedForProtection && !s.behindPincullis) ? "warn" : "pass",
      detail: ctx.servers.some((s) => !s.transportSupportedForProtection && !s.behindPincullis)
        ? "One or more direct remote endpoints require proxy-http/proxy-sse"
        : "All discovered servers use supported or routed transports",
    },
    {
      id: "upstream-identity",
      label: "9. Upstream process pinning",
      status: ctx.servers.some((s) => s.behindPincullis && !s.pinned) ? "fail" : "pass",
      detail: ctx.servers.some((s) => s.behindPincullis && !s.pinned)
        ? "Unpinned upstream launch detected"
        : "No unpinned routed upstream launches detected",
    },
    {
      id: "config-integrity",
      label: "10. Configuration drift & integrity",
      status: driftedCount > 0 ? "warn" : "pass",
      detail: driftedCount > 0
        ? `${driftedCount} integration(s) have external edits or drift`
        : "No configuration drift detected in central registry",
    },
    {
      id: "enforcement-readiness",
      label: "11. Emergency lockdown state",
      status: ctx.emergencyShutdown ? "fail" : "pass",
      detail: ctx.emergencyShutdown ? `LOCKDOWN: ${ctx.emergencyReason ?? "manual emergency shutdown"}` : "Normal enforce mode",
    },
    {
      id: "platform-capabilities",
      label: "12. Platform security capabilities",
      status: caps.osSandbox.available && caps.kernelNoFollow ? "pass" : "warn",
      detail: `sandbox=${caps.osSandbox.backend} (available=${caps.osSandbox.available}), O_NOFOLLOW=${caps.kernelNoFollow}`,
    },
  ];

  // Global state is strictly conservative (never falsely reports PROTECTED).
  let globalState: ProtectionGateState;
  if (ctx.initializing) globalState = "INITIALIZING";
  else if (ctx.emergencyShutdown) globalState = "BLOCKED";
  else if (!ctx.backendReady || !ctx.ipcReady || !ctx.gateway.healthy || !ctx.audit.healthy) globalState = "DEGRADED";
  else if (integrations.length === 0) globalState = "UNKNOWN";
  else if (counts.BLOCKED > 0 && counts.PROTECTED === 0) globalState = "BLOCKED";
  else if (counts.UNPROTECTED > 0) globalState = "UNPROTECTED";
  else if (counts.DEGRADED > 0) globalState = "DEGRADED";
  else if (counts.PARTIALLY_PROTECTED > 0 || counts.BLOCKED > 0) globalState = "PARTIALLY_PROTECTED";
  else if (counts.UNKNOWN > 0 && counts.PROTECTED === 0) globalState = "UNKNOWN";
  else if (counts.PROTECTED === integrations.length) globalState = "PROTECTED";
  else globalState = "PARTIALLY_PROTECTED";

  return {
    globalState,
    operationalMode: ctx.emergencyShutdown ? "emergency-lockdown" : "enforce",
    emergencyShutdown: ctx.emergencyShutdown,
    emergencyReason: ctx.emergencyReason,
    evaluatedAt,
    criteriaChecks,
    summaryCounts: counts,
    integrations,
  };
}

export interface DiagnosticsContext {
  backendReady: boolean;
  ipcReady: boolean;
  emergencyShutdown: boolean;
  emergencyReason?: string;
  agents: AgentRecord[];
  servers: McpServerRecord[];
  registry: RegistrySnapshot;
  gateway: GatewayStatusSnapshot;
  audit: DesktopAuditStatus;
  siem: SiemStatusSnapshot;
  stateDir: string;
  transports: Array<{ type: string; supported: boolean; reason: string }>;
}

export function runSubsystemDiagnostics(ctx: DiagnosticsContext): DiagnosticsReport {
  const checkedAt = new Date().toISOString();
  const caps = detectCapabilities();
  const drifted = ctx.registry.integrations.filter((i) => i.externalChangeDetected || i.syncStatus === "conflict").length;
  const badPolicies = ctx.servers.filter((s) => s.manifestPath && !existsSync(s.manifestPath)).length;

  const subsystems: SubsystemDiagnosticRecord[] = [
    {
      id: "electron-main",
      name: "Electron Main Host",
      status: process.versions.electron ? "pass" : "not-applicable",
      lastCheck: checkedAt,
      detail: process.versions.electron
        ? `Electron ${process.versions.electron} (Node ${process.versions.node})`
        : `CLI/Node.js execution mode (${process.versions.node}); Electron runtime not applicable in this invocation`,
    },
    {
      id: "ipc-dispatcher",
      name: "IPC Dispatcher",
      status: ctx.ipcReady ? "pass" : "fail",
      lastCheck: checkedAt,
      detail: ctx.ipcReady ? "Validated IPC dispatcher active and ready" : "IPC dispatcher unavailable",
      error: ctx.ipcReady ? undefined : "IPC dispatcher is not ready",
    },
    {
      id: "backend-init",
      name: "Backend Initialization",
      status: ctx.backendReady ? "pass" : "fail",
      lastCheck: checkedAt,
      detail: ctx.backendReady ? "PincullisDesktopBackend initialized deterministically" : "Backend not initialized",
    },
    {
      id: "management-api",
      name: "Management API",
      status: ctx.backendReady ? "pass" : "fail",
      lastCheck: checkedAt,
      detail: "Typed allowlisted RPC dispatcher enforcing strict Zod schemas",
    },
    {
      id: "gateway-process",
      name: "Gateway Process Supervisor",
      status: ctx.gateway.staleProcessCount > 0 ? "warn" : "pass",
      lastCheck: checkedAt,
      detail: `${ctx.gateway.processes.length} tracked, ${ctx.gateway.staleProcessCount} stale`,
      recoveryAction: "restart-gateway-monitor",
    },
    {
      id: "gateway-health",
      name: "Gateway Health",
      status: ctx.emergencyShutdown ? "fail" : ctx.gateway.healthy ? "pass" : "fail",
      lastCheck: checkedAt,
      detail: ctx.emergencyShutdown ? `Emergency lockdown active: ${ctx.emergencyReason ?? "manual"}` : (ctx.gateway.healthy ? "Healthy" : "Unhealthy"),
      recoveryAction: ctx.emergencyShutdown ? "clear-lockdown" : "restart-gateway-monitor",
    },
    {
      id: "policy-engine",
      name: "Policy Engine",
      status: badPolicies > 0 ? "fail" : "pass",
      lastCheck: checkedAt,
      detail: badPolicies > 0 ? `${badPolicies} missing/invalid manifest reference(s)` : "Manifest parser & validator operational",
      recoveryAction: "revalidate-policies",
    },
    {
      id: "config-registry",
      name: "Configuration Registry",
      status: drifted > 0 ? "warn" : "pass",
      lastCheck: checkedAt,
      detail: `v${ctx.registry.configVersion} · ${ctx.registry.servers.length} server(s) · ${ctx.registry.integrations.length} integration(s) · ${drifted} conflict(s)`,
      recoveryAction: "reconcile-registry",
    },
    {
      id: "ide-adapters",
      name: "IDE Adapters",
      status: ctx.agents.length > 0 ? "pass" : "warn",
      lastCheck: checkedAt,
      detail: `${ctx.agents.filter((a) => a.installed).length}/${ctx.agents.length} adapter(s) detected on host`,
      recoveryAction: "rediscover-agents",
    },
    {
      id: "mcp-transports",
      name: "MCP Transports",
      status: "pass",
      lastCheck: checkedAt,
      detail: ctx.transports.map((t) => `${t.type}:${t.supported ? "enforced" : "proxy-required"}`).join(" · "),
    },
    {
      id: "audit-subsystem",
      name: "Audit & Evidence Subsystem",
      status: ctx.audit.healthy ? "pass" : "fail",
      lastCheck: checkedAt,
      detail: `${ctx.audit.checks.length} chain(s) checked · ${ctx.audit.backupCount} backup(s) · ${ctx.audit.policyHistoryCount} snapshot(s)`,
      error: ctx.audit.healthy ? undefined : ctx.audit.warnings[0],
    },
    {
      id: "secure-storage",
      name: "Secure Local Storage",
      status: existsSync(ctx.stateDir) ? "pass" : "warn",
      lastCheck: checkedAt,
      detail: `State directory: ${ctx.stateDir} (owner-only 0700/0600)`,
    },
    {
      id: "update-subsystem",
      name: "Update Subsystem",
      status: process.env.PINCULLIS_UPDATE_PUBLIC_KEY ? "pass" : "unsupported",
      lastCheck: checkedAt,
      detail: process.env.PINCULLIS_UPDATE_PUBLIC_KEY
        ? "Ed25519 release public key configured; signed update verification active"
        : "Ed25519 signature verification ready; automatic network updates unsupported until release public key is configured (LIM-10)",
    },
    {
      id: "siem-exporter",
      name: "SIEM Exporter",
      status: !ctx.siem.enabled ? "pass" : ctx.siem.lastDeliveryStatus === "failed" ? "warn" : "pass",
      lastCheck: checkedAt,
      detail: ctx.siem.enabled ? `${ctx.siem.format} · delivered=${ctx.siem.deliveredCount} failed=${ctx.siem.failedCount}` : "Opt-in disabled (local-only privacy mode)",
    },
    {
      id: "platform-security",
      name: "Platform Security Capabilities",
      status: caps.osSandbox.available && caps.kernelNoFollow ? "pass" : "warn",
      lastCheck: checkedAt,
      detail: `${process.platform}/${process.arch} · sandbox=${caps.osSandbox.backend} (${caps.osSandbox.available ? "available" : "unavailable"}) · O_NOFOLLOW=${caps.kernelNoFollow}`,
    },
  ];

  const hasFail = subsystems.some((s) => s.status === "fail");
  const hasWarn = subsystems.some((s) => s.status === "warn");
  return {
    overallStatus: hasFail ? "critical" : hasWarn ? "degraded" : "healthy",
    checkedAt,
    subsystems,
  };
}

export function buildThreatDetectionSummary(ctx: {
  events: DesktopSecurityEvent[];
  bypass: BypassPostureReport;
  registry: RegistrySnapshot;
  revokedServerIds: Set<string>;
  pendingApprovals: number;
}): ThreatDetectionSummary {
  const blocked = ctx.events.filter((e) => e.decision === "block");
  const policyViolations = blocked.filter((e) => /deny\.|allow\.|traversal|protected|secret|sql\.|terminal\.|git\./.test(e.rule));
  const p7Detections = ctx.events.filter((e) => e.source === "p7-detection");
  const configDriftCount = ctx.registry.integrations.filter(
    (i) => i.externalChangeDetected || i.syncStatus === "conflict" || i.syncStatus === "drifted",
  ).length;
  const recentThreats = ctx.events
    .filter((e) => e.decision === "block" || e.severity === "high" || e.severity === "critical" || e.source === "p7-detection")
    .slice(0, 50);

  return {
    generatedAt: new Date().toISOString(),
    totalEvents: ctx.events.length,
    blockedCalls: blocked.length,
    policyViolations: policyViolations.length,
    p7Detections: p7Detections.length,
    configDriftCount,
    bypassRiskCount: ctx.bypass.directUnroutedCount + ctx.bypass.duplicateDirectCount + ctx.bypass.exposedCredentialsCount,
    revokedCount: ctx.revokedServerIds.size,
    pendingApprovals: ctx.pendingApprovals,
    recentThreats,
    notes: [
      "All counts reflect live local audit logs, P7 detection chains, central registry drift checks, and bypass scans only.",
      "Pincullis observes MCP-boundary and configured process-tree activity; it cannot attribute attacker identity.",
    ],
  };
}
