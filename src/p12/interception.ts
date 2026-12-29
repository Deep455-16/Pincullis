import type { ApprovalRecord } from "./approvals.js";
import type { BypassPostureReport } from "./bypass-mitigation.js";
import type { RegistrySnapshot } from "./registry.js";
import type { ToolComparisonReport } from "./tool-integrity.js";
import type { DesktopSecurityEvent, McpServerRecord } from "./types.js";

export interface InterceptionBlockItem {
  eventId: string;
  timestamp: string;
  severity: DesktopSecurityEvent["severity"];
  agentId?: string;
  server: string;
  tool?: string;
  rule: string;
  reason: string;
  remediation: string;
}

export interface InterceptionToolAlert {
  serverId: string;
  serverName: string;
  toolName: string;
  status: "NEW" | "MODIFIED" | "REQUIRES_REAPPROVAL";
  approvedHash?: string;
  currentHash?: string;
  explanation: string;
  requiresReapproval: boolean;
}

export interface InterceptionCriticalThreat {
  id: string;
  severity: "critical" | "high" | "medium";
  title: string;
  detail: string;
  remediation: string;
  targetView: "gates" | "servers" | "environments" | "gateway" | "diagnostics";
}

export interface InterceptionNotification {
  id: string;
  severity: "critical" | "high" | "warn" | "info";
  title: string;
  detail: string;
  timestamp: string;
  targetView: "interception" | "approvals" | "servers" | "environments" | "gates" | "events" | "diagnostics";
}

export interface InterceptionCenterSnapshot {
  generatedAt: string;
  immediateBlocks: InterceptionBlockItem[];
  heldApprovals: ApprovalRecord[];
  toolIntegrityAlerts: InterceptionToolAlert[];
  storeIntegrityOk: boolean;
  storeError?: string;
  criticalThreats: InterceptionCriticalThreat[];
  notifications: InterceptionNotification[];
  counts: {
    allowedCount: number;
    blockedCount: number;
    warningCount: number;
    pendingApprovalCount: number;
    modifiedToolCount: number;
    newToolCount: number;
    criticalCount: number;
    needsAttentionCount: number;
    unreadNotificationCount: number;
  };
  /** 8 chronological buckets computed strictly from real events (all 0 when no events exist). */
  trendPoints: Array<{ label: string; allowed: number; blocked: number; warnings: number }>;
  notes: string[];
}

function remediationForRule(rule: string): string {
  if (rule.includes("deny.paths") || rule.includes("path.protected")) {
    return "Path is explicitly protected. Only adjust policy if the target is non-sensitive and required.";
  }
  if (rule.includes("allow.paths")) {
    return "Add only the specific workspace path required under allow.paths in Security Policies.";
  }
  if (rule.includes("traversal") || rule.includes("symlink") || rule.includes("toctou")) {
    return "Investigate the requesting tool/agent for path escape or symlink manipulation attempts.";
  }
  if (rule.includes("hosts") || rule.includes("url.")) {
    return "Verify destination host legitimacy before adding it to allow.hosts.";
  }
  if (rule.includes("lock.") || rule.includes("definition-changed")) {
    return "Review the tool-definition diff in MCP Server Registry before reapproving.";
  }
  if (rule.includes("approval")) {
    return "Review the pending request in Approvals; expired/missing approvals fail closed.";
  }
  if (rule.includes("response.")) {
    return "Upstream output triggered response inspection; verify the server is not leaking secrets.";
  }
  return "Inspect rule citation and event evidence in Security Events or Diagnostics.";
}

export function buildInterceptionCenterSnapshot(input: {
  events: DesktopSecurityEvent[];
  approvals: ApprovalRecord[];
  servers: McpServerRecord[];
  toolReports: ToolComparisonReport[];
  registry: RegistrySnapshot;
  bypass: BypassPostureReport;
  emergencyShutdown: boolean;
  emergencyReason?: string;
}): InterceptionCenterSnapshot {
  const generatedAt = new Date().toISOString();

  const immediateBlocks: InterceptionBlockItem[] = input.events
    .filter((e) => e.decision === "block")
    .slice(0, 100)
    .map((e) => ({
      eventId: e.eventId,
      timestamp: e.timestamp,
      severity: e.severity,
      agentId: e.agentId,
      server: e.server,
      tool: e.tool,
      rule: e.rule,
      reason: e.reason,
      remediation: remediationForRule(e.rule),
    }));

  const heldApprovals = input.approvals.filter((a) => a.status === "pending");

  let storeIntegrityOk = true;
  let storeError: string | undefined;
  const toolIntegrityAlerts: InterceptionToolAlert[] = [];
  for (const rep of input.toolReports) {
    if (!rep.storeIntegrityOk) {
      storeIntegrityOk = false;
      storeError = rep.storeError ?? "tool-pins.json failed SHA-256 integrity check";
    }
    for (const t of rep.tools) {
      if (t.status === "MODIFIED" || t.status === "NEW" || t.status === "REQUIRES_REAPPROVAL") {
        toolIntegrityAlerts.push({
          serverId: rep.serverId,
          serverName: rep.serverName,
          toolName: t.toolName,
          status: t.status,
          approvedHash: t.approvedHash,
          currentHash: t.currentHash,
          explanation: t.explanation,
          requiresReapproval: t.requiresReapproval,
        });
      }
    }
  }

  const criticalThreats: InterceptionCriticalThreat[] = [];
  const notifications: InterceptionNotification[] = [];

  if (input.emergencyShutdown) {
    criticalThreats.push({
      id: "emergency-lockdown",
      severity: "critical",
      title: "Emergency Lockdown Active",
      detail: input.emergencyReason ?? "All authorizations are held fail-closed until explicitly cleared.",
      remediation: "Investigate the trigger, then clear lockdown from Diagnostics and re-verify every integration.",
      targetView: "diagnostics",
    });
    notifications.push({
      id: "notif-lockdown",
      severity: "critical",
      title: "Emergency Lockdown Active",
      detail: input.emergencyReason ?? "Authorizations held fail-closed.",
      timestamp: generatedAt,
      targetView: "diagnostics",
    });
  }

  if (!storeIntegrityOk) {
    criticalThreats.push({
      id: "pin-store-tampered",
      severity: "critical",
      title: "Tool Pin Store Integrity Failure",
      detail: storeError ?? "tool-pins.json integrityHash mismatch.",
      remediation: "Investigate unexpected modification to tool-pins.json; execution stays blocked until resolved.",
      targetView: "servers",
    });
    notifications.push({
      id: "notif-pin-store",
      severity: "critical",
      title: "Tool Pin Store Tampered",
      detail: storeError ?? "SHA-256 integrity check failed.",
      timestamp: generatedAt,
      targetView: "servers",
    });
  }

  const driftIntegrations = input.registry.integrations.filter((i) => i.externalChangeDetected);
  for (const d of driftIntegrations) {
    criticalThreats.push({
      id: `drift-${d.integrationId}`,
      severity: "high",
      title: `External Configuration Drift: ${d.serverName}`,
      detail: `External edit detected in ${d.configPath} for ${d.agentId}.`,
      remediation: "Resolve the conflict safely in IDEs & Agents without silently overwriting user edits.",
      targetView: "environments",
    });
    notifications.push({
      id: `notif-drift-${d.integrationId}`,
      severity: "warn",
      title: `Config drift on ${d.serverName}`,
      detail: `Modified outside Pincullis (${d.agentId}).`,
      timestamp: generatedAt,
      targetView: "environments",
    });
  }

  for (const s of input.servers) {
    if (!s.behindPincullis) {
      criticalThreats.push({
        id: `bypass-${s.id}`,
        severity: "high",
        title: `Direct Upstream Exposure: ${s.name}`,
        detail: `${s.agentDisplayName} can invoke ${s.name} directly without passing through Pincullis.`,
        remediation: "Activate protection in MCP Server Registry or Protection Gates to route traffic through Pincullis.",
        targetView: "gates",
      });
    }
  }

  for (const alert of toolIntegrityAlerts.slice(0, 10)) {
    notifications.push({
      id: `notif-pin-${alert.serverId}-${alert.toolName}`,
      severity: alert.status === "MODIFIED" || alert.status === "REQUIRES_REAPPROVAL" ? "high" : "warn",
      title: alert.status === "MODIFIED" ? `Modified tool blocked: ${alert.toolName}` : `New tool awaiting pin: ${alert.toolName}`,
      detail: `${alert.serverName}: ${alert.explanation}`,
      timestamp: generatedAt,
      targetView: "servers",
    });
  }

  for (const ap of heldApprovals.slice(0, 10)) {
    notifications.push({
      id: `notif-apr-${ap.approvalId}`,
      severity: "warn",
      title: `Approval required: ${ap.serverName}.${ap.toolName}`,
      detail: ap.reason,
      timestamp: ap.createdAt,
      targetView: "approvals",
    });
  }

  for (const blk of immediateBlocks.slice(0, 10)) {
    notifications.push({
      id: `notif-blk-${blk.eventId}`,
      severity: blk.severity === "critical" ? "critical" : "high",
      title: `Blocked: ${blk.server}${blk.tool ? `.${blk.tool}` : ""}`,
      detail: `${blk.rule} — ${blk.reason}`,
      timestamp: blk.timestamp,
      targetView: "interception",
    });
  }

  const allowedCount = input.events.filter((e) => e.decision === "allow").length;
  const blockedCount = input.events.filter((e) => e.decision === "block").length;
  const warningCount = input.events.filter(
    (e) => e.decision === "observe" || e.severity === "medium" || e.severity === "low",
  ).length;
  const modifiedToolCount = toolIntegrityAlerts.filter(
    (a) => a.status === "MODIFIED" || a.status === "REQUIRES_REAPPROVAL",
  ).length;
  const newToolCount = toolIntegrityAlerts.filter((a) => a.status === "NEW").length;
  const criticalCount = criticalThreats.filter((t) => t.severity === "critical").length;
  const needsAttentionCount =
    input.servers.filter((s) => s.protectionStatus !== "PROTECTED").length +
    driftIntegrations.length +
    modifiedToolCount;

  // Build 8 real chronological buckets from actual event timestamps (never fabricate!).
  const trendPoints: Array<{ label: string; allowed: number; blocked: number; warnings: number }> = [];
  if (input.events.length > 0) {
    const times = input.events.map((e) => e.timestampMs).filter((t) => Number.isFinite(t) && t > 0);
    const minT = Math.min(...times);
    const maxT = Math.max(...times);
    const span = Math.max(maxT - minT, 8);
    const buckets = Array.from({ length: 8 }, (_, i) => ({
      label: `B${i + 1}`,
      allowed: 0,
      blocked: 0,
      warnings: 0,
    }));
    for (const e of input.events) {
      if (!Number.isFinite(e.timestampMs) || e.timestampMs <= 0) continue;
      const idx = Math.min(7, Math.floor(((e.timestampMs - minT) / span) * 8));
      if (e.decision === "allow") buckets[idx].allowed++;
      else if (e.decision === "block") buckets[idx].blocked++;
      else buckets[idx].warnings++;
    }
    trendPoints.push(...buckets);
  } else {
    for (let i = 0; i < 8; i++) {
      trendPoints.push({ label: `B${i + 1}`, allowed: 0, blocked: 0, warnings: 0 });
    }
  }

  return {
    generatedAt,
    immediateBlocks,
    heldApprovals,
    toolIntegrityAlerts,
    storeIntegrityOk,
    storeError,
    criticalThreats,
    notifications: notifications.slice(0, 25),
    counts: {
      allowedCount,
      blockedCount,
      warningCount,
      pendingApprovalCount: heldApprovals.length,
      modifiedToolCount,
      newToolCount,
      criticalCount,
      needsAttentionCount,
      unreadNotificationCount: notifications.length,
    },
    trendPoints,
    notes: [
      "All counts, alerts, and trend buckets derive strictly from live local backend state (zero fabricated metrics).",
      "Explicit deny rules are enforced immediately without waiting for user confirmation.",
      "Direct upstream bypass remains possible if an AI client launches an unrouted MCP server directly.",
    ],
  };
}
