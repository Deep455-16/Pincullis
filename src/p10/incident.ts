import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { verifyEvidenceLog } from "../detect.js";
import { verifyP8AuditLog } from "../p8.js";
import {
  verifyMembershipAuditLog,
  type CoordinationRegistry,
  type SignedMembershipAction,
  type SignedRegisterRequest,
} from "../p9/coordination.js";
import type { ObservedThreatEvent, ThreatIntelEngine } from "../p9/intel.js";
import type { DistributedPolicyStore, SignedPolicyBundle } from "../p9/policy.js";
import {
  canonicalJson,
  hmacSha256Hex,
  isValidAuditKey,
  safeEqualHex,
} from "../p9/types.js";
import type { P10AlertEngine, SecurityAlert } from "./alerts.js";
import { verifyP10AuditLog, type P10SecurityAuditStore } from "./audit.js";
import type { HealthSnapshot } from "./health.js";
import {
  P10_DEFAULT_MAX_EVIDENCE_BYTES,
  P10_EVIDENCE_SCHEMA_VERSION,
  buildSecurityEvent,
  sanitizeLogString,
  type SecurityEvent,
} from "./types.js";

export interface AuditCheckEntry {
  name: "p7_detections" | "p8_auth" | "p9_membership" | "p10_security";
  file: string;
  ok: boolean;
  records: number;
  problem?: string;
}

export interface UnifiedAuditVerification {
  ok: boolean;
  checks: AuditCheckEntry[];
}

export interface AuditVerificationTargets {
  p7File?: string;
  p8File?: string;
  p8Key?: string;
  p9MembershipFile?: string;
  p9AuditKey?: string;
  p10File?: string;
  p10AuditKey?: string;
}

function verifyP8CheckpointFile(logText: string, auditKey: string, checkpointFile: string): string | undefined {
  const lines = logText.trim() ? logText.trim().split(/\r?\n/) : [];
  if (!existsSync(checkpointFile)) {
    return lines.length > 0 ? "P8 audit checkpoint is missing" : undefined;
  }
  let cp: { seq?: unknown; hash?: unknown; mac?: unknown };
  try {
    cp = JSON.parse(readFileSync(checkpointFile, "utf8")) as { seq?: unknown; hash?: unknown; mac?: unknown };
  } catch {
    return "P8 audit checkpoint is corrupt";
  }
  if (!Number.isSafeInteger(cp.seq) || typeof cp.hash !== "string" || typeof cp.mac !== "string") {
    return "P8 audit checkpoint schema is invalid";
  }
  const expectedMac = hmacSha256Hex(auditKey, `${cp.seq}:${cp.hash}`);
  if (!safeEqualHex(cp.mac, expectedMac)) return "P8 audit checkpoint HMAC mismatch";
  if (cp.seq !== lines.length) return "P8 audit checkpoint length mismatch";
  return undefined;
}

/** Verifies integrity across P7, P8, P9 membership, and P10 security audit logs (fail-closed). */
export function verifyAllSecurityAudits(targets: AuditVerificationTargets): UnifiedAuditVerification {
  const checks: AuditCheckEntry[] = [];

  if (targets.p7File) {
    if (!existsSync(targets.p7File)) {
      checks.push({ name: "p7_detections", file: targets.p7File, ok: false, records: 0, problem: "file not found" });
    } else {
      const v = verifyEvidenceLog(readFileSync(targets.p7File, "utf8"));
      checks.push({
        name: "p7_detections",
        file: targets.p7File,
        ok: v.ok,
        records: v.records,
        ...(v.ok ? {} : { problem: sanitizeLogString(v.problems[0] ?? "corrupt", 200) }),
      });
    }
  }

  if (targets.p8File) {
    if (!existsSync(targets.p8File)) {
      checks.push({ name: "p8_auth", file: targets.p8File, ok: false, records: 0, problem: "file not found" });
    } else if (!isValidAuditKey(targets.p8Key)) {
      checks.push({ name: "p8_auth", file: targets.p8File, ok: false, records: 0, problem: "P8 audit key missing or invalid" });
    } else {
      const text = readFileSync(targets.p8File, "utf8");
      const v = verifyP8AuditLog(text, targets.p8Key);
      const cpProblem = v.ok ? verifyP8CheckpointFile(text, targets.p8Key, `${targets.p8File}.checkpoint.json`) : undefined;
      checks.push({
        name: "p8_auth",
        file: targets.p8File,
        ok: v.ok && !cpProblem,
        records: v.records,
        ...(!v.ok ? { problem: v.problem } : cpProblem ? { problem: cpProblem } : {}),
      });
    }
  }

  if (targets.p9MembershipFile) {
    if (!existsSync(targets.p9MembershipFile)) {
      checks.push({ name: "p9_membership", file: targets.p9MembershipFile, ok: false, records: 0, problem: "file not found" });
    } else if (!isValidAuditKey(targets.p9AuditKey)) {
      checks.push({ name: "p9_membership", file: targets.p9MembershipFile, ok: false, records: 0, problem: "P9 audit key missing or invalid" });
    } else {
      const text = readFileSync(targets.p9MembershipFile, "utf8");
      const v = verifyMembershipAuditLog(text, targets.p9AuditKey);
      let cpProblem: string | undefined;
      if (v.ok) {
        const cpFile = `${targets.p9MembershipFile}.checkpoint.json`;
        const lines = text.trim() ? text.trim().split(/\r?\n/) : [];
        if (!existsSync(cpFile)) {
          if (lines.length > 0) cpProblem = "P9 membership checkpoint is missing";
        } else {
          try {
            const cp = JSON.parse(readFileSync(cpFile, "utf8")) as { seq?: unknown; hash?: unknown; mac?: unknown };
            if (!Number.isSafeInteger(cp.seq) || typeof cp.hash !== "string" || typeof cp.mac !== "string") {
              cpProblem = "P9 membership checkpoint schema invalid";
            } else if (!safeEqualHex(cp.mac, hmacSha256Hex(targets.p9AuditKey, `${cp.seq}:${cp.hash}`))) {
              cpProblem = "P9 membership checkpoint HMAC mismatch";
            } else if (cp.seq !== lines.length || cp.hash !== v.lastHash) {
              cpProblem = "P9 membership checkpoint mismatch";
            }
          } catch {
            cpProblem = "P9 membership checkpoint corrupt";
          }
        }
      }
      checks.push({
        name: "p9_membership",
        file: targets.p9MembershipFile,
        ok: v.ok && !cpProblem,
        records: v.records,
        ...(!v.ok ? { problem: v.problem } : cpProblem ? { problem: cpProblem } : {}),
      });
    }
  }

  if (targets.p10File) {
    if (!existsSync(targets.p10File)) {
      checks.push({ name: "p10_security", file: targets.p10File, ok: false, records: 0, problem: "file not found" });
    } else if (!isValidAuditKey(targets.p10AuditKey)) {
      checks.push({ name: "p10_security", file: targets.p10File, ok: false, records: 0, problem: "P10 audit key missing or invalid" });
    } else {
      const text = readFileSync(targets.p10File, "utf8");
      const cpFile = `${targets.p10File}.checkpoint.json`;
      const cpText = existsSync(cpFile) ? readFileSync(cpFile, "utf8") : undefined;
      const v = verifyP10AuditLog(text, targets.p10AuditKey, cpText);
      checks.push({
        name: "p10_security",
        file: targets.p10File,
        ok: v.ok,
        records: v.records,
        ...(v.ok ? {} : { problem: v.problem }),
      });
    }
  }

  return {
    ok: checks.length > 0 && checks.every((c) => c.ok),
    checks,
  };
}

export interface IncidentActionResult {
  ok: boolean;
  rule: string;
  reason: string;
  event: SecurityEvent;
}

export interface IncidentEvidenceBundle {
  schemaVersion: typeof P10_EVIDENCE_SCHEMA_VERSION;
  bundleId: string;
  generatedAt: number;
  gatewayId: string;
  correlationId?: string;
  health: HealthSnapshot;
  auditVerification?: UnifiedAuditVerification;
  policyWatermark?: { version: number; hash: string };
  membershipSummary?: {
    gatewayId: string;
    keyFingerprint: string;
    roles: string[];
    registered: boolean;
    authenticated: boolean;
    authorized: boolean;
    revoked: boolean;
    reachable: boolean;
    stale: boolean;
  }[];
  alerts: SecurityAlert[];
  events: SecurityEvent[];
  truncated: boolean;
  mac: string;
}

export function verifyEvidenceBundle(bundle: IncidentEvidenceBundle, hmacKey: string): boolean {
  if (!isValidAuditKey(hmacKey) || !bundle || typeof bundle !== "object") return false;
  if (bundle.schemaVersion !== P10_EVIDENCE_SCHEMA_VERSION || typeof bundle.mac !== "string") return false;
  const { mac, ...unsigned } = bundle;
  const expected = hmacSha256Hex(hmacKey, `p10.evidence/1:${canonicalJson(unsigned)}`);
  return safeEqualHex(mac, expected);
}

/**
 * Authorized incident response workflows preserving P9's Ed25519 trust model.
 * Unverified alerts or unauthorized actors can NEVER execute privileged actions.
 */
export class IncidentResponseWorkflow {
  constructor(private readonly gatewayId: string) {}

  quarantineTarget(params: {
    signedPolicy: SignedPolicyBundle;
    signedIntelEvent?: ObservedThreatEvent;
    registry: CoordinationRegistry;
    policyStore: DistributedPolicyStore;
    intelEngine?: ThreatIntelEngine;
    auditStore: P10SecurityAuditStore;
    alertEngine?: P10AlertEngine;
    correlationId?: string;
    now?: number;
  }): IncidentActionResult {
    const now = params.now ?? Date.now();
    const res = params.policyStore.applyBundle(params.signedPolicy, params.registry, now);
    if (!res.ok) {
      const ev = buildSecurityEvent({
        gatewayId: this.gatewayId,
        correlationId: params.correlationId,
        timestamp: now,
        source: "p10",
        category: "incident",
        severity: "high",
        outcome: "deny",
        rule: res.rule,
        summary: `Quarantine policy rejected: ${res.reason}`,
        actorId: params.signedPolicy?.publisherId,
      });
      params.auditStore.append(ev);
      params.alertEngine?.process(ev, now);
      return { ok: false, rule: res.rule, reason: res.reason, event: ev };
    }

    if (params.signedIntelEvent && params.intelEngine) {
      params.intelEngine.ingestObservation(params.signedIntelEvent, params.registry, now);
    }

    const ev = buildSecurityEvent({
      gatewayId: this.gatewayId,
      correlationId: params.correlationId,
      timestamp: now,
      source: "p10",
      category: "incident",
      severity: "critical",
      outcome: "quarantine",
      rule: "p10.incident.quarantined",
      summary: `Quarantine policy v${res.version} applied`,
      actorId: params.signedPolicy.publisherId,
      metadata: { policyVersion: res.version ?? 0 },
    });
    params.auditStore.append(ev);
    params.alertEngine?.process(ev, now);
    return { ok: true, rule: "p10.incident.quarantined", reason: `quarantine policy v${res.version} applied`, event: ev };
  }

  revokeGateway(params: {
    signedAction: SignedMembershipAction;
    registry: CoordinationRegistry;
    auditStore: P10SecurityAuditStore;
    alertEngine?: P10AlertEngine;
    correlationId?: string;
    now?: number;
  }): IncidentActionResult {
    const now = params.now ?? Date.now();
    if (params.signedAction.action !== "revoke") {
      const ev = buildSecurityEvent({
        gatewayId: this.gatewayId,
        correlationId: params.correlationId,
        timestamp: now,
        source: "p10",
        category: "revocation",
        severity: "high",
        outcome: "deny",
        rule: "p10.incident.invalid-action",
        summary: `Expected revoke action, got "${params.signedAction.action}"`,
        actorId: params.signedAction.actorId,
        targetId: params.signedAction.targetGatewayId,
      });
      params.auditStore.append(ev);
      return { ok: false, rule: ev.rule, reason: ev.summary, event: ev };
    }

    const res = params.registry.applyMembershipAction(params.signedAction, now);
    const ev = buildSecurityEvent({
      gatewayId: this.gatewayId,
      correlationId: params.correlationId,
      timestamp: now,
      source: "p10",
      category: "revocation",
      severity: res.ok ? "critical" : "high",
      outcome: res.ok ? "revoke" : "deny",
      rule: res.rule,
      summary: res.ok
        ? `Gateway "${params.signedAction.targetGatewayId}" revoked by "${params.signedAction.actorId}"`
        : `Revocation denied: ${res.reason}`,
      actorId: params.signedAction.actorId,
      targetId: params.signedAction.targetGatewayId,
    });
    params.auditStore.append(ev);
    params.alertEngine?.process(ev, now);
    return { ok: res.ok, rule: res.rule, reason: res.reason, event: ev };
  }

  recoverGateway(params: {
    signedRegister: SignedRegisterRequest;
    signedAuthorize?: SignedMembershipAction;
    registry: CoordinationRegistry;
    auditStore: P10SecurityAuditStore;
    alertEngine?: P10AlertEngine;
    correlationId?: string;
    now?: number;
  }): IncidentActionResult {
    const now = params.now ?? Date.now();
    const reg = params.registry.register(params.signedRegister, now);
    if (!reg.ok) {
      const ev = buildSecurityEvent({
        gatewayId: this.gatewayId,
        correlationId: params.correlationId,
        timestamp: now,
        source: "p10",
        category: reg.rule === "p9.coord.revoked" ? "revocation" : "incident",
        severity: reg.rule === "p9.coord.revoked" ? "critical" : "high",
        outcome: "deny",
        rule: reg.rule,
        summary: `Recovery rejected for "${params.signedRegister.gatewayId}": ${reg.reason}`,
        targetId: params.signedRegister.gatewayId,
      });
      params.auditStore.append(ev);
      params.alertEngine?.process(ev, now);
      return { ok: false, rule: reg.rule, reason: reg.reason, event: ev };
    }

    if (params.signedAuthorize) {
      const auth = params.registry.applyMembershipAction(params.signedAuthorize, now);
      if (!auth.ok) {
        const ev = buildSecurityEvent({
          gatewayId: this.gatewayId,
          correlationId: params.correlationId,
          timestamp: now,
          source: "p10",
          category: "incident",
          severity: "high",
          outcome: "deny",
          rule: auth.rule,
          summary: `Recovery authorization denied: ${auth.reason}`,
          actorId: params.signedAuthorize.actorId,
          targetId: params.signedAuthorize.targetGatewayId,
        });
        params.auditStore.append(ev);
        params.alertEngine?.process(ev, now);
        return { ok: false, rule: auth.rule, reason: auth.reason, event: ev };
      }
    }

    const ev = buildSecurityEvent({
      gatewayId: this.gatewayId,
      correlationId: params.correlationId,
      timestamp: now,
      source: "p10",
      category: "incident",
      severity: "info",
      outcome: "recover",
      rule: "p10.incident.recovered",
      summary: `Gateway "${params.signedRegister.gatewayId}" safely re-registered`,
      targetId: params.signedRegister.gatewayId,
    });
    params.auditStore.append(ev);
    return { ok: true, rule: ev.rule, reason: ev.summary, event: ev };
  }

  collectEvidenceBundle(params: {
    correlationId?: string;
    health: HealthSnapshot;
    auditStore: P10SecurityAuditStore;
    alertEngine: P10AlertEngine;
    registry?: CoordinationRegistry;
    policyStore?: DistributedPolicyStore;
    auditVerification?: UnifiedAuditVerification;
    hmacKey: string;
    maxBytes?: number;
    now?: number;
  }): IncidentEvidenceBundle {
    if (!isValidAuditKey(params.hmacKey)) {
      throw new Error("P10 evidence bundle HMAC key must be at least 32 characters");
    }
    const now = params.now ?? Date.now();
    const maxBytes = params.maxBytes ?? P10_DEFAULT_MAX_EVIDENCE_BYTES;
    const events = params.auditStore.query({ correlationId: params.correlationId, limit: 500 });
    const alerts = params.alertEngine.listAlerts({ limit: 200 });
    // Public metadata only — NEVER include private keys, raw tokens, or PEM material.
    const membershipSummary = params.registry?.listStatuses(now).map((m) => ({
      gatewayId: m.gatewayId,
      keyFingerprint: m.keyFingerprint,
      roles: [...m.roles],
      registered: m.registered,
      authenticated: m.authenticated,
      authorized: m.authorized,
      revoked: m.revoked,
      reachable: m.reachable,
      stale: m.stale,
    }));
    const policyWatermark = params.policyStore?.getWatermark();

    let keptEvents = [...events];
    let keptAlerts = [...alerts];
    let truncated = false;

    const buildUnsigned = () => ({
      schemaVersion: P10_EVIDENCE_SCHEMA_VERSION as typeof P10_EVIDENCE_SCHEMA_VERSION,
      bundleId: `evb-${randomUUID()}`,
      generatedAt: now,
      gatewayId: this.gatewayId,
      ...(params.correlationId ? { correlationId: params.correlationId } : {}),
      health: params.health,
      ...(params.auditVerification ? { auditVerification: params.auditVerification } : {}),
      ...(policyWatermark ? { policyWatermark } : {}),
      ...(membershipSummary ? { membershipSummary } : {}),
      alerts: keptAlerts,
      events: keptEvents,
      truncated,
    });

    let unsigned = buildUnsigned();
    while (Buffer.byteLength(JSON.stringify(unsigned), "utf8") > maxBytes - 128 && (keptEvents.length > 0 || keptAlerts.length > 0)) {
      truncated = true;
      if (keptEvents.length >= keptAlerts.length && keptEvents.length > 0) {
        keptEvents = keptEvents.slice(Math.ceil(keptEvents.length / 2));
      } else if (keptAlerts.length > 0) {
        keptAlerts = keptAlerts.slice(Math.ceil(keptAlerts.length / 2));
      }
      unsigned = buildUnsigned();
    }

    const mac = hmacSha256Hex(params.hmacKey, `p10.evidence/1:${canonicalJson(unsigned)}`);
    return { ...unsigned, mac };
  }
}
