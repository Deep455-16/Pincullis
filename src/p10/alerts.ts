import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { withP9FileLock } from "../p9/coordination.js";
import {
  canonicalJson,
  hmacSha256Hex,
  isValidAuditKey,
  safeEqualHex,
  safeJsonParse,
  sha256Hex,
} from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow } from "../safefs.js";
import {
  P10_ALERT_SCHEMA_VERSION,
  P10_SEVERITY_RANK,
  p10SeveritySchema,
  sanitizeLogString,
  type P10AlertsConfig,
  type P10Severity,
  type SecurityEvent,
} from "./types.js";

export const alertStatusSchema = z.enum(["open", "acknowledged", "resolved"]);

export const securityAlertSchema = z.strictObject({
  schemaVersion: z.literal(P10_ALERT_SCHEMA_VERSION),
  alertId: z.string().min(4).max(128),
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  ruleId: z.string().min(1).max(128),
  severity: p10SeveritySchema,
  title: z.string().min(1).max(160),
  summary: z.string().min(1).max(512),
  gatewayId: z.string().min(1).max(64),
  correlationIds: z.array(z.string()).max(20),
  eventIds: z.array(z.string()).max(20),
  occurrenceCount: z.number().int().positive(),
  firstSeenAt: z.number().int().positive(),
  lastSeenAt: z.number().int().positive(),
  status: alertStatusSchema,
});

export type SecurityAlert = z.infer<typeof securityAlertSchema>;

const persistedAlertStateSchema = z.strictObject({
  schemaVersion: z.literal("p10.alerts.state/1"),
  alerts: z.array(securityAlertSchema),
});

export interface AlertProcessResult {
  emitted: boolean;
  deduplicated: boolean;
  alert?: SecurityAlert;
}

const MAX_WINDOW_KEYS = 2_000;

/**
 * Strictly read-only security alerting and incident-detection engine.
 * Alerts never grant permissions, elevate trust, or mutate P9 authorization state.
 */
export class P10AlertEngine {
  private readonly config: P10AlertsConfig;
  private readonly alerts = new Map<string, SecurityAlert>(); // alertId -> alert
  private readonly fingerprintIndex = new Map<string, string>(); // fingerprint -> latest alertId
  private readonly authFailures = new Map<string, number[]>(); // key -> timestamps
  private readonly replayEvents = new Map<string, number[]>(); // key -> timestamps
  private readonly stateFile?: string;
  private readonly hmacKey?: string;

  constructor(options: {
    config?: Partial<P10AlertsConfig>;
    persistence?: { stateDir: string; hmacKey: string };
  } = {}) {
    this.config = {
      auth_failure_threshold: options.config?.auth_failure_threshold ?? 5,
      replay_threshold: options.config?.replay_threshold ?? 3,
      window_ms: options.config?.window_ms ?? 60_000,
      dedup_window_ms: options.config?.dedup_window_ms ?? 30_000,
      max_alerts: options.config?.max_alerts ?? 5_000,
    };
    if (options.persistence) {
      if (!isValidAuditKey(options.persistence.hmacKey)) {
        throw new Error("P10 alert persistence key must be at least 32 characters");
      }
      if (!existsSync(options.persistence.stateDir)) {
        mkdirSync(options.persistence.stateDir, { recursive: true });
        if (process.platform !== "win32") {
          try {
            applyOwnerOnlyPermissions(options.persistence.stateDir, 0o700, true);
          } catch {
            // ignore on pre-existing directories
          }
        }
      }
      this.stateFile = join(options.persistence.stateDir, "alerts.state.json");
      this.hmacKey = options.persistence.hmacKey;
      this.loadFromDisk();
    }
  }

  private loadFromDisk(): void {
    if (!this.stateFile || !this.hmacKey || !existsSync(this.stateFile)) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      let wrapper: { payload?: unknown; mac?: unknown };
      try {
        wrapper = safeJsonParse(readFileSync(this.stateFile!, "utf8")) as { payload?: unknown; mac?: unknown };
      } catch {
        throw new Error("P10 alert state file is corrupt");
      }
      if (!wrapper || typeof wrapper !== "object" || !wrapper.payload || typeof wrapper.mac !== "string") {
        throw new Error("P10 alert state envelope is invalid");
      }
      const serialized = canonicalJson(wrapper.payload);
      const expected = hmacSha256Hex(this.hmacKey!, `p10.alerts.state/1:${serialized}`);
      if (!safeEqualHex(wrapper.mac, expected)) {
        throw new Error("P10 alert state integrity verification failed (tampered)");
      }
      const parsed = persistedAlertStateSchema.safeParse(wrapper.payload);
      if (!parsed.success) {
        throw new Error("P10 alert state schema validation failed");
      }
      for (const a of parsed.data.alerts) {
        this.alerts.set(a.alertId, a);
        this.fingerprintIndex.set(a.fingerprint, a.alertId);
      }
    });
  }

  private saveToDisk(): void {
    if (!this.stateFile || !this.hmacKey) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      const payload = {
        schemaVersion: "p10.alerts.state/1" as const,
        alerts: [...this.alerts.values()].slice(-this.config.max_alerts),
      };
      const serialized = canonicalJson(payload);
      const mac = hmacSha256Hex(this.hmacKey!, `p10.alerts.state/1:${serialized}`);
      safeAtomicWriteNoFollow(
        this.stateFile!,
        JSON.stringify({ payload, mac }) + "\n",
        0o600,
        { rejectHardlinks: true },
      );
    });
  }

  private recordWindowHit(map: Map<string, number[]>, key: string, now: number): number {
    const cutoff = now - this.config.window_ms;
    if (map.size >= MAX_WINDOW_KEYS) {
      for (const [k, ts] of map) {
        const fresh = ts.filter((t) => t >= cutoff);
        if (fresh.length === 0) map.delete(k);
        else map.set(k, fresh);
      }
      if (map.size >= MAX_WINDOW_KEYS && !map.has(key)) {
        const oldestKey = map.keys().next().value;
        if (oldestKey !== undefined) map.delete(oldestKey);
      }
    }
    const list = (map.get(key) ?? []).filter((t) => t >= cutoff);
    list.push(now);
    map.set(key, list);
    return list.length;
  }

  private emitOrDedup(
    ruleId: string,
    severity: P10Severity,
    title: string,
    summary: string,
    event: SecurityEvent,
    now: number,
    scopeKey = "",
  ): AlertProcessResult {
    const fp = sha256Hex(`${ruleId}:${event.gatewayId}:${scopeKey || event.rule}`);
    const existingId = this.fingerprintIndex.get(fp);
    if (existingId) {
      const existing = this.alerts.get(existingId);
      if (existing && existing.status === "open" && now - existing.lastSeenAt <= this.config.dedup_window_ms) {
        existing.occurrenceCount += 1;
        existing.lastSeenAt = now;
        if (P10_SEVERITY_RANK[severity] > P10_SEVERITY_RANK[existing.severity]) {
          existing.severity = severity;
        }
        if (!existing.eventIds.includes(event.eventId) && existing.eventIds.length < 20) {
          existing.eventIds.push(event.eventId);
        }
        if (!existing.correlationIds.includes(event.correlationId) && existing.correlationIds.length < 20) {
          existing.correlationIds.push(event.correlationId);
        }
        this.saveToDisk();
        return { emitted: false, deduplicated: true, alert: structuredClone(existing) };
      }
    }

    // Enforce bounded alert retention.
    if (this.alerts.size >= this.config.max_alerts) {
      const oldestKey = this.alerts.keys().next().value;
      if (oldestKey !== undefined) {
        const old = this.alerts.get(oldestKey);
        if (old && this.fingerprintIndex.get(old.fingerprint) === oldestKey) {
          this.fingerprintIndex.delete(old.fingerprint);
        }
        this.alerts.delete(oldestKey);
      }
    }

    const alert: SecurityAlert = {
      schemaVersion: P10_ALERT_SCHEMA_VERSION,
      alertId: `alrt-${randomUUID()}`,
      fingerprint: fp,
      ruleId,
      severity,
      title: sanitizeLogString(title, 160),
      summary: sanitizeLogString(summary, 512),
      gatewayId: event.gatewayId,
      correlationIds: [event.correlationId],
      eventIds: [event.eventId],
      occurrenceCount: 1,
      firstSeenAt: now,
      lastSeenAt: now,
      status: "open",
    };
    this.alerts.set(alert.alertId, alert);
    this.fingerprintIndex.set(fp, alert.alertId);
    this.saveToDisk();
    return { emitted: true, deduplicated: false, alert: structuredClone(alert) };
  }

  /** Evaluates a validated SecurityEvent against P10 incident-detection rules. */
  process(event: SecurityEvent, now = event.timestamp): AlertProcessResult {
    const r = event.rule;

    // 1. Audit tampering / state corruption (immediate critical).
    if (
      event.category === "audit" &&
      (event.outcome === "error" || event.outcome === "deny" || r.includes("tamper") || r.includes("corrupt"))
    ) {
      return this.emitOrDedup(
        "p10.alert.audit-tamper",
        "critical",
        "Security audit integrity failure",
        `Audit or integrity check failed (${r}): ${event.summary}`,
        event,
        now,
        r,
      );
    }

    // 2. Revocation or identity conflict (immediate critical).
    if (event.category === "revocation" || r === "p9.coord.identity-conflict" || r === "p9.coord.revoked") {
      return this.emitOrDedup(
        "p10.alert.revocation-or-conflict",
        "critical",
        "Gateway revocation or identity conflict",
        `${r}: ${event.summary}`,
        event,
        now,
        event.targetId ?? event.actorId ?? r,
      );
    }

    // 3. Policy integrity / rollback / conflict / unauthorized publisher (immediate critical).
    if (
      r === "p9.policy.signature-invalid" ||
      r === "p9.policy.rollback" ||
      r === "p9.policy.conflict" ||
      r === "p9.policy.chain-broken" ||
      r === "p9.policy.publisher-unauthorized"
    ) {
      return this.emitOrDedup(
        "p10.alert.policy-integrity",
        "critical",
        "Distributed policy integrity failure",
        `${r}: ${event.summary}`,
        event,
        now,
        r,
      );
    }

    // 4. Replay rollback (immediate critical) or repeated replay attempts (threshold high).
    if (r === "p9.replay.rollback" || r === "p9.replay.state-corrupt") {
      return this.emitOrDedup(
        "p10.alert.replay-attack",
        "critical",
        "Distributed replay state integrity failure",
        `${r}: ${event.summary}`,
        event,
        now,
        r,
      );
    }
    if (event.category === "replay" && (event.outcome === "deny" || r.includes("replay") || r.includes("duplicate"))) {
      const count = this.recordWindowHit(this.replayEvents, event.gatewayId, now);
      if (count >= this.config.replay_threshold) {
        return this.emitOrDedup(
          "p10.alert.replay-attack",
          "high",
          "Repeated replay attempts detected",
          `${count} replay rejections within ${this.config.window_ms}ms (${r})`,
          event,
          now,
          event.gatewayId,
        );
      }
      return { emitted: false, deduplicated: false };
    }

    // 5. Coordinator outage / partition / replay backend unavailable.
    if (
      r === "p9.policy.coordination-unavailable" ||
      r === "p9.replay.backend-unavailable" ||
      r === "p9.coord.partitioned" ||
      (event.category === "coordinator" && event.outcome === "error")
    ) {
      return this.emitOrDedup(
        "p10.alert.coordinator-outage",
        "high",
        "Coordinator or distributed backend unavailable",
        `${r}: ${event.summary}`,
        event,
        now,
        r,
      );
    }

    // 6. Repeated authentication failures within sliding window.
    if (event.category === "auth" && event.outcome === "deny") {
      const key = `${event.gatewayId}:${event.actorId ?? "unknown"}`;
      const count = this.recordWindowHit(this.authFailures, key, now);
      if (count >= this.config.auth_failure_threshold) {
        return this.emitOrDedup(
          "p10.alert.auth-failure-burst",
          "high",
          "Repeated authentication failures detected",
          `${count} authentication denials within ${this.config.window_ms}ms (${r})`,
          event,
          now,
          key,
        );
      }
    }

    return { emitted: false, deduplicated: false };
  }

  listAlerts(filter: { status?: SecurityAlert["status"]; minSeverity?: P10Severity; limit?: number } = {}): SecurityAlert[] {
    const limit = Math.min(Math.max(1, filter.limit ?? 200), 1_000);
    const out: SecurityAlert[] = [];
    for (const a of this.alerts.values()) {
      if (filter.status && a.status !== filter.status) continue;
      if (filter.minSeverity && P10_SEVERITY_RANK[a.severity] < P10_SEVERITY_RANK[filter.minSeverity]) continue;
      out.push(structuredClone(a));
    }
    return out.slice(-limit);
  }

  acknowledge(alertId: string): boolean {
    const a = this.alerts.get(alertId);
    if (!a) return false;
    a.status = "acknowledged";
    this.saveToDisk();
    return true;
  }

  resolve(alertId: string): boolean {
    const a = this.alerts.get(alertId);
    if (!a) return false;
    a.status = "resolved";
    this.saveToDisk();
    return true;
  }
}
