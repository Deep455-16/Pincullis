import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  P10AlertEngine,
  P10SecurityAuditStore,
  buildSecurityEvent,
  sanitizeLogString,
  sanitizeMetadata,
  verifyP10AuditLog,
} from "../src/p10.js";
import { removeTempDirSync } from "../src/platform.js";

const AUDIT_KEY = "p10-audit-key-0123456789abcdef0123456789";
const dirs: string[] = [];

function makeDir(): string {
  const d = mkdtempSync(join(tmpdir(), "pc-p10-obs-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

describe("P10 Security Event Schema, Redaction & Sanitization", () => {
  it("strips log-injection control/ANSI/BiDi sequences and redacts credentials and secrets", () => {
    const raw =
      "line1\r\n\x1b[31mINJECTED\x1b[0m\u202e " +
      "Bearer sk-ant-api03-1234567890abcdef1234567890 " +
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_7890 " +
      "-----BEGIN PRIVATE KEY-----";
    const clean = sanitizeLogString(raw, 512);
    expect(clean).not.toContain("\r");
    expect(clean).not.toContain("\n");
    expect(clean).not.toContain("\x1b");
    expect(clean).not.toContain("\u202e");
    expect(clean).not.toContain("sk-ant-api03");
    expect(clean).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(clean).toContain("[REDACTED:");

    // Sensitive metadata keys redacted and prototype pollution rejected.
    const meta = sanitizeMetadata({ tool: "read_file", api_token: "super-secret-value", count: 3, ok: true });
    expect(meta).toEqual({ tool: "read_file", api_token: "[REDACTED]", count: 3, ok: true });
    expect(() => sanitizeMetadata(JSON.parse('{"__proto__":{"polluted":true}}'))).toThrow(/forbidden metadata key/i);
    expect(() => sanitizeMetadata({ count: Number.POSITIVE_INFINITY })).toThrow(/non-finite/i);
    const tooMany: Record<string, string> = {};
    for (let i = 0; i < 40; i++) tooMany[`k${i}`] = "v";
    expect(() => sanitizeMetadata(tooMany)).toThrow(/exceeds/i);
  });

  it("validates event schema and rejects malformed or oversized payloads", () => {
    const valid = buildSecurityEvent({
      gatewayId: "gw-1",
      source: "gateway",
      category: "auth",
      severity: "high",
      outcome: "deny",
      rule: "p8.auth.invalid",
      summary: "Rejected invalid token\nforged line",
      metadata: { password: "should-be-redacted", tool: "read_file" },
    });
    expect(valid.schemaVersion).toBe("p10.event/1");
    expect(valid.summary).not.toContain("\n");
    expect(valid.metadata?.password).toBe("[REDACTED]");

    expect(() =>
      buildSecurityEvent({
        gatewayId: "bad id!",
        source: "gateway",
        category: "auth",
        severity: "high",
        outcome: "deny",
        rule: "r",
        summary: "s",
      }),
    ).toThrow(/p10\.event\.malformed/);

    // Oversized event rejected by serialized byte cap.
    const bigMeta: Record<string, string> = {};
    for (let i = 0; i < 32; i++) bigMeta[`field_${i}`] = "x".repeat(256);
    const ev = buildSecurityEvent({
      gatewayId: "gw-1",
      source: "gateway",
      category: "policy",
      severity: "low",
      outcome: "allow",
      rule: "r",
      summary: "x".repeat(512),
      metadata: bigMeta,
    });
    expect(Buffer.byteLength(JSON.stringify(ev), "utf8")).toBeLessThanOrEqual(16_384);
  });
});

describe("P10 Tamper-Evident Security Audit Store vs Operational Logs", () => {
  it("chains HMAC records, rejects duplicates, detects tampering/deletion/truncation, and separates operational logs", () => {
    const dir = makeDir();
    const store = new P10SecurityAuditStore({ stateDir: dir, auditKey: AUDIT_KEY });

    const e1 = buildSecurityEvent({
      eventId: "evt-audit-1",
      correlationId: "cor-1",
      gatewayId: "gw-1",
      source: "p9",
      category: "policy",
      severity: "medium",
      outcome: "allow",
      rule: "p9.policy.applied",
      summary: "Applied policy v1",
    });
    const e2 = buildSecurityEvent({
      eventId: "evt-audit-2",
      correlationId: "cor-1",
      gatewayId: "gw-1",
      source: "p9",
      category: "revocation",
      severity: "critical",
      outcome: "revoke",
      rule: "p9.coord.revoked",
      summary: "Revoked gw-bad",
    });

    expect(store.append(e1).ok).toBe(true);
    // Duplicate eventId rejected.
    const dup = store.append(e1);
    expect(dup.ok).toBe(false);
    expect(dup.duplicate).toBe(true);
    expect(dup.rule).toBe("p10.audit.duplicate");

    expect(store.append(e2).ok).toBe(true);
    expect(store.verify()).toMatchObject({ ok: true, records: 2 });

    // Operational log writes separately and does NOT affect the security audit chain.
    store.appendOperational("info", "health", "probe completed\nforged", { auth_token: "secret-123" });
    const opsRaw = readFileSync(store.opsLogFile, "utf8").trim();
    expect(opsRaw).not.toContain("secret-123");
    expect(opsRaw).toContain("[REDACTED]");
    expect(store.verify()).toMatchObject({ ok: true, records: 2 });

    // Query filters work and recover cleanly after restart.
    const reloaded = new P10SecurityAuditStore({ stateDir: dir, auditKey: AUDIT_KEY });
    expect(reloaded.query({ minSeverity: "high" }).map((e) => e.eventId)).toEqual(["evt-audit-2"]);

    // Tamper detection: modification, head deletion, reordering, missing checkpoint.
    const raw = readFileSync(store.auditFile, "utf8");
    const cpRaw = readFileSync(store.checkpointFile, "utf8");
    const lines = raw.trim().split("\n");
    expect(verifyP10AuditLog(raw, AUDIT_KEY, cpRaw).ok).toBe(true);
    expect(verifyP10AuditLog(raw.replace("Applied policy v1", "Tampered policy"), AUDIT_KEY, cpRaw).ok).toBe(false);
    expect(verifyP10AuditLog(lines[1] + "\n", AUDIT_KEY, cpRaw).ok).toBe(false);
    expect(verifyP10AuditLog([lines[1], lines[0]].join("\n") + "\n", AUDIT_KEY, cpRaw).ok).toBe(false);
    expect(verifyP10AuditLog(raw, AUDIT_KEY, undefined).ok).toBe(false);

    // On-disk tampering causes startup to fail closed.
    writeFileSync(store.auditFile, raw.replace("Applied policy v1", "Tampered"), "utf8");
    expect(() => new P10SecurityAuditStore({ stateDir: dir, auditKey: AUDIT_KEY })).toThrow(/verification failed/i);
  });

  it("handles concurrent appends safely without breaking the HMAC chain", async () => {
    const dir = makeDir();
    const store = new P10SecurityAuditStore({ stateDir: dir, auditKey: AUDIT_KEY });
    const results = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        Promise.resolve().then(() =>
          store.append(
            buildSecurityEvent({
              eventId: `evt-conc-${i}`,
              gatewayId: "gw-conc",
              source: "gateway",
              category: "auth",
              severity: "low",
              outcome: "allow",
              rule: "p8.authorization.allow",
              summary: `concurrent event ${i}`,
            }),
          ),
        ),
      ),
    );
    expect(results.every((r) => r.ok)).toBe(true);
    expect(store.verify()).toMatchObject({ ok: true, records: 12 });
  });
});

describe("P10 Alerting & Incident Detection Engine", () => {
  it("triggers all 6 alert rules, deduplicates deterministically, caps retention, and persists tamper-evidently", () => {
    const dir = makeDir();
    const base = 1_700_000_000_000;
    const engine = new P10AlertEngine({
      config: {
        auth_failure_threshold: 3,
        replay_threshold: 2,
        window_ms: 60_000,
        dedup_window_ms: 30_000,
        max_alerts: 5,
      },
      persistence: { stateDir: dir, hmacKey: AUDIT_KEY },
    });

    const mk = (overrides: Parameters<typeof buildSecurityEvent>[0]) => buildSecurityEvent(overrides);

    // 1. Auth failure burst (only emits on 3rd failure, deduplicates on 4th).
    for (let i = 0; i < 2; i++) {
      expect(
        engine.process(
          mk({
            gatewayId: "gw-a",
            source: "p8",
            category: "auth",
            severity: "high",
            outcome: "deny",
            rule: "p8.auth.invalid",
            summary: "bad token",
            actorId: "alice",
            timestamp: base + i * 1000,
          }),
        ).emitted,
      ).toBe(false);
    }
    const authAlert = engine.process(
      mk({
        gatewayId: "gw-a",
        source: "p8",
        category: "auth",
        severity: "high",
        outcome: "deny",
        rule: "p8.auth.invalid",
        summary: "bad token",
        actorId: "alice",
        timestamp: base + 2000,
      }),
    );
    expect(authAlert.emitted).toBe(true);
    expect(authAlert.alert?.ruleId).toBe("p10.alert.auth-failure-burst");
    const authDedup = engine.process(
      mk({
        gatewayId: "gw-a",
        source: "p8",
        category: "auth",
        severity: "high",
        outcome: "deny",
        rule: "p8.auth.invalid",
        summary: "bad token",
        actorId: "alice",
        timestamp: base + 3000,
      }),
    );
    expect(authDedup.deduplicated).toBe(true);
    expect(authDedup.alert?.occurrenceCount).toBe(2);

    // 2. Revocation / identity conflict -> critical.
    expect(
      engine.process(
        mk({
          gatewayId: "gw-a",
          source: "coordinator",
          category: "revocation",
          severity: "critical",
          outcome: "revoke",
          rule: "p9.coord.revoked",
          summary: "revoked peer",
          targetId: "gw-evil",
          timestamp: base + 4000,
        }),
      ).alert?.ruleId,
    ).toBe("p10.alert.revocation-or-conflict");

    // 3. Policy rollback -> critical.
    expect(
      engine.process(
        mk({
          gatewayId: "gw-a",
          source: "p9",
          category: "policy",
          severity: "critical",
          outcome: "deny",
          rule: "p9.policy.rollback",
          summary: "rollback attempt",
          timestamp: base + 5000,
        }),
      ).alert?.ruleId,
    ).toBe("p10.alert.policy-integrity");

    // 4. Replay threshold -> high.
    engine.process(
      mk({
        gatewayId: "gw-a",
        source: "p9",
        category: "replay",
        severity: "high",
        outcome: "deny",
        rule: "p9.replay.duplicate",
        summary: "dup 1",
        timestamp: base + 6000,
      }),
    );
    expect(
      engine.process(
        mk({
          gatewayId: "gw-a",
          source: "p9",
          category: "replay",
          severity: "high",
          outcome: "deny",
          rule: "p9.replay.duplicate",
          summary: "dup 2",
          timestamp: base + 7000,
        }),
      ).alert?.ruleId,
    ).toBe("p10.alert.replay-attack");

    // 5. Coordinator outage -> high.
    expect(
      engine.process(
        mk({
          gatewayId: "gw-a",
          source: "p9",
          category: "coordinator",
          severity: "high",
          outcome: "error",
          rule: "p9.policy.coordination-unavailable",
          summary: "coordinator unreachable",
          timestamp: base + 8000,
        }),
      ).alert?.ruleId,
    ).toBe("p10.alert.coordinator-outage");

    // 6. Audit tamper -> critical (and bounded max_alerts=5 evicts oldest!).
    expect(
      engine.process(
        mk({
          gatewayId: "gw-a",
          source: "p10",
          category: "audit",
          severity: "critical",
          outcome: "error",
          rule: "p10.audit.tampered",
          summary: "audit HMAC mismatch",
          timestamp: base + 9000,
        }),
      ).alert?.ruleId,
    ).toBe("p10.alert.audit-tamper");
    expect(engine.listAlerts()).toHaveLength(5);

    // Reload from disk and verify acknowledge/resolve persistence.
    const reloaded = new P10AlertEngine({
      config: { max_alerts: 5 },
      persistence: { stateDir: dir, hmacKey: AUDIT_KEY },
    });
    const first = reloaded.listAlerts()[0];
    expect(reloaded.acknowledge(first.alertId)).toBe(true);
    expect(reloaded.resolve(first.alertId)).toBe(true);
    expect(reloaded.listAlerts({ status: "resolved" })).toHaveLength(1);

    // Tampered alert state fails closed on load.
    writeFileSync(join(dir, "alerts.state.json"), '{"payload":{"schemaVersion":"p10.alerts.state/1","alerts":[]},"mac":"00"}', "utf8");
    expect(
      () => new P10AlertEngine({ persistence: { stateDir: dir, hmacKey: AUDIT_KEY } }),
    ).toThrow(/alert state integrity/i);
  });
});
