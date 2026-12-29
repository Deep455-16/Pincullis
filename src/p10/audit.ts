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
import { safeAppendAuditNoFollow, safeAtomicWriteNoFollow } from "../safefs.js";
import {
  P10_SEVERITY_RANK,
  sanitizeLogString,
  sanitizeMetadata,
  securityEventSchema,
  type P10EventCategory,
  type P10Severity,
  type SecurityEvent,
} from "./types.js";

const P10_AUDIT_GENESIS = "pincullis-p10-audit-genesis";

const p10AuditRecordSchema = z.strictObject({
  seq: z.number().int().positive(),
  prev: z.string().min(1),
  eventHash: z.string().regex(/^[0-9a-f]{64}$/),
  event: securityEventSchema,
  hash: z.string().regex(/^[0-9a-f]{64}$/),
});

const p10CheckpointSchema = z.strictObject({
  seq: z.number().int().nonnegative(),
  hash: z.string().min(1),
  mac: z.string().regex(/^[0-9a-f]{64}$/),
});

export interface P10AuditVerifyResult {
  ok: boolean;
  records: number;
  lastHash: string;
  problem?: string;
}

export interface P10AuditAppendResult {
  ok: boolean;
  duplicate?: boolean;
  seq?: number;
  hash?: string;
  rule: string;
  reason: string;
}

export interface P10AuditQueryFilter {
  category?: P10EventCategory;
  minSeverity?: P10Severity;
  gatewayId?: string;
  correlationId?: string;
  rule?: string;
  sinceMs?: number;
  limit?: number;
}

export function defaultP10AuditPath(stateDir: string): string {
  return join(stateDir, "pincullis.p10.audit.jsonl");
}

export function defaultP10OpsLogPath(stateDir: string): string {
  return join(stateDir, "pincullis.p10.ops.jsonl");
}

export function verifyP10AuditLog(
  logText: string,
  auditKey: string,
  checkpointText?: string,
): P10AuditVerifyResult {
  if (!isValidAuditKey(auditKey)) {
    return { ok: false, records: 0, lastHash: P10_AUDIT_GENESIS, problem: "P10 audit key is missing or invalid" };
  }
  const lines = logText.trim() ? logText.trim().split(/\r?\n/) : [];
  const seenIds = new Set<string>();
  let prev = P10_AUDIT_GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let raw: unknown;
    try {
      raw = safeJsonParse(lines[i]);
    } catch {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} is not valid safe JSON` };
    }
    const parsed = p10AuditRecordSchema.safeParse(raw);
    if (!parsed.success) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} schema is invalid` };
    }
    const rec = parsed.data;
    if (rec.seq !== i + 1) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has unexpected sequence ${rec.seq}` };
    }
    if (rec.prev !== prev) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} previous hash mismatch` };
    }
    if (seenIds.has(rec.event.eventId)) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} duplicates eventId "${rec.event.eventId}"` };
    }
    const expectedEventHash = sha256Hex(canonicalJson(rec.event));
    if (!safeEqualHex(rec.eventHash, expectedEventHash)) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} eventHash mismatch` };
    }
    const expectedHash = hmacSha256Hex(auditKey, `${rec.prev}:${rec.seq}:${rec.eventHash}`);
    if (!safeEqualHex(rec.hash, expectedHash)) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} HMAC verification failed` };
    }
    seenIds.add(rec.event.eventId);
    prev = rec.hash;
  }

  if (checkpointText !== undefined) {
    let cpRaw: unknown;
    try {
      cpRaw = safeJsonParse(checkpointText);
    } catch {
      return { ok: false, records: lines.length, lastHash: prev, problem: "P10 audit checkpoint JSON is corrupt" };
    }
    const cpParsed = p10CheckpointSchema.safeParse(cpRaw);
    if (!cpParsed.success) {
      return { ok: false, records: lines.length, lastHash: prev, problem: "P10 audit checkpoint schema is invalid" };
    }
    const cp = cpParsed.data;
    const expectedMac = hmacSha256Hex(auditKey, `p10.audit.cp/1:${cp.seq}:${cp.hash}`);
    if (!safeEqualHex(cp.mac, expectedMac)) {
      return { ok: false, records: lines.length, lastHash: prev, problem: "P10 audit checkpoint HMAC failed" };
    }
    if (cp.seq !== lines.length) {
      return { ok: false, records: lines.length, lastHash: prev, problem: `P10 audit checkpoint length mismatch (expected ${cp.seq}, got ${lines.length})` };
    }
    if (cp.hash !== prev) {
      return { ok: false, records: lines.length, lastHash: prev, problem: "P10 audit checkpoint tail hash mismatch" };
    }
  } else if (lines.length > 0) {
    return { ok: false, records: lines.length, lastHash: prev, problem: "P10 audit checkpoint is missing" };
  }

  return { ok: true, records: lines.length, lastHash: prev };
}

/**
 * Manages BOTH:
 * 1) Tamper-evident, HMAC-chained security audit log (`pincullis.p10.audit.jsonl` + checkpoint).
 * 2) Separate sanitized operational log (`pincullis.p10.ops.jsonl`).
 */
export class P10SecurityAuditStore {
  readonly auditFile: string;
  readonly checkpointFile: string;
  readonly opsLogFile: string;
  private readonly auditKey: string;
  private readonly lockTimeoutMs: number;

  constructor(options: { stateDir: string; auditKey: string; lockTimeoutMs?: number }) {
    if (!isValidAuditKey(options.auditKey)) {
      throw new Error("P10 audit key must be at least 32 characters");
    }
    this.auditKey = options.auditKey;
    this.lockTimeoutMs = options.lockTimeoutMs ?? 5_000;
    if (!existsSync(options.stateDir)) {
      mkdirSync(options.stateDir, { recursive: true });
      if (process.platform !== "win32") {
        try {
          applyOwnerOnlyPermissions(options.stateDir, 0o700, true);
        } catch {
          // ignore on pre-existing directories
        }
      }
    }
    this.auditFile = defaultP10AuditPath(options.stateDir);
    this.checkpointFile = `${this.auditFile}.checkpoint.json`;
    this.opsLogFile = defaultP10OpsLogPath(options.stateDir);
    const v = this.verify();
    if (!v.ok) {
      throw new Error(`P10 security audit log verification failed: ${v.problem}`);
    }
  }

  private readVerifyLocked(): { ok: boolean; records: number; lastHash: string; text: string; problem?: string } {
    const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
    const cpText = existsSync(this.checkpointFile) ? readFileSync(this.checkpointFile, "utf8") : undefined;
    const v = verifyP10AuditLog(text, this.auditKey, cpText);
    return { ...v, text };
  }

  verify(): P10AuditVerifyResult {
    return withP9FileLock(`${this.auditFile}.lock`, this.lockTimeoutMs, () => {
      const { text: _unused, ...res } = this.readVerifyLocked();
      void _unused;
      return res;
    });
  }

  append(event: SecurityEvent): P10AuditAppendResult {
    const parsed = securityEventSchema.safeParse(event);
    if (!parsed.success) {
      return { ok: false, rule: "p10.event.malformed", reason: "event failed schema validation" };
    }
    const cleanEvent = parsed.data;
    return withP9FileLock(`${this.auditFile}.lock`, this.lockTimeoutMs, () => {
      const current = this.readVerifyLocked();
      if (!current.ok) {
        throw new Error(`P10 security audit verification failed: ${current.problem}`);
      }
      if (current.text.trim()) {
        for (const line of current.text.trim().split(/\r?\n/)) {
          const existing = JSON.parse(line) as { event: { eventId: string } };
          if (existing.event.eventId === cleanEvent.eventId) {
            return {
              ok: false,
              duplicate: true,
              rule: "p10.audit.duplicate",
              reason: `duplicate eventId "${cleanEvent.eventId}" rejected`,
            };
          }
        }
      }
      const seq = current.records + 1;
      const prev = current.lastHash;
      const eventHash = sha256Hex(canonicalJson(cleanEvent));
      const hash = hmacSha256Hex(this.auditKey, `${prev}:${seq}:${eventHash}`);
      const record = { seq, prev, eventHash, event: cleanEvent, hash };
      safeAppendAuditNoFollow(this.auditFile, JSON.stringify(record) + "\n");
      const checkpoint = {
        seq,
        hash,
        mac: hmacSha256Hex(this.auditKey, `p10.audit.cp/1:${seq}:${hash}`),
      };
      safeAtomicWriteNoFollow(this.checkpointFile, JSON.stringify(checkpoint) + "\n", 0o600, {
        rejectHardlinks: true,
      });
      return { ok: true, seq, hash, rule: "p10.audit.appended", reason: "security event recorded" };
    });
  }

  query(filter: P10AuditQueryFilter = {}): SecurityEvent[] {
    return withP9FileLock(`${this.auditFile}.lock`, this.lockTimeoutMs, () => {
      const current = this.readVerifyLocked();
      if (!current.ok) {
        throw new Error(`P10 security audit verification failed: ${current.problem}`);
      }
      const lines = current.text.trim() ? current.text.trim().split(/\r?\n/) : [];
      const limit = Math.min(Math.max(1, filter.limit ?? 200), 1_000);
      const out: SecurityEvent[] = [];
      for (const line of lines) {
        const rec = JSON.parse(line) as { event: SecurityEvent };
        const ev = rec.event;
        if (filter.category && ev.category !== filter.category) continue;
        if (filter.minSeverity && P10_SEVERITY_RANK[ev.severity] < P10_SEVERITY_RANK[filter.minSeverity]) continue;
        if (filter.gatewayId && ev.gatewayId !== filter.gatewayId) continue;
        if (filter.correlationId && ev.correlationId !== filter.correlationId) continue;
        if (filter.rule && ev.rule !== filter.rule) continue;
        if (filter.sinceMs !== undefined && ev.timestamp < filter.sinceMs) continue;
        out.push(ev);
      }
      return out.slice(-limit);
    });
  }

  /** Appends non-authoritative, sanitized operational log lines separately from the security audit chain. */
  appendOperational(
    level: "debug" | "info" | "warn" | "error",
    component: string,
    message: string,
    meta?: Record<string, unknown>,
  ): void {
    const cleanMeta = meta ? sanitizeMetadata(meta) : undefined;
    const entry = {
      timestamp: new Date().toISOString(),
      level,
      component: sanitizeLogString(component, 64),
      message: sanitizeLogString(message, 512),
      ...(cleanMeta ? { meta: cleanMeta } : {}),
    };
    safeAppendAuditNoFollow(this.opsLogFile, JSON.stringify(entry) + "\n");
  }
}
