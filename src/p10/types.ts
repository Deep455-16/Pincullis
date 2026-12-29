import { randomUUID } from "node:crypto";
import { z } from "zod";
import { isLoopbackHost, p9GatewayIdSchema, redactSecrets } from "../p9/types.js";

export const P10_EVENT_SCHEMA_VERSION = "p10.event/1";
export const P10_ALERT_SCHEMA_VERSION = "p10.alert/1";
export const P10_HEALTH_SCHEMA_VERSION = "p10.health/1";
export const P10_EVIDENCE_SCHEMA_VERSION = "p10.evidence/1";

export const P10_MAX_EVENT_BYTES = 16_384;
export const P10_MAX_METADATA_KEYS = 32;
export const P10_MAX_SUMMARY_LEN = 512;
export const P10_DEFAULT_MAX_EVIDENCE_BYTES = 262_144;

const envNameSchema = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "environment variable name is malformed");

export const p10HealthConfigSchema = z
  .strictObject({
    enabled: z.boolean().default(false),
    host: z.string().min(1).default("127.0.0.1"),
    port: z.number().int().min(0).max(65535).default(0),
    auth_token_env: envNameSchema.optional(),
  })
  .superRefine((cfg, ctx) => {
    if (!isLoopbackHost(cfg.host) && !cfg.auth_token_env) {
      ctx.addIssue({
        code: "custom",
        message: `non-loopback P10 health host "${cfg.host}" requires auth_token_env`,
        path: ["auth_token_env"],
      });
    }
  });

export const p10AlertsConfigSchema = z.strictObject({
  auth_failure_threshold: z.number().int().positive().max(1_000).default(5),
  replay_threshold: z.number().int().positive().max(1_000).default(3),
  window_ms: z.number().int().positive().max(3_600_000).default(60_000),
  dedup_window_ms: z.number().int().positive().max(3_600_000).default(30_000),
  max_alerts: z.number().int().positive().max(100_000).default(5_000),
});

export const p10RetentionConfigSchema = z.strictObject({
  max_events: z.number().int().positive().max(1_000_000).default(50_000),
  max_evidence_bytes: z.number().int().positive().max(4_194_304).default(P10_DEFAULT_MAX_EVIDENCE_BYTES),
});

export const p10ConfigSchema = z
  .strictObject({
    mode: z.enum(["off", "active"]).default("active"),
    audit_key_env: envNameSchema.default("PINCULLIS_P10_AUDIT_KEY"),
    state_dir: z.string().min(1).default(".pincullis-p10"),
    health: p10HealthConfigSchema.optional(),
    alerts: p10AlertsConfigSchema.prefault({}),
    retention: p10RetentionConfigSchema.prefault({}),
  })
  .superRefine((cfg, ctx) => {
    if (cfg.health?.auth_token_env && cfg.health.auth_token_env === cfg.audit_key_env) {
      ctx.addIssue({
        code: "custom",
        message: "P10 health.auth_token_env and audit_key_env must be distinct",
        path: ["health", "auth_token_env"],
      });
    }
  });

export type P10HealthConfig = z.infer<typeof p10HealthConfigSchema>;
export type P10AlertsConfig = z.infer<typeof p10AlertsConfigSchema>;
export type P10RetentionConfig = z.infer<typeof p10RetentionConfigSchema>;
export type P10Config = z.infer<typeof p10ConfigSchema>;

export function p10ReservedEnvNames(config?: P10Config): Set<string> {
  const names = new Set<string>(["PINCULLIS_P10_AUDIT_KEY"]);
  if (config) {
    names.add(config.audit_key_env);
    if (config.health?.auth_token_env) names.add(config.health.auth_token_env);
  }
  return names;
}

export const p10EventCategorySchema = z.enum([
  "policy",
  "auth",
  "revocation",
  "replay",
  "suspicious",
  "coordinator",
  "audit",
  "incident",
  "lifecycle",
]);

export const p10SeveritySchema = z.enum(["info", "low", "medium", "high", "critical"]);

export const p10EventSourceSchema = z.enum(["gateway", "coordinator", "p8", "p9", "p10", "cli"]);

export const p10EventOutcomeSchema = z.enum(["allow", "deny", "error", "observed", "quarantine", "revoke", "recover"]);

export const securityEventSchema = z.strictObject({
  schemaVersion: z.literal(P10_EVENT_SCHEMA_VERSION),
  eventId: z.string().min(4).max(128),
  correlationId: z.string().min(4).max(128),
  timestamp: z.number().int().positive(),
  gatewayId: p9GatewayIdSchema,
  source: p10EventSourceSchema,
  category: p10EventCategorySchema,
  severity: p10SeveritySchema,
  outcome: p10EventOutcomeSchema,
  rule: z.string().min(1).max(128),
  summary: z.string().min(1).max(P10_MAX_SUMMARY_LEN),
  actorId: z.string().min(1).max(128).optional(),
  targetId: z.string().min(1).max(128).optional(),
  metadata: z.record(z.string().max(64), z.union([z.string().max(256), z.number().finite(), z.boolean()])).optional(),
});

export type P10EventCategory = z.infer<typeof p10EventCategorySchema>;
export type P10Severity = z.infer<typeof p10SeveritySchema>;
export type P10EventSource = z.infer<typeof p10EventSourceSchema>;
export type P10EventOutcome = z.infer<typeof p10EventOutcomeSchema>;
export type SecurityEvent = z.infer<typeof securityEventSchema>;

export interface SecurityEventInput {
  eventId?: string;
  correlationId?: string;
  timestamp?: number;
  gatewayId: string;
  source: P10EventSource;
  category: P10EventCategory;
  severity: P10Severity;
  outcome: P10EventOutcome;
  rule: string;
  summary: string;
  actorId?: string;
  targetId?: string;
  metadata?: Record<string, unknown>;
}

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SENSITIVE_META_KEY = /secret|token|key|password|passwd|auth|credential|cookie|private/i;
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
// eslint-disable-next-line no-control-regex
const ANSI_ESCAPE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const CONTROL_AND_BIDI = /[\x00-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/** Strips log-injection characters (CR/LF, ANSI, controls, BiDi overrides) and redacts secrets. */
export function sanitizeLogString(input: string, maxLen = P10_MAX_SUMMARY_LEN): string {
  const normalized = String(input)
    .replace(ANSI_ESCAPE, "")
    .replace(CONTROL_AND_BIDI, " ")
    .replace(/\s+/g, " ")
    .trim();
  const redacted = redactSecrets(normalized).replace(JWT_PATTERN, "[REDACTED:jwt]");
  if (redacted.length <= maxLen) return redacted;
  return redacted.slice(0, Math.max(0, maxLen - 3)) + "...";
}

export function sanitizeMetadata(
  raw?: Record<string, unknown>,
): Record<string, string | number | boolean> | undefined {
  if (raw === undefined) return undefined;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("p10.event.malformed: metadata must be a plain object");
  }
  const out: Record<string, string | number | boolean> = {};
  const keys = Object.keys(raw);
  if (keys.length > P10_MAX_METADATA_KEYS) {
    throw new Error(`p10.event.malformed: metadata exceeds ${P10_MAX_METADATA_KEYS} keys`);
  }
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`p10.event.malformed: forbidden metadata key "${key}"`);
    }
    const cleanKey = sanitizeLogString(key, 64);
    if (!cleanKey) continue;
    const val = raw[key];
    if (val === undefined || val === null) continue;
    if (SENSITIVE_META_KEY.test(cleanKey)) {
      out[cleanKey] = "[REDACTED]";
      continue;
    }
    if (typeof val === "string") {
      out[cleanKey] = sanitizeLogString(val, 256);
    } else if (typeof val === "number") {
      if (!Number.isFinite(val)) {
        throw new Error(`p10.event.malformed: non-finite number in metadata "${cleanKey}"`);
      }
      out[cleanKey] = val;
    } else if (typeof val === "boolean") {
      out[cleanKey] = val;
    } else {
      out[cleanKey] = sanitizeLogString(JSON.stringify(val), 256);
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export function buildSecurityEvent(input: SecurityEventInput): SecurityEvent {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("p10.event.malformed: event input must be an object");
  }
  const candidate = {
    schemaVersion: P10_EVENT_SCHEMA_VERSION,
    eventId: sanitizeLogString(input.eventId ?? `evt-${randomUUID()}`, 128),
    correlationId: sanitizeLogString(input.correlationId ?? `cor-${randomUUID()}`, 128),
    timestamp: input.timestamp ?? Date.now(),
    gatewayId: input.gatewayId,
    source: input.source,
    category: input.category,
    severity: input.severity,
    outcome: input.outcome,
    rule: sanitizeLogString(input.rule, 128),
    summary: sanitizeLogString(input.summary || "security event", P10_MAX_SUMMARY_LEN),
    ...(input.actorId !== undefined ? { actorId: sanitizeLogString(input.actorId, 128) } : {}),
    ...(input.targetId !== undefined ? { targetId: sanitizeLogString(input.targetId, 128) } : {}),
    ...(input.metadata !== undefined ? { metadata: sanitizeMetadata(input.metadata) } : {}),
  };
  if (candidate.metadata === undefined) {
    delete (candidate as { metadata?: unknown }).metadata;
  }
  const parsed = securityEventSchema.safeParse(candidate);
  if (!parsed.success) {
    throw new Error(`p10.event.malformed: ${parsed.error.issues.map((i) => i.message).join("; ")}`);
  }
  const size = Buffer.byteLength(JSON.stringify(parsed.data), "utf8");
  if (size > P10_MAX_EVENT_BYTES) {
    throw new Error(`p10.event.payload-too-large: serialized event (${size} bytes) exceeds ${P10_MAX_EVENT_BYTES}`);
  }
  return parsed.data;
}

export const P10_SEVERITY_RANK: Readonly<Record<P10Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};
