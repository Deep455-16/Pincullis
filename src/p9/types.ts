import {
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { z } from "zod";

export const P9_PROTOCOL_VERSION = "1.0";
export const P9_MIN_PROTOCOL_VERSION = "1.0";
export const P9_SUPPORTED_VERSIONS: ReadonlySet<string> = new Set(["1.0"]);

export const P9_MAX_PAYLOAD_BYTES = 262_144; // 256 KiB
export const P9_MAX_INTEL_PAYLOAD_BYTES = 16_384; // 16 KiB
export const P9_MAX_SKEW_MS = 120_000;
export const P9_DEFAULT_TIMEOUT_MS = 5_000;
export const P9_DEFAULT_LEASE_TTL_MS = 30_000;
export const P9_MAX_NONCE_CACHE = 50_000;
export const P9_MAX_IN_FLIGHT = 64;

const envNameSchema = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "environment variable name is malformed");

export const p9GatewayIdSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/, "gateway_id must be 2-64 alphanumeric/._- characters starting with alphanumeric");

export const p9RoleSchema = z.enum(["gateway", "policy_publisher", "intel_reporter", "authority", "coordinator"]);

export const p9TrustedPeerSchema = z.strictObject({
  gateway_id: p9GatewayIdSchema,
  public_key_pem: z.string().min(1),
  roles: z.array(p9RoleSchema).min(1),
});

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[(.*)\]$/, "$1");
  return (
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "localhost" ||
    normalized === "::ffff:127.0.0.1"
  );
}

export const p9TlsSchema = z
  .strictObject({
    ca_file: z.string().min(1).optional(),
    cert_file: z.string().min(1).optional(),
    key_file: z.string().min(1).optional(),
    reject_unauthorized: z.literal(true).default(true),
  })
  .superRefine((tls, ctx) => {
    const hasCert = Boolean(tls.cert_file);
    const hasKey = Boolean(tls.key_file);
    if (hasCert !== hasKey) {
      ctx.addIssue({
        code: "custom",
        message: "tls.cert_file and tls.key_file must both be specified together",
        path: hasCert ? ["key_file"] : ["cert_file"],
      });
    }
  });

export const p9CoordinatorClientSchema = z
  .strictObject({
    url: z.string().url().refine((u) => u.startsWith("http://") || u.startsWith("https://"), "coordinator url must use http:// or https://"),
    gateway_id: p9GatewayIdSchema,
    public_key_pem: z.string().min(1),
    tls: p9TlsSchema.optional(),
    timeout_ms: z.number().int().positive().max(60_000).default(P9_DEFAULT_TIMEOUT_MS),
    heartbeat_interval_ms: z.number().int().positive().max(300_000).default(10_000),
    max_partition_grace_ms: z.number().int().min(0).max(300_000).default(0),
  })
  .superRefine((coord, ctx) => {
    try {
      const parsed = new URL(coord.url);
      if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname)) {
        ctx.addIssue({
          code: "custom",
          message: `non-loopback coordinator URL (${parsed.hostname}) must use https://`,
          path: ["url"],
        });
      }
    } catch {
      // handled by .url()
    }
  });

export const p9ReplayConfigSchema = z.strictObject({
  backend: z.enum(["coordinator", "shared-fs"]),
  shared_dir: z.string().min(1).optional(),
  hmac_key_env: envNameSchema.default("PINCULLIS_P9_REPLAY_KEY"),
  max_entries: z.number().int().positive().max(1_000_000).default(100_000),
  lock_timeout_ms: z.number().int().positive().max(30_000).default(5_000),
});

export const p9PolicyConfigSchema = z.strictObject({
  require_signed: z.boolean().default(true),
  max_staleness_ms: z.number().int().positive().default(300_000),
  max_history: z.number().int().positive().max(1_000).default(100),
});

export const p9IntelConfigSchema = z.strictObject({
  enabled: z.boolean().default(true),
  min_confidence: z.number().min(0).max(1).default(0.7),
  min_corroborating_peers: z.number().int().min(1).max(100).default(2),
  max_events: z.number().int().positive().max(100_000).default(10_000),
  default_ttl_ms: z.number().int().positive().default(3_600_000),
});

const p9ConfigBaseSchema = z.strictObject({
  mode: z.enum(["off", "monitor", "enforce"]).default("enforce"),
  gateway_id: p9GatewayIdSchema,
  private_key_env: envNameSchema.default("PINCULLIS_P9_PRIVATE_KEY"),
  audit_key_env: envNameSchema.default("PINCULLIS_P9_AUDIT_KEY"),
  state_dir: z.string().min(1).default(".pincullis-p9"),
  coordinator: p9CoordinatorClientSchema.optional(),
  replay: p9ReplayConfigSchema.optional(),
  policy: p9PolicyConfigSchema.prefault({}),
  intel: p9IntelConfigSchema.prefault({}),
  trusted_authorities: z.array(p9TrustedPeerSchema).default([]),
});

export const p9ConfigSchema = p9ConfigBaseSchema.superRefine((config, ctx) => {
  const envNames = [config.private_key_env, config.audit_key_env];
  if (config.replay?.hmac_key_env) envNames.push(config.replay.hmac_key_env);
  if (new Set(envNames).size !== envNames.length) {
    ctx.addIssue({
      code: "custom",
      message: "P9 private_key_env, audit_key_env, and replay.hmac_key_env must be distinct",
      path: ["private_key_env"],
    });
  }
  if (config.replay?.backend === "coordinator" && !config.coordinator) {
    ctx.addIssue({
      code: "custom",
      message: "replay.backend 'coordinator' requires coordinator configuration",
      path: ["replay", "backend"],
    });
  }
  if (config.replay?.backend === "shared-fs" && !config.replay.shared_dir) {
    ctx.addIssue({
      code: "custom",
      message: "replay.backend 'shared-fs' requires replay.shared_dir",
      path: ["replay", "shared_dir"],
    });
  }
  const seen = new Set<string>();
  for (const peer of config.trusted_authorities) {
    if (seen.has(peer.gateway_id)) {
      ctx.addIssue({
        code: "custom",
        message: `duplicate trusted_authorities gateway_id: ${peer.gateway_id}`,
        path: ["trusted_authorities"],
      });
    }
    seen.add(peer.gateway_id);
  }
});

export type P9Role = z.infer<typeof p9RoleSchema>;
export type P9TrustedPeer = z.infer<typeof p9TrustedPeerSchema>;
export type P9TlsConfig = z.infer<typeof p9TlsSchema>;
export type P9CoordinatorClientConfig = z.infer<typeof p9CoordinatorClientSchema>;
export type P9ReplayConfig = z.infer<typeof p9ReplayConfigSchema>;
export type P9PolicyConfig = z.infer<typeof p9PolicyConfigSchema>;
export type P9IntelConfig = z.infer<typeof p9IntelConfigSchema>;
export type P9Config = z.infer<typeof p9ConfigSchema>;

export function p9ReservedEnvNames(config?: P9Config): Set<string> {
  const names = new Set<string>(["PINCULLIS_P9_PRIVATE_KEY", "PINCULLIS_P9_AUDIT_KEY", "PINCULLIS_P9_REPLAY_KEY"]);
  if (config) {
    names.add(config.private_key_env);
    names.add(config.audit_key_env);
    if (config.replay?.hmac_key_env) names.add(config.replay.hmac_key_env);
  }
  return names;
}

export interface GatewayKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprint: string;
}

export function fingerprintPublicKey(publicKeyPem: string): string {
  const key = createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`unsupported key type: ${key.asymmetricKeyType ?? "unknown"}; Ed25519 required`);
  }
  const spki = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spki).digest("hex");
}

export function derivePublicKeyPem(privateKeyPem: string): string {
  const pub = createPublicKey(privateKeyPem);
  if (pub.asymmetricKeyType !== "ed25519") {
    throw new Error(`unsupported key type: ${pub.asymmetricKeyType ?? "unknown"}; Ed25519 required`);
  }
  return pub.export({ type: "spki", format: "pem" }).toString();
}

export function generateGatewayKeyPair(): GatewayKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    publicKeyPem,
    privateKeyPem,
    fingerprint: fingerprintPublicKey(publicKeyPem),
  };
}

export function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

export function hmacSha256Hex(key: string, input: string): string {
  return createHmac("sha256", key).update(input).digest("hex");
}

export function safeEqualHex(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0 || a.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/** Deterministic canonical JSON omitting undefined object properties (matching JSON.stringify). */
export function canonicalJson(value: unknown, seen = new Set<object>()): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonicalJson: non-finite number is not allowed");
    return JSON.stringify(value);
  }
  if (typeof value === "bigint") {
    throw new Error("canonicalJson: BigInt is not supported");
  }
  if (typeof value !== "object") {
    return "null";
  }
  if (seen.has(value)) {
    throw new Error("canonicalJson: circular reference detected");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item, seen))).join(",") + "]";
    }
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k], seen)}`).join(",") + "}";
  } finally {
    seen.delete(value);
  }
}

export function signPayload(domain: string, payload: unknown, privateKeyPem: string): string {
  const data = Buffer.from(`${domain}\n${canonicalJson(payload)}`, "utf8");
  return cryptoSign(null, data, privateKeyPem).toString("base64url");
}

export function verifyPayload(domain: string, payload: unknown, signatureB64u: string, publicKeyPem: string): boolean {
  if (typeof signatureB64u !== "string" || !/^[A-Za-z0-9_-]+$/.test(signatureB64u)) return false;
  try {
    const pub = createPublicKey(publicKeyPem);
    if (pub.asymmetricKeyType !== "ed25519") return false;
    const sig = Buffer.from(signatureB64u, "base64url");
    if (sig.length !== 64) return false;
    const data = Buffer.from(`${domain}\n${canonicalJson(payload)}`, "utf8");
    return cryptoVerify(null, data, pub, sig);
  } catch {
    return false;
  }
}

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function assertNoPrototypePollution(value: unknown, depth = 0): void {
  if (depth > 32) throw new Error("JSON nesting depth exceeded");
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`forbidden object key detected: ${key}`);
    }
    assertNoPrototypePollution(obj[key], depth + 1);
  }
}

/** Strict JSON parser that rejects __proto__, constructor, and prototype keys at any depth. */
export function safeJsonParse(raw: string): unknown {
  const parsed = JSON.parse(raw, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`forbidden object key detected: ${key}`);
    }
    return value;
  });
  assertNoPrototypePollution(parsed);
  return parsed;
}

const SECRET_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  { label: "private-key-pem", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: "bearer-token", regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i },
  { label: "authorization-header", regex: /\bAuthorization\s*:\s*\S{8,}/i },
  { label: "openai-style-key", regex: /\bsk-[A-Za-z0-9_-]{20,}/ },
  { label: "github-token", regex: /\bgh[pousr]_[A-Za-z0-9]{20,}/ },
  { label: "google-api-key", regex: /\bAIza[0-9A-Za-z_-]{20,}/ },
  { label: "aws-access-key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "kv-secret", regex: /\b(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key)\s*[:=]\s*["']?[^\s"',;}{]{8,}/i },
  { label: "p8-hmac-token", regex: /\b[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{40,}\b/ },
];

export function containsSensitiveSecret(text: string): string | undefined {
  for (const p of SECRET_PATTERNS) {
    if (p.regex.test(text)) return p.label;
  }
  return undefined;
}

export function redactSecrets(text: string): string {
  let out = text;
  for (const p of SECRET_PATTERNS) {
    out = out.replace(new RegExp(p.regex.source, p.regex.flags.includes("i") ? "gi" : "g"), `[REDACTED:${p.label}]`);
  }
  return out;
}

export function parseSemverPair(version: string): [number, number] | undefined {
  const m = /^(\d+)\.(\d+)$/.exec(version);
  if (!m) return undefined;
  return [Number(m[1]), Number(m[2])];
}

export function compareProtocolVersion(a: string, b: string): number | undefined {
  const pa = parseSemverPair(a);
  const pb = parseSemverPair(b);
  if (!pa || !pb) return undefined;
  if (pa[0] !== pb[0]) return pa[0] - pb[0];
  return pa[1] - pb[1];
}

export function isValidAuditKey(key: string | undefined): key is string {
  return typeof key === "string" && key.length >= 32;
}
