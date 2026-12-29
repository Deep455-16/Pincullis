import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow } from "../safefs.js";
import { withP9FileLock, type CoordinationRegistry } from "./coordination.js";
import {
  P9_MAX_INTEL_PAYLOAD_BYTES,
  P9_MAX_NONCE_CACHE,
  canonicalJson,
  containsSensitiveSecret,
  hmacSha256Hex,
  isValidAuditKey,
  p9GatewayIdSchema,
  safeEqualHex,
  safeJsonParse,
  sha256Hex,
  signPayload,
  verifyPayload,
  type P9IntelConfig,
} from "./types.js";

export const threatCategorySchema = z.enum([
  "malicious_server",
  "suspicious_tool",
  "auth_violation",
  "identity_spoof",
  "replay_attempt",
  "suspicious_gateway",
  "p7_detection",
]);

export const threatSubjectTypeSchema = z.enum(["server", "tool", "identity", "gateway", "host"]);

/** Stage 1: Raw authenticated observation submitted by a peer. Does NOT automatically block. */
export const observedThreatEventSchema = z.strictObject({
  schemaVersion: z.literal("p9.intel.event/1"),
  eventId: z.string().min(4).max(128),
  originGatewayId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  expiresAt: z.number().int().positive(),
  category: threatCategorySchema,
  subjectType: threatSubjectTypeSchema,
  subjectValue: z.string().min(1).max(256),
  confidence: z.number().min(0).max(1),
  summary: z.string().min(1).max(512),
  metadata: z.record(z.string().max(64), z.union([z.string().max(256), z.number().finite(), z.boolean()])).optional(),
  signature: z.string().min(1),
});

export const threatRevocationSchema = z.strictObject({
  schemaVersion: z.literal("p9.intel.revocation/1"),
  actorId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  indicatorId: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  eventId: z.string().min(4).max(128).optional(),
  reason: z.string().min(1).max(512),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  signature: z.string().min(1),
});

export type ThreatCategory = z.infer<typeof threatCategorySchema>;
export type ThreatSubjectType = z.infer<typeof threatSubjectTypeSchema>;
export type ObservedThreatEvent = z.infer<typeof observedThreatEventSchema>;
export type ThreatRevocation = z.infer<typeof threatRevocationSchema>;

/** Stage 2: Corroborated and verified indicator derived from valid non-revoked observations. */
export interface VerifiedThreatIndicator {
  indicatorId: string;
  category: ThreatCategory;
  subjectType: ThreatSubjectType;
  subjectValue: string;
  confidence: number;
  corroboratingPeers: string[];
  eventIds: string[];
  verifiedAt: number;
  expiresAt: number;
  revoked: boolean;
  revokedBy?: string;
  revokeReason?: string;
}

/** Stage 3: Deny-only enforcement decision derived strictly from VerifiedThreatIndicators. */
export interface ThreatEnforcementDecision {
  allow: boolean;
  rule: string;
  reason: string;
  indicatorId?: string;
  wouldDeny: boolean;
}

export interface IngestResult {
  accepted: boolean;
  status?: "observed" | "verified";
  rule: string;
  reason: string;
  indicatorId?: string;
}

export function indicatorIdFor(category: ThreatCategory, subjectType: ThreatSubjectType, subjectValue: string): string {
  return sha256Hex(`${category}:${subjectType}:${subjectValue}`);
}

export function signThreatEvent(
  unsigned: Omit<ObservedThreatEvent, "signature">,
  privateKeyPem: string,
): ObservedThreatEvent {
  return { ...unsigned, signature: signPayload("p9.intel.event/1", unsigned, privateKeyPem) };
}

export function signThreatRevocation(
  unsigned: Omit<ThreatRevocation, "signature">,
  privateKeyPem: string,
): ThreatRevocation {
  return { ...unsigned, signature: signPayload("p9.intel.revocation/1", unsigned, privateKeyPem) };
}

function checkForSecrets(event: ObservedThreatEvent): string | undefined {
  const fields: string[] = [event.summary, event.subjectValue];
  if (event.metadata) {
    for (const [k, v] of Object.entries(event.metadata)) {
      fields.push(`${k}=${String(v)}`);
    }
  }
  for (const field of fields) {
    const label = containsSensitiveSecret(field);
    if (label) return label;
  }
  return undefined;
}

export interface IntelPersistenceOptions {
  stateDir: string;
  hmacKey: string;
}

const persistedIntelStateSchema = z.strictObject({
  schemaVersion: z.literal("p9.intel.state/1"),
  observations: z.array(observedThreatEventSchema),
  revokedEvents: z.array(z.string()),
  revokedIndicators: z.record(z.string(), z.strictObject({ revokedBy: z.string(), reason: z.string() })),
  nonces: z.record(z.string(), z.number().int().nonnegative()),
});

export class ThreatIntelEngine {
  private readonly observations = new Map<string, ObservedThreatEvent>();
  private readonly revokedEvents = new Set<string>();
  private readonly revokedIndicators = new Map<string, { revokedBy: string; reason: string }>();
  private readonly indicators = new Map<string, VerifiedThreatIndicator>();
  private readonly nonces = new Map<string, number>();
  private readonly config: P9IntelConfig;
  private readonly stateFile?: string;
  private readonly persistenceKey?: string;

  constructor(config?: Partial<P9IntelConfig>, persistence?: IntelPersistenceOptions) {
    this.config = {
      enabled: config?.enabled ?? true,
      min_confidence: config?.min_confidence ?? 0.7,
      min_corroborating_peers: config?.min_corroborating_peers ?? 2,
      max_events: config?.max_events ?? 10_000,
      default_ttl_ms: config?.default_ttl_ms ?? 3_600_000,
    };
    if (persistence) {
      if (!isValidAuditKey(persistence.hmacKey)) {
        throw new Error("P9 threat intelligence persistence key must be at least 32 characters");
      }
      if (!existsSync(persistence.stateDir)) {
        mkdirSync(persistence.stateDir, { recursive: true });
        if (process.platform !== "win32") {
          try {
            applyOwnerOnlyPermissions(persistence.stateDir, 0o700, true);
          } catch {
            // ignore on pre-existing dirs
          }
        }
      }
      this.stateFile = join(persistence.stateDir, "intel.state.json");
      this.persistenceKey = persistence.hmacKey;
      this.loadFromDisk(Date.now());
    }
  }

  private loadFromDisk(now: number): void {
    if (!this.stateFile || !this.persistenceKey || !existsSync(this.stateFile)) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      let wrapper: { payload?: unknown; mac?: unknown };
      try {
        wrapper = safeJsonParse(readFileSync(this.stateFile!, "utf8")) as { payload?: unknown; mac?: unknown };
      } catch {
        throw new Error("P9 threat intelligence state file is corrupt");
      }
      if (!wrapper || typeof wrapper !== "object" || !wrapper.payload || typeof wrapper.mac !== "string") {
        throw new Error("P9 threat intelligence state envelope is invalid");
      }
      const serialized = canonicalJson(wrapper.payload);
      const expectedMac = hmacSha256Hex(this.persistenceKey!, `p9.intel.state/1:${serialized}`);
      if (!safeEqualHex(wrapper.mac, expectedMac)) {
        throw new Error("P9 threat intelligence state integrity verification failed (tampered)");
      }
      const parsed = persistedIntelStateSchema.safeParse(wrapper.payload);
      if (!parsed.success) {
        throw new Error("P9 threat intelligence state schema validation failed");
      }
      for (const obs of parsed.data.observations) {
        if (obs.expiresAt > now) {
          this.observations.set(obs.eventId, obs);
        }
      }
      for (const id of parsed.data.revokedEvents) this.revokedEvents.add(id);
      for (const [id, info] of Object.entries(parsed.data.revokedIndicators)) {
        this.revokedIndicators.set(id, info);
      }
      for (const [k, exp] of Object.entries(parsed.data.nonces)) {
        if (exp > now) this.nonces.set(k, exp);
      }
    });
  }

  private saveToDisk(now: number): void {
    if (!this.stateFile || !this.persistenceKey) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      for (const [id, obs] of this.observations) {
        if (obs.expiresAt <= now) {
          this.observations.delete(id);
          this.revokedEvents.delete(id);
        }
      }
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
      const payload = {
        schemaVersion: "p9.intel.state/1" as const,
        observations: [...this.observations.values()].sort((a, b) => a.eventId.localeCompare(b.eventId)),
        revokedEvents: [...this.revokedEvents].sort(),
        revokedIndicators: Object.fromEntries(
          [...this.revokedIndicators.entries()].sort(([a], [b]) => a.localeCompare(b)),
        ),
        nonces: Object.fromEntries([...this.nonces.entries()].sort(([a], [b]) => a.localeCompare(b))),
      };
      const serialized = canonicalJson(payload);
      const mac = hmacSha256Hex(this.persistenceKey!, `p9.intel.state/1:${serialized}`);
      safeAtomicWriteNoFollow(
        this.stateFile!,
        JSON.stringify({ payload, mac }) + "\n",
        0o600,
        { rejectHardlinks: true },
      );
    });
  }

  /** Recomputes verified indicators from persisted observations against the reloaded registry. */
  rehydrate(registry: CoordinationRegistry, now = Date.now()): void {
    this.indicators.clear();
    const ids = new Set<string>();
    for (const obs of this.observations.values()) {
      if (this.revokedEvents.has(obs.eventId) || obs.expiresAt <= now) continue;
      ids.add(indicatorIdFor(obs.category, obs.subjectType, obs.subjectValue));
    }
    for (const id of ids) {
      this.recomputeIndicator(id, registry, now);
    }
  }

  ingestObservation(input: unknown, registry: CoordinationRegistry, now = Date.now()): IngestResult {
    if (!this.config.enabled) {
      return { accepted: false, rule: "p9.intel.disabled", reason: "threat intelligence ingestion is disabled" };
    }
    let byteLen = 0;
    try {
      byteLen = Buffer.byteLength(JSON.stringify(input), "utf8");
    } catch {
      return { accepted: false, rule: "p9.intel.malformed", reason: "event payload is not JSON-serializable" };
    }
    if (byteLen > P9_MAX_INTEL_PAYLOAD_BYTES) {
      return {
        accepted: false,
        rule: "p9.intel.payload-too-large",
        reason: `event payload (${byteLen} bytes) exceeds ${P9_MAX_INTEL_PAYLOAD_BYTES} byte limit`,
      };
    }

    const parsed = observedThreatEventSchema.safeParse(input);
    if (!parsed.success) {
      return { accepted: false, rule: "p9.intel.malformed", reason: "threat event schema validation failed" };
    }
    const event = parsed.data;
    if (event.expiresAt <= event.timestamp || now > event.expiresAt) {
      return { accepted: false, rule: "p9.intel.expired", reason: "threat event has expired or has invalid expiration" };
    }
    if (Math.abs(now - event.timestamp) > 300_000) {
      return { accepted: false, rule: "p9.intel.stale-timestamp", reason: "threat event timestamp outside freshness window" };
    }

    // Prevent credential/secret leakage across peers.
    const secretHit = checkForSecrets(event);
    if (secretHit) {
      return {
        accepted: false,
        rule: "p9.intel.secret-leak-blocked",
        reason: `threat event rejected due to potential secret leakage (${secretHit})`,
      };
    }

    // Verify authenticated, authorized, non-revoked origin.
    const auth = registry.requireAuthorized(
      event.originGatewayId,
      ["intel_reporter", "authority", "gateway"],
      now,
      false,
    );
    if (!auth.ok || !auth.data) {
      return { accepted: false, rule: "p9.intel.origin-unauthorized", reason: auth.reason };
    }
    if (!safeEqualHex(auth.data.keyFingerprint, event.keyFingerprint)) {
      return { accepted: false, rule: "p9.intel.signature-invalid", reason: "origin keyFingerprint mismatch" };
    }
    const { signature, ...unsigned } = event;
    if (!verifyPayload("p9.intel.event/1", unsigned, signature, auth.data.publicKeyPem)) {
      return { accepted: false, rule: "p9.intel.signature-invalid", reason: "threat event Ed25519 signature invalid" };
    }

    // Deduplication and replay protection.
    if (this.observations.has(event.eventId)) {
      return { accepted: false, rule: "p9.intel.duplicate", reason: `duplicate eventId "${event.eventId}"` };
    }
    const nonceKey = `${event.originGatewayId}:${event.nonce}`;
    const existingNonce = this.nonces.get(nonceKey);
    if (existingNonce !== undefined && existingNonce > now) {
      return { accepted: false, rule: "p9.intel.replay", reason: "threat event nonce replay detected" };
    }
    if (this.nonces.size >= P9_MAX_NONCE_CACHE) {
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
    }
    this.nonces.set(nonceKey, Math.max(event.expiresAt, now + 300_000));

    // Bounded storage: prune expired observations before rejecting.
    if (this.observations.size >= this.config.max_events) {
      for (const [id, obs] of this.observations) {
        if (obs.expiresAt <= now) this.observations.delete(id);
      }
      if (this.observations.size >= this.config.max_events) {
        return { accepted: false, rule: "p9.intel.capacity-exceeded", reason: "threat intelligence event store is full" };
      }
    }

    this.observations.set(event.eventId, event);
    const id = indicatorIdFor(event.category, event.subjectType, event.subjectValue);
    const promoted = this.recomputeIndicator(id, registry, now);
    this.saveToDisk(now);
    return {
      accepted: true,
      status: promoted ? "verified" : "observed",
      rule: promoted ? "p9.intel.verified" : "p9.intel.observed",
      reason: promoted ? "observation promoted to verified threat indicator" : "observation recorded (awaiting corroboration)",
      indicatorId: id,
    };
  }

  private recomputeIndicator(
    indicatorId: string,
    registry?: CoordinationRegistry,
    now = Date.now(),
  ): VerifiedThreatIndicator | undefined {
    const revInfo = this.revokedIndicators.get(indicatorId);
    const matching: ObservedThreatEvent[] = [];
    for (const obs of this.observations.values()) {
      if (this.revokedEvents.has(obs.eventId)) continue;
      if (obs.expiresAt <= now) continue;
      if (registry) {
        const status = registry.getStatus(obs.originGatewayId, now);
        if (!status || status.revoked || !status.authorized) continue;
      }
      if (indicatorIdFor(obs.category, obs.subjectType, obs.subjectValue) === indicatorId) {
        matching.push(obs);
      }
    }
    if (matching.length === 0) {
      this.indicators.delete(indicatorId);
      return undefined;
    }

    const peerMaxConf = new Map<string, number>();
    let hasAuthorityCorroboration = false;
    let maxExpiresAt = 0;
    for (const obs of matching) {
      const prev = peerMaxConf.get(obs.originGatewayId) ?? 0;
      if (obs.confidence > prev) peerMaxConf.set(obs.originGatewayId, obs.confidence);
      if (obs.expiresAt > maxExpiresAt) maxExpiresAt = obs.expiresAt;
      if (registry) {
        const st = registry.getStatus(obs.originGatewayId, now);
        if (st && !st.revoked && st.authorized && st.roles.includes("authority") && obs.confidence >= this.config.min_confidence) {
          hasAuthorityCorroboration = true;
        }
      }
    }

    const peers = [...peerMaxConf.keys()].sort();
    const maxConfidence = Math.max(...peerMaxConf.values());
    const qualified =
      !revInfo &&
      maxConfidence >= this.config.min_confidence &&
      (peers.length >= this.config.min_corroborating_peers || hasAuthorityCorroboration);

    if (!qualified) {
      this.indicators.delete(indicatorId);
      return undefined;
    }

    const sample = matching[0];
    const verified: VerifiedThreatIndicator = {
      indicatorId,
      category: sample.category,
      subjectType: sample.subjectType,
      subjectValue: sample.subjectValue,
      confidence: maxConfidence,
      corroboratingPeers: peers,
      eventIds: matching.map((m) => m.eventId),
      verifiedAt: now,
      expiresAt: maxExpiresAt,
      revoked: false,
    };
    this.indicators.set(indicatorId, verified);
    return verified;
  }

  /** Imports verified indicators received from an authenticated coordinator. */
  syncVerifiedIndicators(indicators: VerifiedThreatIndicator[], now = Date.now()): void {
    this.indicators.clear();
    for (const ind of indicators) {
      if (ind.revoked || ind.expiresAt <= now) continue;
      if (containsSensitiveSecret(ind.subjectValue)) continue;
      if (ind.confidence < this.config.min_confidence) continue;
      this.indicators.set(ind.indicatorId, { ...ind, corroboratingPeers: [...ind.corroboratingPeers], eventIds: [...ind.eventIds] });
    }
  }

  revoke(input: unknown, registry: CoordinationRegistry, now = Date.now()): { ok: boolean; rule: string; reason: string } {
    const parsed = threatRevocationSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, rule: "p9.intel.malformed", reason: "threat revocation schema invalid" };
    }
    const rev = parsed.data;
    if (!rev.indicatorId && !rev.eventId) {
      return { ok: false, rule: "p9.intel.malformed", reason: "revocation must specify indicatorId or eventId" };
    }
    const actor = registry.requireAuthorized(rev.actorId, [], now, false);
    if (!actor.ok || !actor.data) {
      return { ok: false, rule: "p9.intel.revocation-unauthorized", reason: actor.reason };
    }
    if (!safeEqualHex(actor.data.keyFingerprint, rev.keyFingerprint)) {
      return { ok: false, rule: "p9.intel.signature-invalid", reason: "revocation keyFingerprint mismatch" };
    }
    const { signature, ...unsigned } = rev;
    if (!verifyPayload("p9.intel.revocation/1", unsigned, signature, actor.data.publicKeyPem)) {
      return { ok: false, rule: "p9.intel.signature-invalid", reason: "threat revocation signature invalid" };
    }
    const isAuthority = actor.data.roles.includes("authority") || actor.data.roles.includes("coordinator");
    if (rev.indicatorId) {
      if (!isAuthority) {
        return { ok: false, rule: "p9.intel.revocation-unauthorized", reason: "only authority may revoke a verified indicator directly" };
      }
      this.revokedIndicators.set(rev.indicatorId, { revokedBy: rev.actorId, reason: rev.reason });
      this.indicators.delete(rev.indicatorId);
      this.saveToDisk(now);
      return { ok: true, rule: "p9.intel.revoked", reason: "verified indicator revoked" };
    }
    const obs = this.observations.get(rev.eventId!);
    if (!obs) {
      return { ok: false, rule: "p9.intel.unknown", reason: "eventId not found" };
    }
    if (!isAuthority && obs.originGatewayId !== rev.actorId) {
      return { ok: false, rule: "p9.intel.revocation-unauthorized", reason: "only authority or original reporter may revoke event" };
    }
    this.revokedEvents.add(obs.eventId);
    this.recomputeIndicator(indicatorIdFor(obs.category, obs.subjectType, obs.subjectValue), registry, now);
    this.saveToDisk(now);
    return { ok: true, rule: "p9.intel.revoked", reason: "threat event revoked" };
  }

  /** Called automatically when a peer is revoked so compromised peer events lose trust immediately. */
  onPeerRevoked(gatewayId: string, now = Date.now(), registry?: CoordinationRegistry): void {
    const affected = new Set<string>();
    for (const [id, obs] of this.observations) {
      if (obs.originGatewayId === gatewayId) {
        this.revokedEvents.add(id);
        affected.add(indicatorIdFor(obs.category, obs.subjectType, obs.subjectValue));
      }
    }
    for (const indicatorId of affected) {
      this.recomputeIndicator(indicatorId, registry, now);
    }
    if (affected.size > 0) this.saveToDisk(now);
  }

  listObservations(now = Date.now()): ObservedThreatEvent[] {
    return [...this.observations.values()].filter((o) => !this.revokedEvents.has(o.eventId) && o.expiresAt > now);
  }

  listVerifiedIndicators(now = Date.now()): VerifiedThreatIndicator[] {
    const out: VerifiedThreatIndicator[] = [];
    for (const [id, ind] of this.indicators) {
      if (ind.revoked || ind.expiresAt <= now) {
        this.indicators.delete(id);
        continue;
      }
      out.push({ ...ind, corroboratingPeers: [...ind.corroboratingPeers], eventIds: [...ind.eventIds] });
    }
    return out;
  }

  /** Stage 3: Deny-only enforcement using verified, active, non-revoked indicators. */
  evaluate(context: {
    server: string;
    tool: string;
    identity?: string;
    gatewayId?: string;
    hosts?: string[];
    now?: number;
  }): ThreatEnforcementDecision {
    if (!this.config.enabled) {
      return { allow: true, rule: "p9.intel.disabled", reason: "threat intelligence disabled", wouldDeny: false };
    }
    const now = context.now ?? Date.now();
    for (const ind of this.listVerifiedIndicators(now)) {
      let matched = false;
      if (ind.subjectType === "server" && ind.subjectValue === context.server) matched = true;
      if (ind.subjectType === "tool" && ind.subjectValue === context.tool) matched = true;
      if (ind.subjectType === "identity" && context.identity && ind.subjectValue === context.identity) matched = true;
      if (ind.subjectType === "gateway" && context.gatewayId && ind.subjectValue === context.gatewayId) matched = true;
      if (ind.subjectType === "host" && context.hosts?.some((h) => h.toLowerCase() === ind.subjectValue.toLowerCase())) {
        matched = true;
      }
      if (matched) {
        return {
          allow: false,
          rule: `p9.intel.blocked.${ind.category}`,
          reason: `verified threat indicator matched ${ind.subjectType}="${ind.subjectValue}" (confidence=${ind.confidence.toFixed(2)}, peers=${ind.corroboratingPeers.length})`,
          indicatorId: ind.indicatorId,
          wouldDeny: true,
        };
      }
    }
    return { allow: true, rule: "p9.intel.clear", reason: "no verified threat indicator matched", wouldDeny: false };
  }
}
