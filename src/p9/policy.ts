import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { z } from "zod";
import { p8TrustSchema, type P8Trust } from "../p8.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow } from "../safefs.js";
import { withP9FileLock, type CoordinationRegistry } from "./coordination.js";
import {
  canonicalJson,
  hmacSha256Hex,
  isValidAuditKey,
  p9GatewayIdSchema,
  safeEqualHex,
  safeJsonParse,
  sha256Hex,
  signPayload,
  verifyPayload,
  type P9PolicyConfig,
} from "./types.js";

const trustRank: Record<P8Trust, number> = {
  untrusted: 0,
  limited: 1,
  verified: 2,
  privileged: 3,
};

const toolPatternSchema = z
  .string()
  .min(1)
  .refine((p) => p === "*" || (!p.includes("**") && (!p.includes("*") || p.endsWith("*"))), "tool patterns must be exact or trailing-*");

// Monotonic restriction rules ONLY — remote policy can never add allow rules or relax local security.
export const distributedPolicyRulesSchema = z.strictObject({
  denyTools: z.array(toolPatternSchema).default([]),
  denyPaths: z.array(z.string().min(1)).default([]),
  denyHosts: z.array(z.string().min(1)).default([]),
  identityDeny: z.record(z.string().min(1), z.array(toolPatternSchema)).default({}),
  serverQuarantine: z.array(z.string().min(1)).default([]),
  minTrustByTool: z.record(toolPatternSchema, p8TrustSchema).default({}),
});

export const signedPolicyBundleSchema = z.strictObject({
  schemaVersion: z.literal("p9.policy/1"),
  policyId: z.string().min(1).max(128),
  version: z.number().int().positive(),
  parentHash: z.string().refine((h) => h === "genesis" || /^[0-9a-f]{64}$/.test(h), "parentHash must be 'genesis' or SHA-256 hex"),
  issuedAt: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
  publisherId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  rules: distributedPolicyRulesSchema,
  signature: z.string().min(1),
});

export type DistributedPolicyRules = z.infer<typeof distributedPolicyRulesSchema>;
export type SignedPolicyBundle = z.infer<typeof signedPolicyBundleSchema>;

export function hashPolicyBundle(bundle: Omit<SignedPolicyBundle, "signature"> | SignedPolicyBundle): string {
  const unsigned = {
    schemaVersion: bundle.schemaVersion,
    policyId: bundle.policyId,
    version: bundle.version,
    parentHash: bundle.parentHash,
    issuedAt: bundle.issuedAt,
    expiresAt: bundle.expiresAt,
    publisherId: bundle.publisherId,
    keyFingerprint: bundle.keyFingerprint,
    rules: bundle.rules,
  };
  return sha256Hex(canonicalJson(unsigned));
}

export function signPolicyBundle(
  unsigned: Omit<SignedPolicyBundle, "signature">,
  privateKeyPem: string,
): SignedPolicyBundle {
  return {
    ...unsigned,
    signature: signPayload("p9.policy/1", unsigned, privateKeyPem),
  };
}

function toolMatches(pattern: string, tool: string): boolean {
  return pattern === "*" || (pattern.endsWith("*") ? tool.startsWith(pattern.slice(0, -1)) : pattern === tool);
}

function extractStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length > 256) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) extractStrings(item, out, depth + 1);
    return;
  }
  if (value && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) extractStrings(v, out, depth + 1);
  }
}

function normalizePolicyPath(p: string): string {
  const slashes = p.replace(/\\/g, "/");
  const normalized = posix.normalize(slashes);
  return normalized.toLowerCase().replace(/\/+$/, "");
}

function pathMatches(pattern: string, candidate: string): boolean {
  const normPatRaw = pattern.replace(/\\/g, "/");
  const normCand = normalizePolicyPath(candidate);
  if (normPatRaw.endsWith("/**") || normPatRaw.endsWith("/*")) {
    const base = normalizePolicyPath(normPatRaw.slice(0, normPatRaw.lastIndexOf("/")));
    return normCand === base || normCand.startsWith(base + "/");
  }
  const normPat = normalizePolicyPath(normPatRaw);
  return normCand === normPat || normCand.startsWith(normPat + "/");
}

function hostMatches(pattern: string, candidate: string): boolean {
  const pat = pattern.toLowerCase().trim();
  let host = candidate.toLowerCase().trim();
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname.toLowerCase();
    } catch {
      return false;
    }
  }
  if (!host) return false;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(1);
    return host === pat.slice(2) || host.endsWith(suffix);
  }
  return host === pat;
}

export interface PolicyHistoryEntry {
  version: number;
  policyHash: string;
  publisherId: string;
  appliedAt: number;
  expiresAt: number;
}

export interface PolicyConflictEntry {
  version: number;
  existingHash: string;
  conflictingHash: string;
  publisherId: string;
  detectedAt: number;
}

interface PersistedPolicyState {
  highWaterVersion: number;
  lastPolicyHash: string;
  activePolicy?: SignedPolicyBundle;
  history: PolicyHistoryEntry[];
  conflicts: PolicyConflictEntry[];
}

export interface PolicyApplyResult {
  ok: boolean;
  rule: string;
  reason: string;
  version?: number;
  policyHash?: string;
  idempotent?: boolean;
}

export interface PolicyEvaluateContext {
  server: string;
  tool: string;
  args?: Record<string, unknown>;
  identity?: string;
  trust?: P8Trust;
  now?: number;
  partitioned?: boolean;
  coordinationUnavailable?: boolean;
}

export interface PolicyDecision {
  allow: boolean;
  rule: string;
  reason: string;
  policyVersion?: number;
  wouldDeny: boolean;
}

export class DistributedPolicyStore {
  private readonly stateFile: string;
  private readonly hmacKey: string;
  private readonly config: P9PolicyConfig;
  private state: PersistedPolicyState = {
    highWaterVersion: 0,
    lastPolicyHash: "genesis",
    history: [],
    conflicts: [],
  };

  constructor(options: { stateDir: string; hmacKey: string; config?: Partial<P9PolicyConfig> }) {
    if (!isValidAuditKey(options.hmacKey)) {
      throw new Error("P9 policy integrity key must be at least 32 characters");
    }
    this.hmacKey = options.hmacKey;
    this.config = {
      require_signed: options.config?.require_signed ?? true,
      max_staleness_ms: options.config?.max_staleness_ms ?? 300_000,
      max_history: options.config?.max_history ?? 100,
    };
    if (!existsSync(options.stateDir)) {
      mkdirSync(options.stateDir, { recursive: true });
      if (process.platform !== "win32") {
        try {
          applyOwnerOnlyPermissions(options.stateDir, 0o700, true);
        } catch {
          // ignore on pre-existing dirs
        }
      }
    }
    this.stateFile = join(options.stateDir, "policy.state.json");
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!existsSync(this.stateFile)) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      let wrapper: { payload?: unknown; mac?: unknown };
      try {
        wrapper = safeJsonParse(readFileSync(this.stateFile, "utf8")) as { payload?: unknown; mac?: unknown };
      } catch {
        throw new Error("P9 distributed policy state file is corrupt");
      }
      if (!wrapper || typeof wrapper !== "object" || !wrapper.payload || typeof wrapper.mac !== "string") {
        throw new Error("P9 distributed policy state schema is invalid");
      }
      const serialized = canonicalJson(wrapper.payload);
      const expected = hmacSha256Hex(this.hmacKey, `p9.policy.state/1:${serialized}`);
      if (!safeEqualHex(wrapper.mac, expected)) {
        throw new Error("P9 distributed policy state integrity verification failed (tampered)");
      }
      const payload = wrapper.payload as PersistedPolicyState;
      if (!Number.isSafeInteger(payload.highWaterVersion) || payload.highWaterVersion < 0 || typeof payload.lastPolicyHash !== "string") {
        throw new Error("P9 distributed policy state fields are invalid");
      }
      if (payload.activePolicy) {
        const parsed = signedPolicyBundleSchema.safeParse(payload.activePolicy);
        if (!parsed.success) {
          throw new Error("P9 persisted active policy bundle failed schema validation");
        }
      }
      this.state = {
        highWaterVersion: payload.highWaterVersion,
        lastPolicyHash: payload.lastPolicyHash,
        activePolicy: payload.activePolicy,
        history: Array.isArray(payload.history) ? payload.history.slice(-this.config.max_history) : [],
        conflicts: Array.isArray(payload.conflicts) ? payload.conflicts.slice(-this.config.max_history) : [],
      };
    });
  }

  private saveToDisk(): void {
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      const serialized = canonicalJson(this.state);
      const mac = hmacSha256Hex(this.hmacKey, `p9.policy.state/1:${serialized}`);
      safeAtomicWriteNoFollow(
        this.stateFile,
        JSON.stringify({ payload: this.state, mac }) + "\n",
        0o600,
        { rejectHardlinks: true },
      );
    });
  }

  getActivePolicy(): SignedPolicyBundle | undefined {
    return this.state.activePolicy ? structuredClone(this.state.activePolicy) : undefined;
  }

  getWatermark(): { version: number; hash: string } {
    return { version: this.state.highWaterVersion, hash: this.state.lastPolicyHash };
  }

  getHistory(): PolicyHistoryEntry[] {
    return [...this.state.history];
  }

  getConflicts(): PolicyConflictEntry[] {
    return [...this.state.conflicts];
  }

  applyBundle(
    input: unknown,
    registry: CoordinationRegistry,
    now = Date.now(),
    options?: { allowSnapshot?: boolean },
  ): PolicyApplyResult {
    const parsed = signedPolicyBundleSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, rule: "p9.policy.invalid", reason: "policy bundle schema validation failed" };
    }
    const bundle = parsed.data;
    if (bundle.expiresAt <= bundle.issuedAt) {
      return { ok: false, rule: "p9.policy.invalid", reason: "policy expiresAt must be greater than issuedAt" };
    }
    if (bundle.issuedAt > now + 120_000) {
      return { ok: false, rule: "p9.policy.invalid", reason: "policy issuedAt is too far in the future" };
    }

    // 1. Verify publisher is authorized & non-revoked.
    const auth = registry.requireAuthorized(bundle.publisherId, ["policy_publisher", "authority"], now, false);
    if (!auth.ok || !auth.data) {
      return { ok: false, rule: "p9.policy.publisher-unauthorized", reason: auth.reason };
    }
    if (!safeEqualHex(auth.data.keyFingerprint, bundle.keyFingerprint)) {
      return { ok: false, rule: "p9.policy.signature-invalid", reason: "publisher keyFingerprint mismatch" };
    }

    // 2. Verify Ed25519 signature over canonical unsigned bundle.
    const { signature, ...unsigned } = bundle;
    if (!verifyPayload("p9.policy/1", unsigned, signature, auth.data.publicKeyPem)) {
      return { ok: false, rule: "p9.policy.signature-invalid", reason: "policy bundle Ed25519 signature verification failed" };
    }

    // 3. Reject expired policies.
    if (now > bundle.expiresAt) {
      return { ok: false, rule: "p9.policy.expired", reason: `policy version ${bundle.version} has expired` };
    }

    const bundleHash = hashPolicyBundle(bundle);

    // 4. Rollback & conflict checks.
    if (bundle.version < this.state.highWaterVersion) {
      return {
        ok: false,
        rule: "p9.policy.rollback",
        reason: `policy version ${bundle.version} is older than high-water version ${this.state.highWaterVersion}`,
      };
    }

    if (bundle.version === this.state.highWaterVersion) {
      if (safeEqualHex(bundleHash, this.state.lastPolicyHash)) {
        return {
          ok: true,
          rule: "p9.policy.idempotent",
          reason: "policy version already applied",
          version: bundle.version,
          policyHash: bundleHash,
          idempotent: true,
        };
      }
      // Deterministic conflict rejection: keep existing policy intact and record conflict.
      this.state.conflicts.push({
        version: bundle.version,
        existingHash: this.state.lastPolicyHash,
        conflictingHash: bundleHash,
        publisherId: bundle.publisherId,
        detectedAt: now,
      });
      if (this.state.conflicts.length > this.config.max_history) {
        this.state.conflicts = this.state.conflicts.slice(-this.config.max_history);
      }
      this.saveToDisk();
      return {
        ok: false,
        rule: "p9.policy.conflict",
        reason: `conflicting policy bundle for version ${bundle.version}`,
      };
    }

    // 5. Chain continuity check for strictly newer versions.
    if (this.state.highWaterVersion === 0) {
      if (!options?.allowSnapshot && bundle.parentHash !== "genesis") {
        return { ok: false, rule: "p9.policy.chain-broken", reason: "initial policy bundle must reference parentHash 'genesis'" };
      }
    } else if (!safeEqualHex(bundle.parentHash, this.state.lastPolicyHash)) {
      if (!(options?.allowSnapshot && bundle.version > this.state.highWaterVersion)) {
        return {
          ok: false,
          rule: "p9.policy.chain-broken",
          reason: `policy parentHash does not match current high-water hash`,
        };
      }
    }

    // 6. Persist atomically.
    this.state.highWaterVersion = bundle.version;
    this.state.lastPolicyHash = bundleHash;
    this.state.activePolicy = bundle;
    this.state.history.push({
      version: bundle.version,
      policyHash: bundleHash,
      publisherId: bundle.publisherId,
      appliedAt: now,
      expiresAt: bundle.expiresAt,
    });
    if (this.state.history.length > this.config.max_history) {
      this.state.history = this.state.history.slice(-this.config.max_history);
    }
    this.saveToDisk();

    return {
      ok: true,
      rule: "p9.policy.applied",
      reason: `policy version ${bundle.version} applied`,
      version: bundle.version,
      policyHash: bundleHash,
    };
  }

  evaluate(context: PolicyEvaluateContext): PolicyDecision {
    const now = context.now ?? Date.now();
    if (context.coordinationUnavailable) {
      return { allow: false, rule: "p9.policy.coordination-unavailable", reason: "coordination service unavailable", wouldDeny: true };
    }
    if (context.partitioned) {
      return { allow: false, rule: "p9.policy.partitioned", reason: "gateway is partitioned from coordination plane", wouldDeny: true };
    }
    const active = this.state.activePolicy;
    if (!active) {
      if (this.config.require_signed) {
        return { allow: false, rule: "p9.policy.missing", reason: "signed distributed policy is required but not loaded", wouldDeny: true };
      }
      return { allow: true, rule: "p9.policy.none", reason: "no distributed policy loaded", wouldDeny: false };
    }
    if (now > active.expiresAt) {
      return {
        allow: false,
        rule: "p9.policy.expired",
        reason: `distributed policy version ${active.version} has expired`,
        policyVersion: active.version,
        wouldDeny: true,
      };
    }

    const { rules } = active;
    // Explicit deny precedence (monotonic restrictions only).
    if (rules.serverQuarantine.includes(context.server)) {
      return {
        allow: false,
        rule: "p9.policy.server-quarantined",
        reason: `server "${context.server}" is quarantined by distributed policy v${active.version}`,
        policyVersion: active.version,
        wouldDeny: true,
      };
    }
    if (rules.denyTools.some((p) => toolMatches(p, context.tool))) {
      return {
        allow: false,
        rule: "p9.policy.tool-denied",
        reason: `tool "${context.tool}" is denied by distributed policy v${active.version}`,
        policyVersion: active.version,
        wouldDeny: true,
      };
    }
    const wildcardDeny = rules.identityDeny["*"] ?? [];
    const identityDeny = context.identity ? rules.identityDeny[context.identity] ?? [] : [];
    if ([...wildcardDeny, ...identityDeny].some((p) => toolMatches(p, context.tool))) {
      return {
        allow: false,
        rule: "p9.policy.identity-denied",
        reason: `identity "${context.identity ?? "anonymous"}" denied tool "${context.tool}" by distributed policy v${active.version}`,
        policyVersion: active.version,
        wouldDeny: true,
      };
    }

    // Minimum trust floor (can only raise required trust above P8 baseline).
    for (const [pattern, requiredTrust] of Object.entries(rules.minTrustByTool)) {
      if (toolMatches(pattern, context.tool)) {
        const actualTrust = context.trust ?? "untrusted";
        if (trustRank[actualTrust] < trustRank[requiredTrust]) {
          return {
            allow: false,
            rule: "p9.policy.trust-minimum",
            reason: `tool "${context.tool}" requires trust "${requiredTrust}" (have "${actualTrust}") per policy v${active.version}`,
            policyVersion: active.version,
            wouldDeny: true,
          };
        }
      }
    }

    if (context.args && (rules.denyPaths.length > 0 || rules.denyHosts.length > 0)) {
      const strs: string[] = [];
      extractStrings(context.args, strs);
      for (const s of strs) {
        if (rules.denyPaths.some((p) => pathMatches(p, s))) {
          return {
            allow: false,
            rule: "p9.policy.path-denied",
            reason: `argument path denied by distributed policy v${active.version}`,
            policyVersion: active.version,
            wouldDeny: true,
          };
        }
        if (rules.denyHosts.some((h) => hostMatches(h, s))) {
          return {
            allow: false,
            rule: "p9.policy.host-denied",
            reason: `argument host denied by distributed policy v${active.version}`,
            policyVersion: active.version,
            wouldDeny: true,
          };
        }
      }
    }

    return {
      allow: true,
      rule: "p9.policy.allow",
      reason: `no distributed policy restriction matched (v${active.version})`,
      policyVersion: active.version,
      wouldDeny: false,
    };
  }
}
