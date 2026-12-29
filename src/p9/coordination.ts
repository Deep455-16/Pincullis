import { closeSync, constants, existsSync, fchmodSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { z } from "zod";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAppendAuditNoFollow, safeAtomicWriteNoFollow } from "../safefs.js";
import {
  P9_DEFAULT_LEASE_TTL_MS,
  P9_MAX_NONCE_CACHE,
  P9_MAX_SKEW_MS,
  canonicalJson,
  fingerprintPublicKey,
  hmacSha256Hex,
  isValidAuditKey,
  p9GatewayIdSchema,
  p9RoleSchema,
  safeEqualHex,
  safeJsonParse,
  signPayload,
  verifyPayload,
  type P9Role,
  type P9TrustedPeer,
} from "./types.js";

const GENESIS = "pincullis-p9-membership-genesis";

export const membershipAuditRecordSchema = z.strictObject({
  timestamp: z.string(),
  seq: z.number().int().positive(),
  action: z.string().min(1),
  actorId: z.string().min(1),
  targetId: z.string().min(1),
  decision: z.enum(["allow", "block"]),
  rule: z.string().min(1),
  reason: z.string(),
  prev: z.string(),
  hash: z.string(),
});

function membershipPayload(r: {
  timestamp: string;
  seq: number;
  action: string;
  actorId: string;
  targetId: string;
  decision: "allow" | "block";
  rule: string;
  reason: string;
}): string {
  return JSON.stringify({
    timestamp: r.timestamp,
    seq: r.seq,
    action: r.action,
    actorId: r.actorId,
    targetId: r.targetId,
    decision: r.decision,
    rule: r.rule,
    reason: r.reason,
  });
}

export function verifyMembershipAuditLog(
  text: string,
  auditKey: string,
): { ok: boolean; records: number; lastHash: string; problem?: string } {
  if (!isValidAuditKey(auditKey)) {
    return { ok: false, records: 0, lastHash: GENESIS, problem: "P9 membership audit key is missing or invalid" };
  }
  const lines = text.trim() ? text.trim().split(/\r?\n/) : [];
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let raw: unknown;
    try {
      raw = JSON.parse(lines[i]);
    } catch {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} is not valid JSON` };
    }
    const parsed = membershipAuditRecordSchema.safeParse(raw);
    if (!parsed.success) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} schema is invalid` };
    }
    const r = parsed.data;
    if (r.seq !== i + 1) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has unexpected sequence ${r.seq}` };
    }
    if (r.prev !== prev) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has invalid previous hash` };
    }
    const expected = hmacSha256Hex(auditKey, `${r.prev}:${membershipPayload(r)}`);
    if (!safeEqualHex(r.hash, expected)) {
      return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has invalid HMAC hash` };
    }
    prev = r.hash;
  }
  return { ok: true, records: lines.length, lastHash: prev };
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

export function withP9FileLock<T>(lockFile: string, timeoutMs: number, fn: () => T): T {
  const dir = dirname(lockFile);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
    if (process.platform !== "win32") {
      try {
        applyOwnerOnlyPermissions(dir, 0o700, true);
      } catch {
        // best effort on existing parent permissions
      }
    }
  }
  const deadline = Date.now() + Math.max(100, timeoutMs);
  let fd: number | undefined;
  let identity: { dev: number; ino: number } | undefined;
  for (;;) {
    try {
      fd = openSync(lockFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      writeFileSync(fd, `${process.pid}\n`, "utf8");
      if (process.platform !== "win32") fchmodSync(fd, 0o600);
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      const st = lstatSync(lockFile);
      if (!st.isFile() || st.nlink > 1) throw new Error("P9 lock file is not a regular single-linked file");
      identity = { dev: st.dev, ino: st.ino };
      break;
    } catch (e) {
      if (fd !== undefined) {
        try { closeSync(fd); } catch {}
        fd = undefined;
      }
      const code = (e as NodeJS.ErrnoException).code;
      const transientWin = process.platform === "win32" && (code === "EPERM" || code === "EBUSY");
      if (code !== "EEXIST" && !transientWin) {
        throw new Error(`P9 lock unavailable: ${(e as Error).message}`);
      }
      if (code === "EEXIST") {
        let st;
        try {
          st = lstatSync(lockFile);
        } catch {
          if (Date.now() >= deadline) throw new Error("P9 lock acquisition timed out");
          continue;
        }
        if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) {
          throw new Error("P9 lock path is unsafe");
        }
        let pid: number | undefined;
        try {
          pid = Number(readFileSync(lockFile, "utf8").trim()) || undefined;
        } catch {
          pid = undefined;
        }
        if (pid && !processAlive(pid)) {
          try {
            const current = lstatSync(lockFile);
            if (current.dev === st.dev && current.ino === st.ino) unlinkSync(lockFile);
          } catch {
            // retry below
          }
        }
      }
      if (Date.now() >= deadline) throw new Error("P9 lock acquisition timed out");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
  }
  try {
    return fn();
  } finally {
    if (identity) {
      for (let attempt = 0; attempt < 10; attempt++) {
        try {
          const current = lstatSync(lockFile);
          if (current.dev !== identity.dev || current.ino !== identity.ino) {
            throw new Error("P9 lock identity changed");
          }
          unlinkSync(lockFile);
          break;
        } catch (e) {
          const code = (e as NodeJS.ErrnoException).code;
          if (process.platform === "win32" && (code === "EPERM" || code === "EBUSY") && attempt < 9) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
            continue;
          }
          throw new Error(`P9 lock release failed: ${(e as Error).message}`);
        }
      }
    }
  }
}

export class MembershipAuditLog {
  private readonly checkpointFile: string;

  constructor(
    private readonly auditFile: string,
    private readonly auditKey: string,
  ) {
    if (!isValidAuditKey(auditKey)) {
      throw new Error("P9 membership audit key must be at least 32 characters");
    }
    this.checkpointFile = `${auditFile}.checkpoint.json`;
  }

  private verifyCheckpoint(logText: string): void {
    const lines = logText.trim() ? logText.trim().split(/\r?\n/) : [];
    if (!existsSync(this.checkpointFile)) {
      if (lines.length > 0) throw new Error("P9 membership audit checkpoint is missing");
      return;
    }
    let cp: { seq?: unknown; hash?: unknown; mac?: unknown };
    try {
      cp = JSON.parse(readFileSync(this.checkpointFile, "utf8"));
    } catch {
      throw new Error("P9 membership audit checkpoint is corrupt");
    }
    if (!Number.isSafeInteger(cp.seq) || typeof cp.hash !== "string" || typeof cp.mac !== "string") {
      throw new Error("P9 membership audit checkpoint schema is invalid");
    }
    const expectedMac = hmacSha256Hex(this.auditKey, `${cp.seq}:${cp.hash}`);
    if (!safeEqualHex(cp.mac, expectedMac)) {
      throw new Error("P9 membership audit checkpoint authentication failed");
    }
    if (cp.seq !== lines.length) {
      throw new Error("P9 membership audit checkpoint length mismatch");
    }
    if (cp.seq === 0) {
      if (cp.hash !== GENESIS) throw new Error("P9 membership audit checkpoint genesis mismatch");
      return;
    }
    const v = verifyMembershipAuditLog(logText, this.auditKey);
    if (!v.ok || v.lastHash !== cp.hash) {
      throw new Error(`P9 membership audit checkpoint mismatch: ${v.problem ?? "hash mismatch"}`);
    }
  }

  verify(): { ok: boolean; records: number; lastHash: string; problem?: string } {
    try {
      const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
      const v = verifyMembershipAuditLog(text, this.auditKey);
      if (!v.ok) return v;
      this.verifyCheckpoint(text);
      return v;
    } catch (e) {
      return { ok: false, records: 0, lastHash: GENESIS, problem: e instanceof Error ? e.message : String(e) };
    }
  }

  append(entry: {
    action: string;
    actorId: string;
    targetId: string;
    decision: "allow" | "block";
    rule: string;
    reason: string;
  }): void {
    withP9FileLock(`${this.auditFile}.lock`, 5_000, () => {
      const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
      const v = verifyMembershipAuditLog(text, this.auditKey);
      if (!v.ok) throw new Error(`P9 membership audit verification failed: ${v.problem}`);
      this.verifyCheckpoint(text);
      const rec = {
        timestamp: new Date().toISOString(),
        seq: v.records + 1,
        action: entry.action,
        actorId: entry.actorId,
        targetId: entry.targetId,
        decision: entry.decision,
        rule: entry.rule,
        reason: entry.reason,
        prev: v.lastHash,
      };
      const hash = hmacSha256Hex(this.auditKey, `${rec.prev}:${membershipPayload(rec)}`);
      safeAppendAuditNoFollow(this.auditFile, JSON.stringify({ ...rec, hash }) + "\n");
      const checkpoint = JSON.stringify({
        seq: rec.seq,
        hash,
        mac: hmacSha256Hex(this.auditKey, `${rec.seq}:${hash}`),
      }) + "\n";
      safeAtomicWriteNoFollow(this.checkpointFile, checkpoint, 0o600, { rejectHardlinks: true });
    });
  }
}

export const signedRegisterSchema = z.strictObject({
  gatewayId: p9GatewayIdSchema,
  publicKeyPem: z.string().min(1),
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  incarnationId: z.string().min(1).max(128),
  endpoint: z.string().url().optional(),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  signature: z.string().min(1),
});

export const signedHeartbeatSchema = z.strictObject({
  gatewayId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  incarnationId: z.string().min(1).max(128),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  signature: z.string().min(1),
});

export const signedMembershipActionSchema = z.strictObject({
  actorId: p9GatewayIdSchema,
  action: z.enum(["authorize", "set_roles", "remove", "revoke"]),
  targetGatewayId: p9GatewayIdSchema,
  roles: z.array(p9RoleSchema).min(1).optional(),
  reason: z.string().max(512).default(""),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  signature: z.string().min(1),
});

export type SignedRegisterRequest = z.infer<typeof signedRegisterSchema>;
export type SignedHeartbeatRequest = z.infer<typeof signedHeartbeatSchema>;
export type SignedMembershipAction = z.infer<typeof signedMembershipActionSchema>;

export function signRegisterRequest(
  unsigned: Omit<SignedRegisterRequest, "signature">,
  privateKeyPem: string,
): SignedRegisterRequest {
  return { ...unsigned, signature: signPayload("p9.coord.register/1", unsigned, privateKeyPem) };
}

export function signHeartbeatRequest(
  unsigned: Omit<SignedHeartbeatRequest, "signature">,
  privateKeyPem: string,
): SignedHeartbeatRequest {
  return { ...unsigned, signature: signPayload("p9.coord.heartbeat/1", unsigned, privateKeyPem) };
}

export function signMembershipAction(
  unsigned: Omit<SignedMembershipAction, "signature">,
  privateKeyPem: string,
): SignedMembershipAction {
  return { ...unsigned, signature: signPayload("p9.coord.action/1", unsigned, privateKeyPem) };
}

export interface GatewayRecord {
  gatewayId: string;
  publicKeyPem: string;
  keyFingerprint: string;
  incarnationId: string;
  endpoint?: string;
  roles: P9Role[];
  registered: boolean;
  authenticated: boolean;
  authorized: boolean;
  revoked: boolean;
  revokedAt?: number;
  revokedBy?: string;
  revokeReason?: string;
  registeredAt: number;
  lastHeartbeatAt: number;
  leaseExpiresAt: number;
  metadataVersion: number;
}

export interface GatewayStatusView extends GatewayRecord {
  reachable: boolean;
  stale: boolean;
}

export interface CoordinationResult<T = undefined> {
  ok: boolean;
  rule: string;
  reason: string;
  data?: T;
}

export interface CoordinationPersistenceOptions {
  stateDir: string;
  hmacKey: string;
}

const persistedMemberRecordSchema = z.strictObject({
  gatewayId: p9GatewayIdSchema,
  publicKeyPem: z.string().min(1),
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  incarnationId: z.string().min(1).max(128),
  endpoint: z.string().url().optional(),
  roles: z.array(p9RoleSchema).min(1),
  registered: z.boolean(),
  authenticated: z.boolean(),
  authorized: z.boolean(),
  revoked: z.boolean(),
  revokedAt: z.number().int().nonnegative().optional(),
  revokedBy: z.string().min(1).optional(),
  revokeReason: z.string().optional(),
  registeredAt: z.number().int().nonnegative(),
  lastHeartbeatAt: z.number().int().nonnegative(),
  leaseExpiresAt: z.number().int().nonnegative(),
  metadataVersion: z.number().int().positive(),
});

const persistedCoordinationStateSchema = z.strictObject({
  schemaVersion: z.literal("p9.coord.state/1"),
  version: z.number().int().nonnegative(),
  members: z.array(persistedMemberRecordSchema),
  nonces: z.record(z.string(), z.number().int().nonnegative()),
});

export interface CoordinationRegistryOptions {
  trustedAuthorities?: P9TrustedPeer[];
  leaseTtlMs?: number;
  maxSkewMs?: number;
  auditLog?: MembershipAuditLog;
  persistence?: CoordinationPersistenceOptions;
  now?: number;
}

export class CoordinationRegistry {
  private readonly members = new Map<string, GatewayRecord>();
  private readonly nonces = new Map<string, number>(); // key -> expiresAt
  private readonly revokeListeners: ((gatewayId: string, now: number) => void)[] = [];
  private readonly leaseTtlMs: number;
  private readonly maxSkewMs: number;
  private readonly auditLog?: MembershipAuditLog;
  private readonly stateFile?: string;
  private readonly persistenceKey?: string;
  private stateVersion = 0;

  constructor(options: CoordinationRegistryOptions = {}) {
    this.leaseTtlMs = options.leaseTtlMs ?? P9_DEFAULT_LEASE_TTL_MS;
    this.maxSkewMs = options.maxSkewMs ?? P9_MAX_SKEW_MS;
    this.auditLog = options.auditLog;
    const initNow = options.now ?? Date.now();

    if (options.persistence) {
      if (!isValidAuditKey(options.persistence.hmacKey)) {
        throw new Error("P9 coordination persistence key must be at least 32 characters");
      }
      if (!existsSync(options.persistence.stateDir)) {
        mkdirSync(options.persistence.stateDir, { recursive: true });
        if (process.platform !== "win32") {
          try {
            applyOwnerOnlyPermissions(options.persistence.stateDir, 0o700, true);
          } catch {
            // ignore on pre-existing dirs
          }
        }
      }
      this.stateFile = join(options.persistence.stateDir, "membership.state.json");
      this.persistenceKey = options.persistence.hmacKey;
      this.loadFromDisk(initNow);
    }

    let bootstrapChanged = false;
    for (const peer of options.trustedAuthorities ?? []) {
      const fp = fingerprintPublicKey(peer.public_key_pem);
      const existing = this.members.get(peer.gateway_id);
      if (existing) {
        // Never un-revoke a persisted revoked authority or silently replace a conflicting key.
        if (existing.revoked) {
          continue;
        }
        if (!safeEqualHex(existing.keyFingerprint, fp)) {
          throw new Error(
            `P9 coordination bootstrap authority "${peer.gateway_id}" conflicts with persisted key fingerprint`,
          );
        }
        continue;
      }
      this.members.set(peer.gateway_id, {
        gatewayId: peer.gateway_id,
        publicKeyPem: peer.public_key_pem,
        keyFingerprint: fp,
        incarnationId: "bootstrap-authority",
        roles: [...new Set(peer.roles)],
        registered: true,
        authenticated: true,
        authorized: true,
        revoked: false,
        registeredAt: initNow,
        lastHeartbeatAt: initNow,
        // Pre-configured trust anchors remain reachable until explicitly revoked or updated.
        leaseExpiresAt: Number.MAX_SAFE_INTEGER,
        metadataVersion: 1,
      });
      bootstrapChanged = true;
    }
    if (bootstrapChanged && this.stateFile) {
      this.saveToDisk(initNow);
    }
  }

  private loadFromDisk(now: number): void {
    if (!this.stateFile || !this.persistenceKey || !existsSync(this.stateFile)) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      let wrapper: { payload?: unknown; mac?: unknown };
      try {
        wrapper = safeJsonParse(readFileSync(this.stateFile!, "utf8")) as { payload?: unknown; mac?: unknown };
      } catch {
        throw new Error("P9 coordination state file is corrupt");
      }
      if (!wrapper || typeof wrapper !== "object" || !wrapper.payload || typeof wrapper.mac !== "string") {
        throw new Error("P9 coordination state envelope is invalid");
      }
      const serialized = canonicalJson(wrapper.payload);
      const expectedMac = hmacSha256Hex(this.persistenceKey!, `p9.coord.state/1:${serialized}`);
      if (!safeEqualHex(wrapper.mac, expectedMac)) {
        throw new Error("P9 coordination state integrity verification failed (tampered)");
      }
      const parsed = persistedCoordinationStateSchema.safeParse(wrapper.payload);
      if (!parsed.success) {
        throw new Error("P9 coordination state schema validation failed");
      }
      this.stateVersion = parsed.data.version;
      for (const m of parsed.data.members) {
        const derivedFp = fingerprintPublicKey(m.publicKeyPem);
        if (!safeEqualHex(derivedFp, m.keyFingerprint)) {
          throw new Error(`P9 coordination state keyFingerprint mismatch for gateway "${m.gatewayId}"`);
        }
        this.members.set(m.gatewayId, {
          ...m,
          roles: [...new Set(m.roles)],
          // Force non-authority peers to re-prove live Ed25519 possession via heartbeat/register after restart.
          // Sticky revoked status and unauthorized status are preserved unchanged.
          leaseExpiresAt: m.revoked
            ? 0
            : m.leaseExpiresAt === Number.MAX_SAFE_INTEGER
              ? Number.MAX_SAFE_INTEGER
              : 0,
        });
      }
      for (const [k, exp] of Object.entries(parsed.data.nonces)) {
        if (exp > now) this.nonces.set(k, exp);
      }
    });
  }

  private saveToDisk(now: number): void {
    if (!this.stateFile || !this.persistenceKey) return;
    withP9FileLock(`${this.stateFile}.lock`, 5_000, () => {
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
      this.stateVersion += 1;
      const payload = {
        schemaVersion: "p9.coord.state/1" as const,
        version: this.stateVersion,
        members: [...this.members.values()]
          .sort((a, b) => a.gatewayId.localeCompare(b.gatewayId))
          .map((m) => ({
            ...m,
            roles: [...m.roles].sort(),
          })),
        nonces: Object.fromEntries([...this.nonces.entries()].sort(([a], [b]) => a.localeCompare(b))),
      };
      const serialized = canonicalJson(payload);
      const mac = hmacSha256Hex(this.persistenceKey!, `p9.coord.state/1:${serialized}`);
      safeAtomicWriteNoFollow(
        this.stateFile!,
        JSON.stringify({ payload, mac }) + "\n",
        0o600,
        { rejectHardlinks: true },
      );
    });
  }

  onRevoke(listener: (gatewayId: string, now: number) => void): void {
    this.revokeListeners.push(listener);
  }

  private audit(
    action: string,
    actorId: string,
    targetId: string,
    decision: "allow" | "block",
    rule: string,
    reason: string,
  ): void {
    this.auditLog?.append({ action, actorId, targetId, decision, rule, reason });
  }

  private checkNonceAndFreshness(scope: string, timestamp: number, nonce: string, now: number): CoordinationResult {
    if (Math.abs(now - timestamp) > this.maxSkewMs) {
      return { ok: false, rule: "p9.coord.stale-timestamp", reason: "coordination request timestamp outside freshness window" };
    }
    const key = `${scope}:${nonce}`;
    const existing = this.nonces.get(key);
    if (existing !== undefined && existing > now) {
      return { ok: false, rule: "p9.coord.replay", reason: "coordination request nonce already used" };
    }
    if (this.nonces.size >= P9_MAX_NONCE_CACHE) {
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
      if (this.nonces.size >= P9_MAX_NONCE_CACHE) {
        return { ok: false, rule: "p9.coord.capacity-exceeded", reason: "coordination nonce cache full" };
      }
    }
    this.nonces.set(key, now + this.maxSkewMs * 2);
    return { ok: true, rule: "p9.coord.fresh", reason: "ok" };
  }

  register(input: unknown, now = Date.now()): CoordinationResult<GatewayStatusView> {
    const parsed = signedRegisterSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, rule: "p9.coord.malformed", reason: "invalid registration payload" };
    }
    const req = parsed.data;
    let derivedFp: string;
    try {
      derivedFp = fingerprintPublicKey(req.publicKeyPem);
    } catch {
      this.audit("register", req.gatewayId, req.gatewayId, "block", "p9.coord.invalid-key", "invalid Ed25519 public key");
      return { ok: false, rule: "p9.coord.invalid-key", reason: "registration public key is not a valid Ed25519 key" };
    }
    if (!safeEqualHex(derivedFp, req.keyFingerprint)) {
      this.audit("register", req.gatewayId, req.gatewayId, "block", "p9.coord.key-mismatch", "public key fingerprint mismatch");
      return { ok: false, rule: "p9.coord.key-mismatch", reason: "keyFingerprint does not match publicKeyPem" };
    }
    const { signature, ...unsigned } = req;
    if (!verifyPayload("p9.coord.register/1", unsigned, signature, req.publicKeyPem)) {
      this.audit("register", req.gatewayId, req.gatewayId, "block", "p9.coord.signature-invalid", "registration signature verification failed");
      return { ok: false, rule: "p9.coord.signature-invalid", reason: "registration Ed25519 signature invalid" };
    }
    const fresh = this.checkNonceAndFreshness(`reg:${req.gatewayId}`, req.timestamp, req.nonce, now);
    if (!fresh.ok) {
      this.audit("register", req.gatewayId, req.gatewayId, "block", fresh.rule, fresh.reason);
      return { ok: false, rule: fresh.rule, reason: fresh.reason };
    }

    const existing = this.members.get(req.gatewayId);
    if (existing) {
      if (existing.revoked) {
        this.audit("register", req.gatewayId, req.gatewayId, "block", "p9.coord.revoked", "revoked gateway attempted re-registration");
        return { ok: false, rule: "p9.coord.revoked", reason: "gateway identity has been revoked" };
      }
      if (!safeEqualHex(existing.keyFingerprint, derivedFp)) {
        this.audit("register", req.gatewayId, req.gatewayId, "block", "p9.coord.identity-conflict", "conflicting public key for existing gateway identity");
        return { ok: false, rule: "p9.coord.identity-conflict", reason: "gateway_id is already bound to a different public key" };
      }
      // Reconnection / restart with same identity key: preserve existing authorization and roles (never self-escalate).
      existing.incarnationId = req.incarnationId;
      existing.endpoint = req.endpoint ?? existing.endpoint;
      existing.lastHeartbeatAt = now;
      existing.leaseExpiresAt = existing.leaseExpiresAt === Number.MAX_SAFE_INTEGER ? Number.MAX_SAFE_INTEGER : now + this.leaseTtlMs;
      existing.authenticated = true;
      existing.metadataVersion += 1;
      this.saveToDisk(now);
      this.audit("reconnect", req.gatewayId, req.gatewayId, "allow", "p9.coord.reconnected", `incarnation=${req.incarnationId}`);
      return { ok: true, rule: "p9.coord.reconnected", reason: "gateway reconnected", data: this.toView(existing, now) };
    }

    // Registration NEVER grants authorization automatically.
    const rec: GatewayRecord = {
      gatewayId: req.gatewayId,
      publicKeyPem: req.publicKeyPem,
      keyFingerprint: derivedFp,
      incarnationId: req.incarnationId,
      endpoint: req.endpoint,
      roles: ["gateway"],
      registered: true,
      authenticated: true,
      authorized: false,
      revoked: false,
      registeredAt: now,
      lastHeartbeatAt: now,
      leaseExpiresAt: now + this.leaseTtlMs,
      metadataVersion: 1,
    };
    this.members.set(req.gatewayId, rec);
    this.saveToDisk(now);
    this.audit("register", req.gatewayId, req.gatewayId, "allow", "p9.coord.registered-pending", "registered and authenticated; authorization pending");
    return {
      ok: true,
      rule: "p9.coord.registered-pending",
      reason: "gateway registered (pending explicit authorization)",
      data: this.toView(rec, now),
    };
  }

  heartbeat(input: unknown, now = Date.now()): CoordinationResult<GatewayStatusView> {
    const parsed = signedHeartbeatSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, rule: "p9.coord.malformed", reason: "invalid heartbeat payload" };
    }
    const hb = parsed.data;
    const rec = this.members.get(hb.gatewayId);
    if (!rec) {
      return { ok: false, rule: "p9.coord.unknown", reason: "gateway is not registered" };
    }
    if (rec.revoked) {
      this.audit("heartbeat", hb.gatewayId, hb.gatewayId, "block", "p9.coord.revoked", "revoked gateway heartbeat rejected");
      return { ok: false, rule: "p9.coord.revoked", reason: "gateway has been revoked" };
    }
    if (!safeEqualHex(rec.keyFingerprint, hb.keyFingerprint)) {
      this.audit("heartbeat", hb.gatewayId, hb.gatewayId, "block", "p9.coord.identity-conflict", "heartbeat key fingerprint mismatch");
      return { ok: false, rule: "p9.coord.identity-conflict", reason: "key fingerprint mismatch" };
    }
    if (rec.incarnationId !== hb.incarnationId) {
      this.audit("heartbeat", hb.gatewayId, hb.gatewayId, "block", "p9.coord.incarnation-mismatch", "heartbeat incarnation mismatch");
      return { ok: false, rule: "p9.coord.incarnation-mismatch", reason: "heartbeat incarnation does not match active registration" };
    }
    const { signature, ...unsigned } = hb;
    if (!verifyPayload("p9.coord.heartbeat/1", unsigned, signature, rec.publicKeyPem)) {
      this.audit("heartbeat", hb.gatewayId, hb.gatewayId, "block", "p9.coord.signature-invalid", "heartbeat signature invalid");
      return { ok: false, rule: "p9.coord.signature-invalid", reason: "heartbeat Ed25519 signature invalid" };
    }
    const fresh = this.checkNonceAndFreshness(`hb:${hb.gatewayId}`, hb.timestamp, hb.nonce, now);
    if (!fresh.ok) return { ok: false, rule: fresh.rule, reason: fresh.reason };

    rec.lastHeartbeatAt = now;
    if (rec.leaseExpiresAt !== Number.MAX_SAFE_INTEGER) {
      rec.leaseExpiresAt = now + this.leaseTtlMs;
    }
    this.saveToDisk(now);
    return { ok: true, rule: "p9.coord.heartbeat-ok", reason: "lease renewed", data: this.toView(rec, now) };
  }

  applyMembershipAction(input: unknown, now = Date.now()): CoordinationResult<GatewayStatusView> {
    const parsed = signedMembershipActionSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, rule: "p9.coord.malformed", reason: "invalid membership action payload" };
    }
    const act = parsed.data;
    const actor = this.members.get(act.actorId);
    if (!actor) {
      this.audit(act.action, act.actorId, act.targetGatewayId, "block", "p9.coord.unknown", "unknown actor");
      return { ok: false, rule: "p9.coord.unknown", reason: "actor gateway is unknown" };
    }
    const { signature, ...unsigned } = act;
    if (!verifyPayload("p9.coord.action/1", unsigned, signature, actor.publicKeyPem)) {
      this.audit(act.action, act.actorId, act.targetGatewayId, "block", "p9.coord.signature-invalid", "invalid actor signature");
      return { ok: false, rule: "p9.coord.signature-invalid", reason: "membership action signature invalid" };
    }
    const actorAuth = this.requireAuthorized(act.actorId, ["authority", "coordinator"], now, false);
    if (!actorAuth.ok) {
      this.audit(act.action, act.actorId, act.targetGatewayId, "block", actorAuth.rule, actorAuth.reason);
      return { ok: false, rule: actorAuth.rule, reason: actorAuth.reason };
    }
    const fresh = this.checkNonceAndFreshness(`act:${act.actorId}`, act.timestamp, act.nonce, now);
    if (!fresh.ok) {
      this.audit(act.action, act.actorId, act.targetGatewayId, "block", fresh.rule, fresh.reason);
      return { ok: false, rule: fresh.rule, reason: fresh.reason };
    }

    const target = this.members.get(act.targetGatewayId);
    if (!target) {
      this.audit(act.action, act.actorId, act.targetGatewayId, "block", "p9.coord.unknown", "target gateway not found");
      return { ok: false, rule: "p9.coord.unknown", reason: "target gateway is not registered" };
    }

    if (act.action === "authorize") {
      if (target.revoked) {
        this.audit(act.action, act.actorId, act.targetGatewayId, "block", "p9.coord.revoked", "cannot authorize a revoked gateway");
        return { ok: false, rule: "p9.coord.revoked", reason: "revoked gateway cannot be re-authorized" };
      }
      if (!act.roles || act.roles.length === 0) {
        return { ok: false, rule: "p9.coord.malformed", reason: "authorize action requires explicit non-empty roles" };
      }
      target.authorized = true;
      target.roles = [...new Set(act.roles)];
      target.metadataVersion += 1;
      this.saveToDisk(now);
      this.audit("authorize", act.actorId, act.targetGatewayId, "allow", "p9.coord.authorized", `roles=${target.roles.join(",")}`);
      return { ok: true, rule: "p9.coord.authorized", reason: "gateway authorized", data: this.toView(target, now) };
    }

    if (act.action === "set_roles") {
      if (target.revoked) {
        return { ok: false, rule: "p9.coord.revoked", reason: "cannot change roles of revoked gateway" };
      }
      if (!act.roles || act.roles.length === 0) {
        return { ok: false, rule: "p9.coord.malformed", reason: "set_roles action requires explicit non-empty roles" };
      }
      target.roles = [...new Set(act.roles)];
      target.metadataVersion += 1;
      this.saveToDisk(now);
      this.audit("set_roles", act.actorId, act.targetGatewayId, "allow", "p9.coord.roles-updated", `roles=${target.roles.join(",")}`);
      return { ok: true, rule: "p9.coord.roles-updated", reason: "gateway roles updated", data: this.toView(target, now) };
    }

    if (act.action === "remove") {
      if (target.revoked) {
        return { ok: false, rule: "p9.coord.revoked", reason: "gateway already revoked" };
      }
      target.authorized = false;
      target.registered = false;
      target.leaseExpiresAt = 0;
      target.metadataVersion += 1;
      this.saveToDisk(now);
      this.audit("remove", act.actorId, act.targetGatewayId, "allow", "p9.coord.removed", act.reason || "removed from membership");
      return { ok: true, rule: "p9.coord.removed", reason: "gateway removed from active membership", data: this.toView(target, now) };
    }

    // act.action === "revoke" (monotonic, sticky, irreversible)
    target.revoked = true;
    target.authorized = false;
    target.revokedAt = now;
    target.revokedBy = act.actorId;
    target.revokeReason = act.reason || "revoked by authority";
    target.leaseExpiresAt = 0;
    target.metadataVersion += 1;
    this.saveToDisk(now);
    this.audit("revoke", act.actorId, act.targetGatewayId, "allow", "p9.coord.revoked", target.revokeReason);
    for (const listener of this.revokeListeners) {
      listener(act.targetGatewayId, now);
    }
    return { ok: true, rule: "p9.coord.revoked", reason: "gateway revoked", data: this.toView(target, now) };
  }

  sweepStale(now = Date.now()): string[] {
    const staleIds: string[] = [];
    for (const rec of this.members.values()) {
      if (!rec.revoked && rec.registered && now > rec.leaseExpiresAt) {
        staleIds.push(rec.gatewayId);
      }
    }
    for (const [k, exp] of this.nonces) {
      if (exp <= now) this.nonces.delete(k);
    }
    return staleIds;
  }

  private toView(rec: GatewayRecord, now: number): GatewayStatusView {
    const stale = !rec.revoked && now > rec.leaseExpiresAt;
    const reachable = !rec.revoked && rec.registered && now <= rec.leaseExpiresAt;
    return { ...rec, roles: [...rec.roles], reachable, stale };
  }

  getRecord(gatewayId: string): GatewayRecord | undefined {
    const rec = this.members.get(gatewayId);
    return rec ? { ...rec, roles: [...rec.roles] } : undefined;
  }

  getStatus(gatewayId: string, now = Date.now()): GatewayStatusView | undefined {
    const rec = this.members.get(gatewayId);
    return rec ? this.toView(rec, now) : undefined;
  }

  listStatuses(now = Date.now()): GatewayStatusView[] {
    return [...this.members.values()].map((rec) => this.toView(rec, now));
  }

  requireAuthorized(
    gatewayId: string,
    requiredRoles: readonly P9Role[],
    now = Date.now(),
    requireReachable = true,
  ): CoordinationResult<GatewayStatusView> {
    const rec = this.members.get(gatewayId);
    if (!rec) {
      return { ok: false, rule: "p9.coord.unknown", reason: `gateway "${gatewayId}" is not registered` };
    }
    if (rec.revoked) {
      return { ok: false, rule: "p9.coord.revoked", reason: `gateway "${gatewayId}" has been revoked` };
    }
    if (!rec.registered) {
      return { ok: false, rule: "p9.coord.removed", reason: `gateway "${gatewayId}" is no longer an active member` };
    }
    if (!rec.authenticated) {
      return { ok: false, rule: "p9.coord.unauthenticated", reason: `gateway "${gatewayId}" is not authenticated` };
    }
    if (!rec.authorized) {
      return { ok: false, rule: "p9.coord.unauthorized", reason: `gateway "${gatewayId}" is registered but not authorized` };
    }
    if (requireReachable && now > rec.leaseExpiresAt) {
      return { ok: false, rule: "p9.coord.stale", reason: `gateway "${gatewayId}" membership lease has expired` };
    }
    if (requiredRoles.length > 0 && !requiredRoles.some((r) => rec.roles.includes(r))) {
      return {
        ok: false,
        rule: "p9.coord.role-denied",
        reason: `gateway "${gatewayId}" lacks required role (${requiredRoles.join("|")})`,
      };
    }
    return { ok: true, rule: "p9.coord.authorized", reason: "ok", data: this.toView(rec, now) };
  }
}

export function evaluatePartition(
  lastContactAt: number | undefined,
  now: number,
  maxGraceMs: number,
): { partitioned: boolean; rule?: string; reason?: string } {
  if (lastContactAt === undefined || !Number.isFinite(lastContactAt) || lastContactAt <= 0) {
    return {
      partitioned: true,
      rule: "p9.coord.partitioned",
      reason: "no verified coordinator contact established",
    };
  }
  const elapsed = now - lastContactAt;
  if (elapsed > maxGraceMs) {
    return {
      partitioned: true,
      rule: "p9.coord.partitioned",
      reason: `coordinator contact stale (${elapsed}ms > ${maxGraceMs}ms grace)`,
    };
  }
  return { partitioned: false };
}

export function defaultMembershipAuditPath(stateDir: string): string {
  return join(stateDir, "pincullis.p9.membership.audit.jsonl");
}
