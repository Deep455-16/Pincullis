import { createHmac, timingSafeEqual } from "node:crypto";
import { constants, closeSync, existsSync, fchmodSync, fsyncSync, lstatSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { z } from "zod";
import { safeAppendAuditNoFollow, safeAtomicWriteNoFollow } from "./safefs.js";

export const p8TrustSchema = z.enum(["untrusted", "limited", "verified", "privileged"]);
const envName = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "environment variable name is malformed");
const toolPattern = z.string().min(1).refine((p) => p === "*" || !p.includes("**") && (!p.includes("*") || p.endsWith("*")), "tool patterns must be exact or a trailing-* wildcard");
export const p8PermissionSchema = z.strictObject({
  identity: z.string().min(1),
  tools: z.array(toolPattern).default([]),
  allow: z.array(toolPattern).default([]),
  deny: z.array(toolPattern).default([]),
  trust_min: p8TrustSchema.default("untrusted"),
});
export const p8IdentitySchema = z.strictObject({
  id: z.string().min(1),
  secret_env: envName,
  trust: p8TrustSchema,
});
const p8ConfigBase = z.strictObject({
  mode: z.enum(["off", "monitor", "enforce"]).default("enforce"),
  identity_env: envName.default("PINCULLIS_IDENTITY"),
  token_env: envName.default("PINCULLIS_AUTH_TOKEN"),
  audit_key_env: envName.default("PINCULLIS_P8_AUDIT_KEY"),
  identities: z.array(p8IdentitySchema).min(1),
  permissions: z.array(p8PermissionSchema).default([]),
});

export const p8ConfigSchema = p8ConfigBase.superRefine((config, ctx) => {
  const ids = new Set<string>();
  const secretEnvs = new Set<string>();
  for (const identity of config.identities) {
    if (ids.has(identity.id)) ctx.addIssue({ code: "custom", message: `duplicate identity id: ${identity.id}`, path: ["identities"] });
    if (secretEnvs.has(identity.secret_env)) ctx.addIssue({ code: "custom", message: `duplicate identity secret_env: ${identity.secret_env}`, path: ["identities"] });
    ids.add(identity.id); secretEnvs.add(identity.secret_env);
  }
  const reserved = new Set([config.identity_env, config.token_env, config.audit_key_env]);
  if (reserved.size !== 3) ctx.addIssue({ code: "custom", message: "P8 identity, token and audit key environment names must be distinct", path: ["identity_env"] });
  for (const identity of config.identities) {
    if (reserved.has(identity.secret_env)) ctx.addIssue({ code: "custom", message: `identity secret_env reserves P8 control variable: ${identity.secret_env}`, path: ["identities"] });
  }
  for (const permission of config.permissions) {
    if (permission.identity !== "*" && !ids.has(permission.identity)) ctx.addIssue({ code: "custom", message: `permission references unknown identity: ${permission.identity}`, path: ["permissions"] });
    if (permission.allow.length === 0 && permission.deny.length === 0) ctx.addIssue({ code: "custom", message: "permission rule must contain allow or deny patterns", path: ["permissions"] });
  }
});

export type P8Config = z.infer<typeof p8ConfigSchema>;
export type P8Trust = z.infer<typeof p8TrustSchema>;

const trustRank: Record<P8Trust, number> = { untrusted: 0, limited: 1, verified: 2, privileged: 3 };
const GENESIS = "pincullis-p8-genesis";

export function p8ReservedEnvNames(config: P8Config): Set<string> {
  return new Set([config.identity_env, config.token_env, config.audit_key_env, ...config.identities.map((i) => i.secret_env)]);
}

function authenticatedHmac(key: string, value: string): string {
  return createHmac("sha256", key).update(value).digest("hex");
}

function decodeB64url(value: string): string | undefined {
  try { return Buffer.from(value, "base64url").toString("utf8"); } catch { return undefined; }
}

function toolMatches(pattern: string, tool: string): boolean {
  return pattern === "*" || (pattern.endsWith("*") ? tool.startsWith(pattern.slice(0, -1)) : pattern === tool);
}

function patternSpecificity(pattern: string): number {
  return pattern === "*" ? 0 : pattern.endsWith("*") ? 1 + pattern.length - 1 : 1000 + pattern.length;
}

export interface P8Decision {
  allow: boolean;
  identity?: string;
  trust?: P8Trust;
  rule: string;
  reason: string;
  wouldDeny: boolean;
  replayKey?: string;
  replayExpiresAt?: number;
}

function processAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === "EPERM";
  }
}

function withP8AuditLock<T>(auditFile: string, fn: () => T): T {
  const lockFile = `${auditFile}.lock`;
  const deadline = Date.now() + 10_000;
  let fd: number | undefined;
  let identity: { dev: number; ino: number } | undefined;
  for (;;) {
    try {
      fd = openSync(lockFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeFileSync(fd, `${process.pid}\n`, "utf8");
      if (process.platform !== "win32") fchmodSync(fd, 0o600);
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      const st = lstatSync(lockFile);
      if (!st.isFile() || st.nlink > 1) throw new Error("P8 audit lock is not a regular single-linked file");
      identity = { dev: st.dev, ino: st.ino };
      break;
    } catch (e) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} fd = undefined; }
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new Error(`P8 audit lock unavailable: ${(e as Error).message}`);
      let st;
      try { st = lstatSync(lockFile); } catch { if (Date.now() >= deadline) throw new Error("P8 audit lock acquisition timed out"); continue; }
      if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) throw new Error("P8 audit lock path is unsafe");
      let pid: number | undefined;
      try { pid = Number(readFileSync(lockFile, "utf8").trim()) || undefined; } catch { pid = undefined; }
      if (pid && !processAlive(pid)) {
        try {
          const current = lstatSync(lockFile);
          if (current.dev === st.dev && current.ino === st.ino) unlinkSync(lockFile);
        } catch { /* retry below */ }
      }
      if (Date.now() >= deadline) throw new Error("P8 audit lock acquisition timed out");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
  try { return fn(); }
  finally {
    if (identity) {
      try {
        const current = lstatSync(lockFile);
        if (current.dev !== identity.dev || current.ino !== identity.ino) throw new Error("P8 audit lock identity changed");
        unlinkSync(lockFile);
      } catch (e) {
        throw new Error(`P8 audit lock release failed: ${(e as Error).message}`);
      }
    }
  }
}

function auditKeyValid(key: string | undefined): key is string {
  return typeof key === "string" && key.length >= 32;
}

export function verifyP8AuditLog(text: string, auditKey: string): { ok: boolean; records: number; lastHash: string; problem?: string } {
  if (!auditKeyValid(auditKey)) return { ok: false, records: 0, lastHash: GENESIS, problem: "P8 audit authentication key is missing or invalid" };
  const lines = text.trim() ? text.trim().split(/\r?\n/) : [];
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let r: any;
    try { r = JSON.parse(lines[i]); } catch { return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} is not JSON` }; }
    if (r.prev !== prev) return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has an invalid previous hash` };
    const payload = JSON.stringify({ timestamp: r.timestamp, identity: r.identity, tool: r.tool, trust: r.trust, decision: r.decision, rule: r.rule, reason: r.reason, seq: r.seq });
    const hash = authenticatedHmac(auditKey, `${r.prev}:${payload}`);
    if (typeof r.hash !== "string" || r.hash !== hash) return { ok: false, records: i, lastHash: prev, problem: `record ${i + 1} has an invalid hash` };
    prev = r.hash;
  }
  return { ok: true, records: lines.length, lastHash: prev };
}

function verifyP8Checkpoint(logText: string, auditKey: string, checkpointFile: string): void {
  const lines = logText.trim() ? logText.trim().split(/\r?\n/) : [];
  if (!existsSync(checkpointFile)) {
    if (lines.length > 0) throw new Error("P8 audit checkpoint is missing");
    return;
  }
  let cp: { seq?: unknown; hash?: unknown; mac?: unknown };
  try { cp = JSON.parse(readFileSync(checkpointFile, "utf8")); } catch { throw new Error("P8 audit checkpoint is corrupt"); }
  if (!Number.isSafeInteger(cp.seq) || typeof cp.hash !== "string" || typeof cp.mac !== "string")
    throw new Error("P8 audit checkpoint schema is invalid");
  const seq = cp.seq as number;
  const hash = cp.hash as string;
  const expectedMac = authenticatedHmac(auditKey, `${seq}:${hash}`);
  if (cp.mac !== expectedMac) throw new Error("P8 audit checkpoint authentication failed");
  if (seq !== lines.length) throw new Error("P8 audit checkpoint is stale or log length mismatch");
  if (seq > lines.length) throw new Error("P8 audit log is truncated (checkpoint cannot be reached)");
  if (seq === 0) {
    if (hash !== GENESIS) throw new Error("P8 audit checkpoint genesis mismatch");
    return;
  }
  let prev = GENESIS;
  for (let i = 0; i < seq; i++) {
    let r: any;
    try { r = JSON.parse(lines[i]); } catch { throw new Error("P8 audit log is corrupt before checkpoint"); }
    const payload = JSON.stringify({ timestamp: r.timestamp, identity: r.identity, tool: r.tool, trust: r.trust, decision: r.decision, rule: r.rule, reason: r.reason, seq: r.seq });
    prev = authenticatedHmac(auditKey, `${prev}:${payload}`);
  }
  if (prev !== hash) throw new Error("P8 audit log checkpoint mismatch");
}

export class P8Authorizer {
  private readonly accepted = new Set<string>();
  private instanceLockFd: number | undefined;
  private instanceLockFile: string | undefined;

  constructor(private readonly config: P8Config, private readonly auditFile: string, private readonly env: NodeJS.ProcessEnv = process.env) {}

  private auditKey(): string {
    const key = this.env[this.config.audit_key_env];
    if (!auditKeyValid(key)) throw new Error("P8 audit authentication key is missing or invalid");
    return key;
  }

  close(): void {
    if (this.instanceLockFd === undefined) return;
    try { closeSync(this.instanceLockFd); } catch {}
    this.instanceLockFd = undefined;
    if (!this.instanceLockFile) return;
    try { unlinkSync(this.instanceLockFile); } catch {}
    this.instanceLockFile = undefined;
  }

  start(): void {
    if (this.config.mode === "off") return;
    const key = this.auditKey();
    this.acquireInstanceGuard();
    try {
      withP8AuditLock(this.auditFile, () => {
        const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
        const v = verifyP8AuditLog(text, key);
        if (!v.ok) throw new Error(`P8 audit log verification failed: ${v.problem}`);
        verifyP8Checkpoint(text, key, `${this.auditFile}.checkpoint.json`);
        // Opening/appending (including a zero-byte probe) establishes that the destination is usable.
        safeAppendAuditNoFollow(this.auditFile, "");
      });
    } catch (e) {
      this.close();
      throw e;
    }
  }

  private acquireInstanceGuard(): void {
    if (this.instanceLockFd !== undefined) return;
    const lockFile = `${this.auditFile}.instance.lock`;
    let fd: number | undefined;
    try {
      fd = openSync(lockFile, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeFileSync(fd, `${process.pid}\n`, "utf8");
      if (process.platform !== "win32") fchmodSync(fd, 0o600);
      fsyncSync(fd);
      const st = lstatSync(lockFile);
      if (!st.isFile() || st.nlink > 1) throw new Error("P8 instance lock is not a regular single-linked file");
      this.instanceLockFd = fd;
      this.instanceLockFile = lockFile;
    } catch (e) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new Error(`P8 single-process instance guard unavailable: ${(e as Error).message}`);
      let st;
      try { st = lstatSync(lockFile); } catch { throw new Error("P8 single-process instance guard lock disappeared; refusing to start"); }
      if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) throw new Error("P8 single-process instance guard lock is unsafe");
      let pid: number | undefined;
      try { pid = Number(readFileSync(lockFile, "utf8").trim()) || undefined; } catch { pid = undefined; }
      if (pid && !processAlive(pid)) {
        try {
          const current = lstatSync(lockFile);
          if (current.dev === st.dev && current.ino === st.ino) unlinkSync(lockFile);
        } catch { /* retry */ }
        throw new Error("P8 stale instance guard removed; retry gateway startup");
      }
      throw new Error("P8 single-process instance guard is already held; multiple gateway replicas are unsupported");
    }
  }

  authorize(tool: string, now = Date.now(), env: NodeJS.ProcessEnv = this.env, consumeNonce = true): P8Decision {
    if (this.config.mode === "off") return { allow: true, rule: "p8.off", reason: "P8 disabled", wouldDeny: false };
    const identity = env[this.config.identity_env];
    const token = env[this.config.token_env];
    if (!identity || !token) return this.deny(undefined, undefined, "p8.identity.missing", "missing P8 identity or authentication token");
    const id = this.config.identities.find((v) => v.id === identity);
    if (!id) return this.deny(undefined, undefined, "p8.identity.unknown", "unknown P8 identity");
    const secret = env[id.secret_env];
    if (!secret) return this.deny(identity, id.trust, "p8.auth.secret-missing", "P8 authentication secret unavailable");
    const parts = token.split(".");
    if (parts.length !== 3) return this.deny(identity, id.trust, "p8.auth.format", "invalid P8 authentication token format");
    const timestampText = decodeB64url(parts[0]);
    const nonce = decodeB64url(parts[1]);
    const timestamp = Number(timestampText);
    if (!nonce || !Number.isSafeInteger(timestamp) || Math.abs(now - timestamp * 1000) > 300_000)
      return this.deny(identity, id.trust, "p8.auth.expired", "P8 authentication token expired or invalid");
    const expected = createHmac("sha256", secret).update(`${identity}.${timestamp}.${nonce}`).digest();
    let supplied: Buffer;
    try { supplied = Buffer.from(parts[2], "base64url"); } catch { return this.deny(identity, id.trust, "p8.auth.format", "invalid P8 authentication token encoding"); }
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected))
      return this.deny(identity, id.trust, "p8.auth.invalid", "P8 authentication failed");
    const replayKey = `${identity}:${timestamp}:${nonce}`;
    if (this.accepted.has(replayKey)) return this.deny(identity, id.trust, "p8.auth.replay", "P8 authentication replay detected");

    const applicable = this.config.permissions.filter((permission) =>
      (permission.identity === "*" || permission.identity === identity) &&
      (permission.tools.length === 0 || permission.tools.some((p) => toolMatches(p, tool))));
    if (applicable.some((permission) => permission.deny.some((p) => toolMatches(p, tool))))
      return this.deny(identity, id.trust, "p8.authorization.deny", "P8 deny policy matched");

    const allowRules = applicable
      .filter((permission) => permission.allow.some((p) => toolMatches(p, tool)))
      .sort((a, b) => {
        const ap = Math.max(...a.allow.filter((p) => toolMatches(p, tool)).map(patternSpecificity));
        const bp = Math.max(...b.allow.filter((p) => toolMatches(p, tool)).map(patternSpecificity));
        return bp - ap || (b.identity === "*" ? 0 : 1) - (a.identity === "*" ? 0 : 1);
      });
    if (allowRules.length === 0) return this.deny(identity, id.trust, "p8.authorization.allow-missing", "no P8 allow policy matched");
    const allowed = allowRules.find((permission) => trustRank[id.trust] >= trustRank[permission.trust_min]);
    if (!allowed) return this.deny(identity, id.trust, "p8.trust.minimum", "P8 identity trust is below required minimum");

    if (consumeNonce) this.accepted.add(replayKey); // synchronous check/add prevents same-process concurrent duplicate invocations
    return {
      allow: true,
      identity,
      trust: id.trust,
      rule: "p8.authorization.allow",
      reason: "P8 authorization allowed",
      wouldDeny: false,
      replayKey,
      replayExpiresAt: (timestamp + 300) * 1000,
    };
  }

  markReplayConsumed(replayKey: string): void {
    this.accepted.add(replayKey);
  }

  private deny(identity: string | undefined, trust: P8Trust | undefined, rule: string, reason: string): P8Decision {
    return { allow: false, identity, trust, rule, reason, wouldDeny: true };
  }

  audit(decision: P8Decision, tool: string): void {
    if (this.config.mode === "off") return;
    const key = this.auditKey();
    withP8AuditLock(this.auditFile, () => {
      const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
      const v = verifyP8AuditLog(text, key);
      if (!v.ok) throw new Error(`P8 audit log verification failed: ${v.problem}`);
      verifyP8Checkpoint(text, key, `${this.auditFile}.checkpoint.json`);
      const rec = {
        timestamp: new Date().toISOString(), identity: decision.identity ?? "unknown", tool, trust: decision.trust ?? "untrusted",
        decision: decision.allow ? "allow" : "block", rule: decision.rule, reason: decision.reason, seq: v.records + 1, prev: v.lastHash,
      };
      const payload = JSON.stringify({ timestamp: rec.timestamp, identity: rec.identity, tool: rec.tool, trust: rec.trust, decision: rec.decision, rule: rec.rule, reason: rec.reason, seq: rec.seq });
      const hash = authenticatedHmac(key, `${rec.prev}:${payload}`);
      safeAppendAuditNoFollow(this.auditFile, JSON.stringify({ ...rec, hash }) + "\n");
      const cpPayload = `${rec.seq}:${hash}`;
      const checkpoint = JSON.stringify({ seq: rec.seq, hash, mac: authenticatedHmac(key, cpPayload) }) + "\n";
      safeAtomicWriteNoFollow(`${this.auditFile}.checkpoint.json`, checkpoint, 0o600, { rejectHardlinks: true });
    });
  }
}
