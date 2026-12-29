import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import type { P8Trust } from "./p8.js";
import { applyOwnerOnlyPermissions } from "./platform.js";
import { safeAppendAuditNoFollow, safeAtomicWriteNoFollow } from "./safefs.js";
import {
  CoordinationRegistry,
  evaluatePartition,
  signHeartbeatRequest,
  signRegisterRequest,
  withP9FileLock,
} from "./p9/coordination.js";
import { ThreatIntelEngine, type VerifiedThreatIndicator } from "./p9/intel.js";
import { DistributedPolicyStore, type SignedPolicyBundle } from "./p9/policy.js";
import { P9TransportClient } from "./p9/protocol.js";
import {
  HttpCoordinatorReplayBackend,
  SharedFsReplayBackend,
  type DistributedReplayBackend,
} from "./p9/replay.js";
import {
  derivePublicKeyPem,
  fingerprintPublicKey,
  hmacSha256Hex,
  isValidAuditKey,
  safeEqualHex,
  safeJsonParse,
  type P9Config,
} from "./p9/types.js";

export * from "./p9/types.js";
export * from "./p9/coordination.js";
export * from "./p9/policy.js";
export * from "./p9/intel.js";
export * from "./p9/protocol.js";
export * from "./p9/replay.js";
export * from "./p9/coordinator-server.js";

const P9_AUDIT_GENESIS = "pincullis-p9-gateway-genesis";

function extractHostsFromArgs(args: Record<string, unknown> | undefined): string[] {
  if (!args) return [];
  const hosts: string[] = [];
  const walk = (v: unknown, depth = 0) => {
    if (depth > 6 || hosts.length > 32) return;
    if (typeof v === "string" && v.includes("://")) {
      try {
        const u = new URL(v);
        if (u.hostname) hosts.push(u.hostname.toLowerCase());
      } catch {
        // ignore non-URL strings
      }
      return;
    }
    if (Array.isArray(v)) {
      for (const item of v) walk(item, depth + 1);
    } else if (v && typeof v === "object") {
      for (const item of Object.values(v as Record<string, unknown>)) walk(item, depth + 1);
    }
  };
  walk(args);
  return hosts;
}

export interface P9CallContext {
  server: string;
  tool: string;
  args?: Record<string, unknown>;
  identity?: string;
  trust?: P8Trust;
  replayKey?: string;
  replayExpiresAt?: number;
  now?: number;
}

export interface P9Decision {
  allow: boolean;
  rule: string;
  reason: string;
  wouldDeny: boolean;
}

export class P9GatewayRuntime {
  private readonly stateDir: string;
  private readonly auditFile: string;
  private readonly auditCheckpointFile: string;
  private readonly auditKey: string;
  private readonly privateKeyPem: string;
  private readonly publicKeyPem: string;
  private readonly keyFingerprint: string;
  private readonly incarnationId: string;
  readonly registry: CoordinationRegistry;
  readonly policyStore: DistributedPolicyStore;
  readonly intelEngine: ThreatIntelEngine;
  private readonly client?: P9TransportClient;
  private readonly replayBackend?: DistributedReplayBackend;
  private heartbeatTimer?: NodeJS.Timeout;
  private lastCoordinatorContactAt?: number;
  private coordinationUnavailable = false;
  private started = false;
  private closed = false;

  constructor(
    private readonly config: P9Config,
    manifestDir: string,
    env: NodeJS.ProcessEnv = process.env,
  ) {
    this.stateDir = isAbsolute(config.state_dir) ? config.state_dir : resolve(manifestDir, config.state_dir);
    if (!existsSync(this.stateDir)) {
      mkdirSync(this.stateDir, { recursive: true });
      if (process.platform !== "win32") {
        try {
          applyOwnerOnlyPermissions(this.stateDir, 0o700, true);
        } catch {
          // ignore on pre-existing dirs
        }
      }
    }

    const priv = env[config.private_key_env];
    if (!priv || !priv.includes("PRIVATE KEY")) {
      throw new Error(`P9 private key env "${config.private_key_env}" is missing or invalid`);
    }
    this.privateKeyPem = priv;
    this.publicKeyPem = derivePublicKeyPem(priv);
    this.keyFingerprint = fingerprintPublicKey(this.publicKeyPem);

    const aKey = env[config.audit_key_env];
    if (!isValidAuditKey(aKey)) {
      throw new Error(`P9 audit key env "${config.audit_key_env}" must be at least 32 characters`);
    }
    this.auditKey = aKey;

    this.incarnationId = `inc-${randomUUID()}`;
    this.auditFile = join(manifestDir, `pincullis.p9.${config.gateway_id}.audit.jsonl`);
    this.auditCheckpointFile = `${this.auditFile}.checkpoint.json`;

    this.registry = new CoordinationRegistry({
      trustedAuthorities: config.trusted_authorities,
    });
    this.policyStore = new DistributedPolicyStore({
      stateDir: join(this.stateDir, `gw-${config.gateway_id}`, "policy"),
      hmacKey: this.auditKey,
      config: config.policy,
    });
    this.intelEngine = new ThreatIntelEngine(config.intel);

    if (config.coordinator) {
      this.client = new P9TransportClient({
        url: config.coordinator.url,
        senderId: config.gateway_id,
        privateKeyPem: this.privateKeyPem,
        publicKeyPem: this.publicKeyPem,
        coordinatorGatewayId: config.coordinator.gateway_id,
        coordinatorPublicKeyPem: config.coordinator.public_key_pem,
        tls: config.coordinator.tls,
        timeoutMs: config.coordinator.timeout_ms,
      });
    }

    if (config.replay) {
      const rKey = env[config.replay.hmac_key_env];
      if (!isValidAuditKey(rKey)) {
        throw new Error(`P9 replay HMAC key env "${config.replay.hmac_key_env}" must be at least 32 characters`);
      }
      if (config.replay.backend === "shared-fs") {
        const sharedDir = isAbsolute(config.replay.shared_dir!)
          ? config.replay.shared_dir!
          : resolve(manifestDir, config.replay.shared_dir!);
        this.replayBackend = new SharedFsReplayBackend({
          stateDir: sharedDir,
          hmacKey: rKey,
          maxEntries: config.replay.max_entries,
          lockTimeoutMs: config.replay.lock_timeout_ms,
        });
      } else {
        if (!this.client) {
          throw new Error("P9 coordinator replay backend requires coordinator configuration");
        }
        this.replayBackend = new HttpCoordinatorReplayBackend({
          client: this.client,
          localStateDir: join(this.stateDir, `gw-${config.gateway_id}`, "replay"),
          hmacKey: rKey,
        });
      }
    }
  }

  private verifyAuditLogLocked(): { seq: number; lastHash: string } {
    const text = existsSync(this.auditFile) ? readFileSync(this.auditFile, "utf8") : "";
    const lines = text.trim() ? text.trim().split(/\r?\n/) : [];
    let prev = P9_AUDIT_GENESIS;
    for (let i = 0; i < lines.length; i++) {
      let r: { seq: number; prev: string; hash: string; timestamp: string; gatewayId: string; tool: string; decision: string; rule: string; reason: string };
      try {
        r = safeJsonParse(lines[i]) as typeof r;
      } catch {
        throw new Error(`P9 audit record ${i + 1} is not valid JSON`);
      }
      if (r.prev !== prev || r.seq !== i + 1) {
        throw new Error(`P9 audit chain broken at record ${i + 1}`);
      }
      const payload = JSON.stringify({
        timestamp: r.timestamp,
        seq: r.seq,
        gatewayId: r.gatewayId,
        tool: r.tool,
        decision: r.decision,
        rule: r.rule,
        reason: r.reason,
      });
      const expected = hmacSha256Hex(this.auditKey, `${r.prev}:${payload}`);
      if (!safeEqualHex(r.hash, expected)) {
        throw new Error(`P9 audit HMAC mismatch at record ${i + 1}`);
      }
      prev = r.hash;
    }
    if (existsSync(this.auditCheckpointFile)) {
      const cp = safeJsonParse(readFileSync(this.auditCheckpointFile, "utf8")) as { seq?: unknown; hash?: unknown; mac?: unknown };
      if (
        !Number.isSafeInteger(cp.seq) ||
        typeof cp.hash !== "string" ||
        typeof cp.mac !== "string" ||
        !safeEqualHex(cp.mac, hmacSha256Hex(this.auditKey, `${cp.seq}:${cp.hash}`))
      ) {
        throw new Error("P9 audit checkpoint verification failed");
      }
      if (cp.seq !== lines.length || cp.hash !== prev) {
        throw new Error("P9 audit checkpoint mismatch");
      }
    } else if (lines.length > 0) {
      throw new Error("P9 audit checkpoint missing");
    }
    return { seq: lines.length, lastHash: prev };
  }

  private verifyAuditLog(): { seq: number; lastHash: string } {
    return withP9FileLock(`${this.auditFile}.lock`, 5_000, () => this.verifyAuditLogLocked());
  }

  private appendAudit(tool: string, decision: "allow" | "block", rule: string, reason: string): void {
    withP9FileLock(`${this.auditFile}.lock`, 5_000, () => {
      const st = this.verifyAuditLogLocked();
      const rec = {
        timestamp: new Date().toISOString(),
        seq: st.seq + 1,
        gatewayId: this.config.gateway_id,
        tool,
        decision,
        rule,
        reason,
        prev: st.lastHash,
      };
      const payload = JSON.stringify({
        timestamp: rec.timestamp,
        seq: rec.seq,
        gatewayId: rec.gatewayId,
        tool: rec.tool,
        decision: rec.decision,
        rule: rec.rule,
        reason: rec.reason,
      });
      const hash = hmacSha256Hex(this.auditKey, `${rec.prev}:${payload}`);
      safeAppendAuditNoFollow(this.auditFile, JSON.stringify({ ...rec, hash }) + "\n");
      const cp = JSON.stringify({ seq: rec.seq, hash, mac: hmacSha256Hex(this.auditKey, `${rec.seq}:${hash}`) }) + "\n";
      safeAtomicWriteNoFollow(this.auditCheckpointFile, cp, 0o600, { rejectHardlinks: true });
    });
  }

  private async renewSessionWithCoordinator(now = Date.now()): Promise<void> {
    if (!this.client || !this.config.coordinator) return;
    const hb = signHeartbeatRequest(
      {
        gatewayId: this.config.gateway_id,
        keyFingerprint: this.keyFingerprint,
        incarnationId: this.incarnationId,
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
      },
      this.privateKeyPem,
    );
    const hbResp = await this.client.call("membership.heartbeat", hb);
    if (hbResp.ok) return;
    if (hbResp.rule === "p9.coord.incarnation-mismatch" || hbResp.rule === "p9.coord.unknown") {
      const regPayload = signRegisterRequest(
        {
          gatewayId: this.config.gateway_id,
          publicKeyPem: this.publicKeyPem,
          keyFingerprint: this.keyFingerprint,
          incarnationId: this.incarnationId,
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        this.privateKeyPem,
      );
      const regResp = await this.client.call("membership.register", regPayload);
      if (!regResp.ok) {
        throw new Error(`membership.register rejected (${regResp.rule ?? regResp.statusCode}): ${regResp.error ?? "denied"}`);
      }
      return;
    }
    throw new Error(`membership.heartbeat rejected (${hbResp.rule ?? hbResp.statusCode}): ${hbResp.error ?? "denied"}`);
  }

  private async syncFromCoordinator(now = Date.now()): Promise<void> {
    if (!this.client || !this.config.coordinator) return;
    if (this.coordinationUnavailable) {
      await this.renewSessionWithCoordinator(now);
    }
    // Sync signed policy snapshot.
    const polResp = await this.client.call<{ bundle?: SignedPolicyBundle }>("policy.fetch", {});
    if (!polResp.ok) {
      throw new Error(`policy.fetch failed (${polResp.rule ?? polResp.statusCode}): ${polResp.error ?? "rejected"}`);
    }
    if (polResp.payload?.bundle) {
      const res = this.policyStore.applyBundle(polResp.payload.bundle, this.registry, now, { allowSnapshot: true });
      if (!res.ok) {
        throw new Error(`distributed policy sync rejected (${res.rule}): ${res.reason}`);
      }
    }
    // Sync verified threat indicators.
    const intelResp = await this.client.call<{ indicators?: VerifiedThreatIndicator[] }>("intel.fetch", {});
    if (!intelResp.ok) {
      throw new Error(`intel.fetch failed (${intelResp.rule ?? intelResp.statusCode}): ${intelResp.error ?? "rejected"}`);
    }
    if (Array.isArray(intelResp.payload?.indicators)) {
      this.intelEngine.syncVerifiedIndicators(intelResp.payload.indicators, now);
    }
    this.lastCoordinatorContactAt = now;
    this.coordinationUnavailable = false;
  }

  async start(): Promise<void> {
    if (this.config.mode === "off" || this.started) return;
    this.verifyAuditLog();
    safeAppendAuditNoFollow(this.auditFile, "");

    if (this.client && this.config.coordinator) {
      try {
        const regPayload = signRegisterRequest(
          {
            gatewayId: this.config.gateway_id,
            publicKeyPem: this.publicKeyPem,
            keyFingerprint: this.keyFingerprint,
            incarnationId: this.incarnationId,
            timestamp: Date.now(),
            nonce: randomBytes(16).toString("base64url"),
          },
          this.privateKeyPem,
        );
        const regResp = await this.client.call("membership.register", regPayload);
        if (!regResp.ok) {
          throw new Error(`membership.register rejected (${regResp.rule ?? regResp.statusCode}): ${regResp.error ?? "denied"}`);
        }
        await this.syncFromCoordinator(Date.now());
      } catch (e) {
        this.coordinationUnavailable = true;
        if (this.config.mode === "enforce") {
          throw new Error(`P9 startup failed: ${e instanceof Error ? e.message : String(e)}`);
        }
      }

      if (this.config.coordinator.heartbeat_interval_ms > 0) {
        this.heartbeatTimer = setInterval(() => {
          void this.heartbeatAndSync();
        }, this.config.coordinator.heartbeat_interval_ms);
        this.heartbeatTimer.unref();
      }
    }

    if (this.replayBackend) {
      const h = await this.replayBackend.health();
      if (!h.ok && this.config.mode === "enforce") {
        throw new Error(`P9 replay backend unhealthy: ${h.reason ?? "unavailable"}`);
      }
    }
    this.started = true;
  }

  private async heartbeatAndSync(): Promise<void> {
    if (this.closed || !this.client || !this.config.coordinator) return;
    try {
      const hb = signHeartbeatRequest(
        {
          gatewayId: this.config.gateway_id,
          keyFingerprint: this.keyFingerprint,
          incarnationId: this.incarnationId,
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        this.privateKeyPem,
      );
      const hbResp = await this.client.call("membership.heartbeat", hb);
      if (!hbResp.ok) {
        this.coordinationUnavailable = true;
        return;
      }
      await this.syncFromCoordinator(Date.now());
    } catch {
      this.coordinationUnavailable = true;
    }
  }

  evaluateListTool(server: string, tool: string, now = Date.now()): P9Decision {
    if (this.config.mode === "off") {
      return { allow: true, rule: "p9.off", reason: "P9 disabled", wouldDeny: false };
    }
    const part = this.config.coordinator
      ? evaluatePartition(this.lastCoordinatorContactAt, now, this.config.coordinator.max_partition_grace_ms)
      : { partitioned: false };
    const pol = this.policyStore.evaluate({
      server,
      tool,
      now,
      partitioned: part.partitioned && this.config.coordinator !== undefined && this.config.coordinator.max_partition_grace_ms > 0,
      coordinationUnavailable: this.coordinationUnavailable,
    });
    if (!pol.allow) return { allow: false, rule: pol.rule, reason: pol.reason, wouldDeny: true };
    const intel = this.intelEngine.evaluate({ server, tool, gatewayId: this.config.gateway_id, now });
    if (!intel.allow) return { allow: false, rule: intel.rule, reason: intel.reason, wouldDeny: true };
    return { allow: true, rule: "p9.allow", reason: "ok", wouldDeny: false };
  }

  async evaluateCall(ctx: P9CallContext): Promise<P9Decision> {
    if (this.config.mode === "off") {
      return { allow: true, rule: "p9.off", reason: "P9 disabled", wouldDeny: false };
    }
    const now = ctx.now ?? Date.now();
    try {
      // Refresh policy & verified threat intel from coordinator on each call so remote updates/revocations apply immediately.
      if (this.client && this.config.coordinator) {
        try {
          await this.syncFromCoordinator(now);
        } catch (e) {
          this.coordinationUnavailable = true;
          const decision: P9Decision = {
            allow: false,
            rule: "p9.policy.coordination-unavailable",
            reason: e instanceof Error ? e.message : "coordinator unavailable",
            wouldDeny: true,
          };
          this.appendAudit(ctx.tool, "block", decision.rule, decision.reason);
          return decision;
        }
      }

      const part = this.config.coordinator
        ? evaluatePartition(this.lastCoordinatorContactAt, now, this.config.coordinator.max_partition_grace_ms)
        : { partitioned: false };
      if (part.partitioned) {
        const decision: P9Decision = {
          allow: false,
          rule: part.rule ?? "p9.coord.partitioned",
          reason: part.reason ?? "coordinator partitioned",
          wouldDeny: true,
        };
        this.appendAudit(ctx.tool, "block", decision.rule, decision.reason);
        return decision;
      }

      // 1. Distributed policy evaluation (monotonic restrict/deny only).
      const pol = this.policyStore.evaluate({
        server: ctx.server,
        tool: ctx.tool,
        args: ctx.args,
        identity: ctx.identity,
        trust: ctx.trust,
        now,
        coordinationUnavailable: this.coordinationUnavailable,
      });
      if (!pol.allow) {
        this.appendAudit(ctx.tool, "block", pol.rule, pol.reason);
        return { allow: false, rule: pol.rule, reason: pol.reason, wouldDeny: true };
      }

      // 2. Shared threat intelligence evaluation (verified indicators only, deny only).
      const intel = this.intelEngine.evaluate({
        server: ctx.server,
        tool: ctx.tool,
        identity: ctx.identity,
        gatewayId: this.config.gateway_id,
        hosts: extractHostsFromArgs(ctx.args),
        now,
      });
      if (!intel.allow) {
        this.appendAudit(ctx.tool, "block", intel.rule, intel.reason);
        return { allow: false, rule: intel.rule, reason: intel.reason, wouldDeny: true };
      }

      // 3. Atomic distributed replay protection (never falls back to P8 process-local state).
      if (this.replayBackend && ctx.replayKey) {
        const replayRes = await this.replayBackend.consume({
          replayKey: ctx.replayKey,
          expiresAt: ctx.replayExpiresAt ?? now + 300_000,
          gatewayId: this.config.gateway_id,
          operation: `${ctx.server}:${ctx.tool}`,
          now,
        });
        if (!replayRes.accepted) {
          this.appendAudit(ctx.tool, "block", replayRes.rule, replayRes.reason);
          return { allow: false, rule: replayRes.rule, reason: replayRes.reason, wouldDeny: true };
        }
      }

      this.appendAudit(ctx.tool, "allow", "p9.allow", "distributed checks passed");
      return { allow: true, rule: "p9.allow", reason: "P9 distributed checks passed", wouldDeny: false };
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      try {
        this.appendAudit(ctx.tool, "block", "p9.fail-closed", reason);
      } catch {
        // still fail closed
      }
      return { allow: false, rule: "p9.fail-closed", reason, wouldDeny: true };
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
    await this.replayBackend?.close().catch(() => {});
    this.client?.close();
  }
}
