import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { applyOwnerOnlyPermissions } from "../platform.js";
import {
  CoordinationRegistry,
  MembershipAuditLog,
  defaultMembershipAuditPath,
} from "./coordination.js";
import { ThreatIntelEngine } from "./intel.js";
import { DistributedPolicyStore } from "./policy.js";
import { P9TransportServer, type P9OperationSpec } from "./protocol.js";
import { SharedFsReplayBackend } from "./replay.js";
import {
  P9_DEFAULT_LEASE_TTL_MS,
  fingerprintPublicKey,
  type P9IntelConfig,
  type P9PolicyConfig,
  type P9TlsConfig,
  type P9TrustedPeer,
} from "./types.js";

const replayConsumePayloadSchema = z.strictObject({
  replayKeyHash: z.string().regex(/^[0-9a-f]{64}$/),
  expiresAt: z.number().int().positive(),
  gatewayId: z.string().min(1),
  operation: z.string().min(1).max(256),
});

export interface CoordinatorSecurityEvent {
  source: "coordinator" | "p9";
  category: "policy" | "auth" | "revocation" | "replay" | "suspicious" | "coordinator" | "audit" | "incident" | "lifecycle";
  severity: "info" | "low" | "medium" | "high" | "critical";
  outcome: "allow" | "deny" | "error" | "observed" | "quarantine" | "revoke" | "recover";
  rule: string;
  summary: string;
  actorId?: string;
  targetId?: string;
}

export interface P9CoordinatorServerOptions {
  gatewayId: string;
  privateKeyPem: string;
  publicKeyPem: string;
  auditKey: string;
  replayHmacKey: string;
  stateDir: string;
  trustedAuthorities?: P9TrustedPeer[];
  leaseTtlMs?: number;
  policyConfig?: Partial<P9PolicyConfig>;
  intelConfig?: Partial<P9IntelConfig>;
  tls?: P9TlsConfig;
  trustedTlsTerminator?: boolean;
  maxEntries?: number;
  nowFn?: () => number;
  onSecurityEvent?: (event: CoordinatorSecurityEvent) => void;
}

export class P9CoordinatorServer {
  readonly registry: CoordinationRegistry;
  readonly policyStore: DistributedPolicyStore;
  readonly intelEngine: ThreatIntelEngine;
  readonly replayBackend: SharedFsReplayBackend;
  readonly auditLog: MembershipAuditLog;
  readonly server: P9TransportServer;
  private url?: string;
  private port?: number;

  constructor(options: P9CoordinatorServerOptions) {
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
    const nowFn = options.nowFn ?? (() => Date.now());
    const coordFp = fingerprintPublicKey(options.publicKeyPem);
    const selfAnchor: P9TrustedPeer = {
      gateway_id: options.gatewayId,
      public_key_pem: options.publicKeyPem,
      roles: ["coordinator", "authority"],
    };
    const authorities = [
      selfAnchor,
      ...(options.trustedAuthorities ?? []).filter((a) => a.gateway_id !== options.gatewayId),
    ];

    this.auditLog = new MembershipAuditLog(defaultMembershipAuditPath(options.stateDir), options.auditKey);
    const auditCheck = this.auditLog.verify();
    if (!auditCheck.ok) {
      throw new Error(`P9 coordinator membership audit log failed verification: ${auditCheck.problem}`);
    }

    this.registry = new CoordinationRegistry({
      trustedAuthorities: authorities,
      leaseTtlMs: options.leaseTtlMs ?? P9_DEFAULT_LEASE_TTL_MS,
      auditLog: this.auditLog,
      persistence: { stateDir: join(options.stateDir, "membership"), hmacKey: options.auditKey },
      now: nowFn(),
    });
    this.policyStore = new DistributedPolicyStore({
      stateDir: join(options.stateDir, "policy"),
      hmacKey: options.auditKey,
      config: options.policyConfig,
    });
    this.intelEngine = new ThreatIntelEngine(options.intelConfig, {
      stateDir: join(options.stateDir, "intel"),
      hmacKey: options.auditKey,
    });
    this.intelEngine.rehydrate(this.registry, nowFn());
    this.replayBackend = new SharedFsReplayBackend({
      stateDir: join(options.stateDir, "replay"),
      hmacKey: options.replayHmacKey,
      maxEntries: options.maxEntries,
    });

    // When a peer is revoked, immediately invalidate all its threat observations.
    this.registry.onRevoke((revokedId, now) => {
      this.intelEngine.onPeerRevoked(revokedId, now, this.registry);
    });

    const emit = (ev: CoordinatorSecurityEvent) => {
      try {
        options.onSecurityEvent?.(ev);
      } catch {
        // observability hook must never interfere with P9 enforcement decisions
      }
    };

    const operations: Record<string, P9OperationSpec> = {
      ping: {
        requireAuthorized: true,
        handler: (_payload, ctx) => ({
          ok: true,
          rule: "p9.coord.pong",
          payload: { coordinatorId: options.gatewayId, keyFingerprint: coordFp, now: ctx.now },
        }),
      },
      "membership.register": {
        allowUnregistered: true,
        handler: (payload, ctx) => {
          const res = this.registry.register(payload, ctx.now);
          if (!res.ok) {
            emit({
              source: "coordinator",
              category: res.rule === "p9.coord.revoked" ? "revocation" : "auth",
              severity: res.rule === "p9.coord.identity-conflict" || res.rule === "p9.coord.revoked" ? "critical" : "medium",
              outcome: "deny",
              rule: res.rule,
              summary: res.reason,
              actorId: ctx.senderId,
            });
          }
          return {
            ok: res.ok,
            statusCode: res.ok ? 200 : res.rule === "p9.coord.identity-conflict" ? 409 : 403,
            rule: res.rule,
            error: res.ok ? undefined : res.reason,
            payload: res.data,
          };
        },
      },
      "membership.heartbeat": {
        handler: (payload, ctx) => {
          const res = this.registry.heartbeat(payload, ctx.now);
          if (!res.ok) {
            emit({
              source: "coordinator",
              category: res.rule === "p9.coord.revoked" ? "revocation" : "auth",
              severity: res.rule === "p9.coord.revoked" ? "critical" : "medium",
              outcome: "deny",
              rule: res.rule,
              summary: res.reason,
              actorId: ctx.senderId,
            });
          }
          return {
            ok: res.ok,
            statusCode: res.ok ? 200 : 401,
            rule: res.rule,
            error: res.ok ? undefined : res.reason,
            payload: res.data,
          };
        },
      },
      "membership.action": {
        requireAuthorized: true,
        requiredRoles: ["authority", "coordinator"],
        handler: (payload, ctx) => {
          const res = this.registry.applyMembershipAction(payload, ctx.now);
          const action = (payload as { action?: string; targetGatewayId?: string } | null)?.action;
          const targetId = (payload as { targetGatewayId?: string } | null)?.targetGatewayId;
          if (!res.ok || action === "revoke") {
            emit({
              source: "coordinator",
              category: action === "revoke" ? "revocation" : "coordinator",
              severity: action === "revoke" ? "critical" : "high",
              outcome: res.ok ? "revoke" : "deny",
              rule: res.rule,
              summary: res.ok ? `Gateway "${targetId ?? "unknown"}" revoked` : res.reason,
              actorId: ctx.senderId,
              targetId,
            });
          }
          return {
            ok: res.ok,
            statusCode: res.ok ? 200 : 403,
            rule: res.rule,
            error: res.ok ? undefined : res.reason,
            payload: res.data,
          };
        },
      },
      "membership.list": {
        requireAuthorized: true,
        handler: (_payload, ctx) => ({
          ok: true,
          rule: "p9.coord.members",
          payload: { members: this.registry.listStatuses(ctx.now) },
        }),
      },
      "policy.publish": {
        requireAuthorized: true,
        requiredRoles: ["policy_publisher", "authority"],
        handler: (payload, ctx) => {
          const res = this.policyStore.applyBundle(payload, this.registry, ctx.now);
          if (!res.ok) {
            emit({
              source: "coordinator",
              category: "policy",
              severity: "critical",
              outcome: "deny",
              rule: res.rule,
              summary: res.reason,
              actorId: ctx.senderId,
            });
          }
          return {
            ok: res.ok,
            statusCode: res.ok ? 200 : 409,
            rule: res.rule,
            error: res.ok ? undefined : res.reason,
            payload: { version: res.version, policyHash: res.policyHash, idempotent: res.idempotent },
          };
        },
      },
      "policy.fetch": {
        requireAuthorized: true,
        handler: () => ({
          ok: true,
          rule: "p9.policy.snapshot",
          payload: {
            bundle: this.policyStore.getActivePolicy(),
            watermark: this.policyStore.getWatermark(),
          },
        }),
      },
      "intel.publish": {
        requireAuthorized: true,
        requiredRoles: ["intel_reporter", "authority", "gateway"],
        handler: (payload, ctx) => {
          const res = this.intelEngine.ingestObservation(payload, this.registry, ctx.now);
          if (!res.accepted) {
            emit({
              source: "coordinator",
              category: "suspicious",
              severity: res.rule === "p9.intel.secret-leak-blocked" ? "high" : "medium",
              outcome: "deny",
              rule: res.rule,
              summary: res.reason,
              actorId: ctx.senderId,
            });
          }
          return {
            ok: res.accepted,
            statusCode: res.accepted ? 200 : 400,
            rule: res.rule,
            error: res.accepted ? undefined : res.reason,
            payload: { status: res.status, indicatorId: res.indicatorId },
          };
        },
      },
      "intel.revoke": {
        requireAuthorized: true,
        handler: (payload, ctx) => {
          const res = this.intelEngine.revoke(payload, this.registry, ctx.now);
          return {
            ok: res.ok,
            statusCode: res.ok ? 200 : 403,
            rule: res.rule,
            error: res.ok ? undefined : res.reason,
          };
        },
      },
      "intel.fetch": {
        requireAuthorized: true,
        handler: (_payload, ctx) => ({
          ok: true,
          rule: "p9.intel.snapshot",
          payload: { indicators: this.intelEngine.listVerifiedIndicators(ctx.now) },
        }),
      },
      "replay.consume": {
        requireAuthorized: true,
        requireReachable: true,
        handler: async (payload, ctx) => {
          const parsed = replayConsumePayloadSchema.safeParse(payload);
          if (!parsed.success) {
            return { ok: false, statusCode: 400, rule: "p9.replay.malformed", error: "invalid replay.consume payload" };
          }
          if (parsed.data.gatewayId !== ctx.senderId) {
            emit({
              source: "coordinator",
              category: "auth",
              severity: "critical",
              outcome: "deny",
              rule: "p9.coord.identity-conflict",
              summary: "replay.consume gatewayId does not match authenticated sender",
              actorId: ctx.senderId,
              targetId: parsed.data.gatewayId,
            });
            return {
              ok: false,
              statusCode: 403,
              rule: "p9.coord.identity-conflict",
              error: "replay.consume gatewayId does not match authenticated sender",
            };
          }
          const res = await this.replayBackend.consume({
            replayKey: parsed.data.replayKeyHash,
            expiresAt: parsed.data.expiresAt,
            gatewayId: ctx.senderId,
            operation: parsed.data.operation,
            now: ctx.now,
          });
          if (!res.accepted) {
            emit({
              source: "coordinator",
              category: "replay",
              severity: res.rule === "p9.replay.rollback" || res.rule === "p9.replay.state-corrupt" ? "critical" : "high",
              outcome: "deny",
              rule: res.rule,
              summary: res.reason,
              actorId: ctx.senderId,
            });
          }
          return {
            ok: res.accepted,
            statusCode: res.accepted ? 200 : res.duplicate ? 409 : 503,
            rule: res.rule,
            error: res.accepted ? undefined : res.reason,
            payload: {
              accepted: res.accepted,
              duplicate: res.duplicate,
              epoch: res.epoch,
              sequence: res.sequence,
            },
          };
        },
      },
      "replay.health": {
        requireAuthorized: true,
        handler: async () => {
          const h = await this.replayBackend.health();
          return {
            ok: h.ok,
            statusCode: h.ok ? 200 : 503,
            rule: h.ok ? "p9.replay.healthy" : "p9.replay.unhealthy",
            payload: h,
          };
        },
      },
    };

    this.server = new P9TransportServer({
      responderId: options.gatewayId,
      privateKeyPem: options.privateKeyPem,
      publicKeyPem: options.publicKeyPem,
      registry: this.registry,
      operations,
      tls: options.tls,
      trustedTlsTerminator: options.trustedTlsTerminator,
      nowFn,
    });
  }

  async start(port = 0, host = "127.0.0.1"): Promise<{ host: string; port: number; url: string }> {
    const info = await this.server.listen(port, host);
    this.url = info.url;
    this.port = info.port;
    return info;
  }

  getUrl(): string | undefined {
    return this.url;
  }

  getPort(): number | undefined {
    return this.port;
  }

  async close(): Promise<void> {
    await this.server.close();
    await this.replayBackend.close();
  }
}
