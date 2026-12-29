import { timingSafeEqual } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { isLoopbackHost, isValidAuditKey } from "../p9/types.js";
import { P10_HEALTH_SCHEMA_VERSION, sanitizeLogString } from "./types.js";

export type SubsystemStatus = "healthy" | "degraded" | "unhealthy" | "disabled";

export interface SubsystemHealth {
  status: SubsystemStatus;
  reason?: string;
}

export interface HealthSnapshot {
  schemaVersion: typeof P10_HEALTH_SCHEMA_VERSION;
  timestamp: number;
  status: "healthy" | "degraded" | "unhealthy";
  ready: boolean;
  gateway: {
    gatewayId: string;
    mode: string;
    uptimeMs: number;
    memoryRssMb: number;
  };
  subsystems: {
    coordinator: SubsystemHealth;
    policy: SubsystemHealth;
    replay: SubsystemHealth;
    membership: SubsystemHealth;
    audit: SubsystemHealth;
    alerts: SubsystemHealth;
  };
}

export interface HealthProbesInput {
  gatewayId: string;
  mode: string;
  startedAt: number;
  now?: number;
  coordinator?: SubsystemHealth;
  policy?: SubsystemHealth;
  replay?: SubsystemHealth;
  membership?: SubsystemHealth;
  audit?: SubsystemHealth;
  alerts?: SubsystemHealth;
}

function scrubSubsystem(input: SubsystemHealth | undefined, fallback: SubsystemHealth): SubsystemHealth {
  const s = input ?? fallback;
  return {
    status: s.status,
    ...(s.reason ? { reason: sanitizeLogString(s.reason, 200) } : {}),
  };
}

/**
 * Computes a secret-free security health & readiness snapshot.
 * Never exposes keys, tokens, PEM blocks, raw config, or sensitive security state.
 */
export function computeSecurityHealth(input: HealthProbesInput): HealthSnapshot {
  const now = input.now ?? Date.now();
  const subsystems = {
    coordinator: scrubSubsystem(input.coordinator, { status: "disabled", reason: "not configured" }),
    policy: scrubSubsystem(input.policy, { status: "healthy" }),
    replay: scrubSubsystem(input.replay, { status: "disabled", reason: "not configured" }),
    membership: scrubSubsystem(input.membership, { status: "disabled", reason: "not configured" }),
    audit: scrubSubsystem(input.audit, { status: "healthy" }),
    alerts: scrubSubsystem(input.alerts, { status: "healthy" }),
  };

  const values = Object.values(subsystems).map((s) => s.status);
  const anyUnhealthy = values.includes("unhealthy");
  const anyDegraded = values.includes("degraded");
  const status: HealthSnapshot["status"] = anyUnhealthy ? "unhealthy" : anyDegraded ? "degraded" : "healthy";
  const ready =
    subsystems.coordinator.status !== "unhealthy" &&
    subsystems.policy.status !== "unhealthy" &&
    subsystems.replay.status !== "unhealthy" &&
    subsystems.audit.status !== "unhealthy";

  const rssMb = Math.round((process.memoryUsage().rss / (1024 * 1024)) * 10) / 10;

  return {
    schemaVersion: P10_HEALTH_SCHEMA_VERSION,
    timestamp: now,
    status,
    ready,
    gateway: {
      gatewayId: sanitizeLogString(input.gatewayId, 64),
      mode: sanitizeLogString(input.mode, 32),
      uptimeMs: Math.max(0, now - input.startedAt),
      memoryRssMb: rssMb,
    },
    subsystems,
  };
}

export interface P10HealthServerOptions {
  host: string;
  port: number;
  authToken?: string;
  getHealth: () => HealthSnapshot | Promise<HealthSnapshot>;
}

function safeBearerMatch(header: string | undefined, expectedToken: string): boolean {
  if (!header || !header.startsWith("Bearer ")) return false;
  const supplied = header.slice(7);
  const a = Buffer.from(supplied, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Lightweight, secret-free HTTP health & readiness endpoint (/healthz, /readyz).
 * Non-loopback binds require a Bearer auth token (>= 32 chars).
 */
export class P10HealthServer {
  private readonly server: http.Server;
  private readonly authToken?: string;
  private closed = false;

  constructor(private readonly options: P10HealthServerOptions) {
    if (!isLoopbackHost(options.host) && !isValidAuditKey(options.authToken)) {
      throw new Error(
        `Refusing to bind P10 health server on non-loopback host "${options.host}" without an authToken (>= 32 chars)`,
      );
    }
    if (options.authToken !== undefined && !isValidAuditKey(options.authToken)) {
      throw new Error("P10 health server authToken must be at least 32 characters");
    }
    this.authToken = options.authToken;

    this.server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
    this.server.requestTimeout = 5_000;
    this.server.headersTimeout = 5_000;
    this.server.keepAliveTimeout = 2_000;
  }

  private sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
    if (res.writableEnded || res.destroyed) return;
    const raw = JSON.stringify(body);
    res.writeHead(statusCode, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(raw, "utf8"),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(raw);
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (req.method !== "GET") {
      this.sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    if (this.authToken) {
      const authHeader = typeof req.headers.authorization === "string" ? req.headers.authorization : undefined;
      if (!safeBearerMatch(authHeader, this.authToken)) {
        this.sendJson(res, 401, { error: "unauthorized" });
        return;
      }
    }
    const path = (req.url ?? "").split("?")[0];
    if (path !== "/healthz" && path !== "/readyz") {
      this.sendJson(res, 404, { error: "not found" });
      return;
    }
    try {
      const snap = await this.options.getHealth();
      if (path === "/readyz") {
        this.sendJson(res, snap.ready ? 200 : 503, {
          schemaVersion: snap.schemaVersion,
          timestamp: snap.timestamp,
          ready: snap.ready,
          status: snap.status,
          gateway: { gatewayId: snap.gateway.gatewayId, mode: snap.gateway.mode },
        });
        return;
      }
      this.sendJson(res, snap.status === "unhealthy" ? 503 : 200, snap);
    } catch {
      this.sendJson(res, 503, { status: "unhealthy", ready: false, error: "health probe error" });
    }
  }

  async start(): Promise<{ host: string; port: number; url: string }> {
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        this.server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        this.server.off("error", onError);
        resolve();
      };
      this.server.once("error", onError);
      this.server.once("listening", onListening);
      this.server.listen(this.options.port, this.options.host);
    });
    const addr = this.server.address() as AddressInfo;
    const h = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
    return { host: addr.address, port: addr.port, url: `http://${h}:${addr.port}` };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
  }
}
