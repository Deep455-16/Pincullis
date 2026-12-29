import { existsSync, mkdirSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { isValidAuditKey } from "./p9/types.js";
import { P10AlertEngine, type AlertProcessResult } from "./p10/alerts.js";
import { P10SecurityAuditStore } from "./p10/audit.js";
import {
  P10HealthServer,
  computeSecurityHealth,
  type HealthProbesInput,
  type HealthSnapshot,
} from "./p10/health.js";
import {
  buildSecurityEvent,
  type P10Config,
  type SecurityEvent,
  type SecurityEventInput,
} from "./p10/types.js";

export * from "./p10/types.js";
export * from "./p10/audit.js";
export * from "./p10/alerts.js";
export * from "./p10/health.js";
export * from "./p10/incident.js";

export class P10OperationsRuntime {
  readonly stateDir: string;
  readonly gatewayId: string;
  private readonly auditStore: P10SecurityAuditStore;
  private readonly alertEngine: P10AlertEngine;
  private readonly healthServer?: P10HealthServer;
  private readonly startedAt = Date.now();
  private healthProbeFn?: () => Omit<HealthProbesInput, "gatewayId" | "mode" | "startedAt">;
  private healthUrl?: string;
  private started = false;
  private closed = false;

  constructor(
    private readonly config: P10Config,
    manifestDir: string,
    gatewayId: string,
    env: NodeJS.ProcessEnv = process.env,
  ) {
    this.gatewayId = gatewayId;
    this.stateDir = isAbsolute(config.state_dir) ? config.state_dir : resolve(manifestDir, config.state_dir);
    if (!existsSync(this.stateDir)) {
      mkdirSync(this.stateDir, { recursive: true });
    }
    const auditKey = env[config.audit_key_env];
    if (!isValidAuditKey(auditKey)) {
      throw new Error(`P10 audit key env "${config.audit_key_env}" must be at least 32 characters`);
    }
    this.auditStore = new P10SecurityAuditStore({ stateDir: this.stateDir, auditKey });
    this.alertEngine = new P10AlertEngine({
      config: config.alerts,
      persistence: { stateDir: this.stateDir, hmacKey: auditKey },
    });

    if (config.health?.enabled) {
      const authToken = config.health.auth_token_env ? env[config.health.auth_token_env] : undefined;
      this.healthServer = new P10HealthServer({
        host: config.health.host,
        port: config.health.port,
        authToken,
        getHealth: () => this.getHealth(),
      });
    }
  }

  setHealthProbe(fn: () => Omit<HealthProbesInput, "gatewayId" | "mode" | "startedAt">): void {
    this.healthProbeFn = fn;
  }

  getAuditStore(): P10SecurityAuditStore {
    return this.auditStore;
  }

  getAlertEngine(): P10AlertEngine {
    return this.alertEngine;
  }

  getHealthUrl(): string | undefined {
    return this.healthUrl;
  }

  async start(): Promise<void> {
    if (this.config.mode === "off" || this.started) return;
    if (this.healthServer) {
      const info = await this.healthServer.start();
      this.healthUrl = info.url;
    }
    this.recordEvent({
      source: "p10",
      category: "lifecycle",
      severity: "info",
      outcome: "allow",
      rule: "p10.gateway.started",
      summary: "P10 security operations runtime started",
    });
    this.started = true;
  }

  recordEvent(input: Omit<SecurityEventInput, "gatewayId"> & { gatewayId?: string }): {
    event: SecurityEvent;
    alert: AlertProcessResult;
  } {
    const event = buildSecurityEvent({ ...input, gatewayId: input.gatewayId ?? this.gatewayId });
    const appended = this.auditStore.append(event);
    if (!appended.ok && !appended.duplicate) {
      throw new Error(`P10 audit append failed (${appended.rule}): ${appended.reason}`);
    }
    const alert = this.alertEngine.process(event, event.timestamp);
    return { event, alert };
  }

  appendOperational(
    level: "debug" | "info" | "warn" | "error",
    component: string,
    message: string,
    meta?: Record<string, unknown>,
  ): void {
    this.auditStore.appendOperational(level, component, message, meta);
  }

  getHealth(overrides?: Omit<HealthProbesInput, "gatewayId" | "mode" | "startedAt">): HealthSnapshot {
    const auditCheck = this.auditStore.verify();
    const probes = overrides ?? this.healthProbeFn?.() ?? {};
    const openCritical = this.alertEngine.listAlerts({ status: "open", minSeverity: "critical" }).length;
    const openHigh = this.alertEngine.listAlerts({ status: "open", minSeverity: "high" }).length;
    return computeSecurityHealth({
      gatewayId: this.gatewayId,
      mode: this.config.mode,
      startedAt: this.startedAt,
      ...probes,
      audit: auditCheck.ok
        ? probes.audit ?? { status: "healthy" }
        : { status: "unhealthy", reason: auditCheck.problem ?? "audit verification failed" },
      alerts:
        openCritical > 0
          ? { status: "degraded", reason: `${openCritical} open critical alert(s)` }
          : openHigh > 0
            ? { status: "degraded", reason: `${openHigh} open high alert(s)` }
            : { status: "healthy" },
    });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.healthServer?.close().catch(() => {});
  }
}
