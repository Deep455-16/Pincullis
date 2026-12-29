import { z } from "zod";
import { isLoopbackHost, redactSecrets } from "../p9/types.js";
import type { DesktopSecurityEvent } from "./types.js";
import { DesktopBackendError } from "./types.js";

export const siemConfigSchema = z.strictObject({
  enabled: z.boolean().default(false),
  format: z.enum(["webhook", "otlp-http"]).default("webhook"),
  endpoint: z.string().url().optional(),
  authEnvVar: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/).optional(),
  maxQueueSize: z.number().int().min(1).max(10_000).default(1_000),
  maxRetries: z.number().int().min(0).max(5).default(2),
  timeoutMs: z.number().int().min(200).max(30_000).default(5_000),
});

export type SiemConfig = z.infer<typeof siemConfigSchema>;

export interface SiemStatusSnapshot {
  enabled: boolean;
  format: SiemConfig["format"];
  endpointConfigured: boolean;
  queueDepth: number;
  deliveredCount: number;
  failedCount: number;
  droppedCount: number;
  lastDeliveryStatus: "never" | "delivered" | "failed" | "disabled";
  lastDeliveryAt?: string;
  lastError?: string;
}

function validateSiemEndpoint(rawUrl: string): URL {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new DesktopBackendError("SIEM_INVALID_SCHEME", "siem.invalid-scheme", "SIEM endpoint must use https:// (or http:// on loopback only)");
  }
  if (u.protocol === "http:" && !isLoopbackHost(u.hostname)) {
    throw new DesktopBackendError("SIEM_INSECURE_HTTP", "siem.insecure-http", `refusing insecure http:// SIEM endpoint on non-loopback host "${u.hostname}"`);
  }
  if (u.username || u.password) {
    throw new DesktopBackendError("SIEM_EMBEDDED_CREDS", "siem.credentials-in-url", "URL-embedded credentials are forbidden for SIEM export");
  }
  return u;
}

function sanitizeEventForExport(ev: DesktopSecurityEvent): DesktopSecurityEvent {
  return {
    ...ev,
    server: redactSecrets(ev.server),
    tool: ev.tool ? redactSecrets(ev.tool) : undefined,
    rule: redactSecrets(ev.rule),
    reason: redactSecrets(ev.reason),
  };
}

function toOtlpPayload(events: DesktopSecurityEvent[]): Record<string, unknown> {
  return {
    resourceLogs: [
      {
        resource: { attributes: [{ key: "service.name", value: { stringValue: "pincullis" } }] },
        scopeLogs: [
          {
            scope: { name: "pincullis.security" },
            logRecords: events.map((ev) => ({
              timeUnixNano: String((ev.timestampMs || Date.now()) * 1_000_000),
              severityText: ev.severity.toUpperCase(),
              body: { stringValue: ev.reason },
              attributes: [
                { key: "pincullis.event_id", value: { stringValue: ev.eventId } },
                { key: "pincullis.server", value: { stringValue: ev.server } },
                { key: "pincullis.decision", value: { stringValue: ev.decision } },
                { key: "pincullis.rule", value: { stringValue: ev.rule } },
              ],
            })),
          },
        ],
      },
    ],
  };
}

/**
 * Opt-in SIEM exporter (`webhook` JSON and `otlp-http` OTLP/JSON).
 * - Disabled by default (no undisclosed external transmission).
 * - Redacts secrets before transmission.
 * - Tracks queue backpressure, retries, and confirmed HTTP 2xx deliveries only.
 */
export class SiemExporter {
  private config: SiemConfig = { enabled: false, format: "webhook", maxQueueSize: 1_000, maxRetries: 2, timeoutMs: 5_000 };
  private queue: DesktopSecurityEvent[] = [];
  private deliveredCount = 0;
  private failedCount = 0;
  private droppedCount = 0;
  private lastDeliveryStatus: SiemStatusSnapshot["lastDeliveryStatus"] = "disabled";
  private lastDeliveryAt?: string;
  private lastError?: string;

  configure(rawConfig: unknown): SiemStatusSnapshot {
    const parsed = siemConfigSchema.safeParse(rawConfig);
    if (!parsed.success) {
      throw new DesktopBackendError(
        "SIEM_CONFIG_INVALID",
        "siem.invalid-config",
        parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
      );
    }
    const cfg = parsed.data;
    if (cfg.enabled) {
      if (!cfg.endpoint) {
        throw new DesktopBackendError("SIEM_ENDPOINT_REQUIRED", "siem.missing-endpoint", "enabled SIEM exporter requires an endpoint URL");
      }
      validateSiemEndpoint(cfg.endpoint);
    }
    this.config = cfg;
    this.lastDeliveryStatus = cfg.enabled ? "never" : "disabled";
    this.lastError = undefined;
    return this.getStatus();
  }

  enqueue(event: DesktopSecurityEvent): void {
    if (!this.config.enabled) return;
    if (this.queue.length >= this.config.maxQueueSize) {
      this.droppedCount++;
      this.lastError = `SIEM queue full (${this.config.maxQueueSize}); oldest/new event dropped (backpressure)`;
      return;
    }
    this.queue.push(sanitizeEventForExport(event));
  }

  async flush(): Promise<SiemStatusSnapshot> {
    if (!this.config.enabled || !this.config.endpoint) {
      return this.getStatus();
    }
    if (this.queue.length === 0) return this.getStatus();

    const batch = this.queue.splice(0, this.queue.length);
    const payload =
      this.config.format === "otlp-http"
        ? toOtlpPayload(batch)
        : { source: "pincullis", exportedAt: new Date().toISOString(), events: batch };

    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.config.authEnvVar && process.env[this.config.authEnvVar]) {
      headers.Authorization = `Bearer ${process.env[this.config.authEnvVar]}`;
    }

    let ok = false;
    let lastErr = "";
    for (let attempt = 0; attempt <= this.config.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);
      try {
        const res = await fetch(this.config.endpoint, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
        if (res.ok) {
          ok = true;
          break;
        }
        lastErr = `HTTP ${res.status}`;
      } catch (e) {
        lastErr = e instanceof Error ? e.message : String(e);
      } finally {
        clearTimeout(timer);
      }
    }

    if (ok) {
      this.deliveredCount += batch.length;
      this.lastDeliveryStatus = "delivered";
      this.lastDeliveryAt = new Date().toISOString();
      this.lastError = undefined;
    } else {
      // Requeue up to maxQueueSize so events are not silently lost.
      for (const ev of batch) {
        if (this.queue.length < this.config.maxQueueSize) this.queue.push(ev);
        else this.droppedCount++;
      }
      this.failedCount += batch.length;
      this.lastDeliveryStatus = "failed";
      this.lastError = `SIEM delivery failed after ${this.config.maxRetries + 1} attempt(s): ${lastErr}`;
    }
    return this.getStatus();
  }

  getStatus(): SiemStatusSnapshot {
    return {
      enabled: this.config.enabled,
      format: this.config.format,
      endpointConfigured: Boolean(this.config.endpoint),
      queueDepth: this.queue.length,
      deliveredCount: this.deliveredCount,
      failedCount: this.failedCount,
      droppedCount: this.droppedCount,
      lastDeliveryStatus: this.lastDeliveryStatus,
      lastDeliveryAt: this.lastDeliveryAt,
      lastError: this.lastError,
    };
  }
}
