import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { safeJsonParse } from "../p9/types.js";
import { applyOwnerOnlyPermissions, createProcessObserver, detectCapabilities } from "../platform.js";
import { PINCULLIS_VERSION } from "../protect.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import type { GatewayProcessRecord, GatewayStatusSnapshot } from "./types.js";

export function isNodeVersionCompatible(version: string = process.versions.node): boolean {
  const major = Number(version.split(".")[0]);
  return Number.isInteger(major) && major >= 20;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

export interface GatewaySupervisorOptions {
  stateDir: string;
  maxRestarts?: number;
  pollIntervalMs?: number;
}

/**
 * Supervises gateway metadata, stale-process detection, bounded restart tracking,
 * and health status. Never creates an unprotected direct-upstream fallback.
 */
export class GatewaySupervisor {
  readonly stateFile: string;
  private readonly maxRestarts: number;
  private readonly pollIntervalMs: number;
  private processes = new Map<string, GatewayProcessRecord>();
  private timer?: NodeJS.Timeout;
  private monitorActive = false;

  constructor(options: GatewaySupervisorOptions) {
    this.stateFile = join(resolve(options.stateDir), "gateway.state.json");
    this.maxRestarts = options.maxRestarts ?? 3;
    this.pollIntervalMs = options.pollIntervalMs ?? 5_000;
    this.load();
  }

  private ensureDir(): void {
    const dir = dirname(this.stateFile);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
      applyOwnerOnlyPermissions(dir, 0o700, true);
    }
  }

  private load(): void {
    if (!existsSync(this.stateFile)) return;
    try {
      const raw = safeReadFileNoFollow(this.stateFile, { rejectHardlinks: true, allowDarwinSystemRoots: true });
      const parsed = safeJsonParse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed as GatewayProcessRecord[]) {
          if (item && typeof item.id === "string") {
            this.processes.set(item.id, item);
          }
        }
      }
      this.reconcileStaleProcesses();
    } catch {
      this.processes.clear();
    }
  }

  private persist(): void {
    this.ensureDir();
    safeAtomicWriteNoFollow(
      this.stateFile,
      JSON.stringify([...this.processes.values()], null, 2) + "\n",
      0o600,
      { rejectHardlinks: true, allowDarwinSystemRoots: true },
    );
  }

  registerProcess(record: Omit<GatewayProcessRecord, "restartCount"> & { restartCount?: number }): GatewayProcessRecord {
    const full: GatewayProcessRecord = {
      ...record,
      restartCount: record.restartCount ?? 0,
      lastHeartbeatAt: record.lastHeartbeatAt ?? new Date().toISOString(),
    };
    this.processes.set(full.id, full);
    this.persist();
    return full;
  }

  recordExit(id: string, exitCode: number | null, error?: string): GatewayProcessRecord | undefined {
    const existing = this.processes.get(id);
    if (!existing) return undefined;
    const crashed = exitCode !== 0 && exitCode !== null;
    const updated: GatewayProcessRecord = {
      ...existing,
      status: crashed ? "crashed" : "stopped",
      lastExitCode: exitCode,
      lastHeartbeatAt: new Date().toISOString(),
      error: error ?? (crashed ? `gateway exited unexpectedly (code ${exitCode}); fail-closed (no direct upstream fallback)` : undefined),
    };
    this.processes.set(id, updated);
    this.persist();
    return updated;
  }

  canRestart(id: string): boolean {
    const existing = this.processes.get(id);
    if (!existing) return false;
    return existing.restartCount < this.maxRestarts;
  }

  recordRestart(id: string, newPid: number): GatewayProcessRecord | undefined {
    const existing = this.processes.get(id);
    if (!existing) return undefined;
    if (existing.restartCount >= this.maxRestarts) return undefined;
    const updated: GatewayProcessRecord = {
      ...existing,
      pid: newPid,
      status: "running",
      restartCount: existing.restartCount + 1,
      startedAt: new Date().toISOString(),
      lastHeartbeatAt: new Date().toISOString(),
      error: undefined,
    };
    this.processes.set(id, updated);
    this.persist();
    return updated;
  }

  reconcileStaleProcesses(): number {
    let staleCount = 0;
    let changed = false;
    let livePids: Set<number> | undefined;
    try {
      const obs = createProcessObserver();
      livePids = new Set(obs.snapshot().map((p) => p.pid));
    } catch {
      // Fallback to signal-0 probe when ps/CIM is unavailable in restricted environments.
    }

    for (const [id, rec] of this.processes.entries()) {
      if (rec.status === "running" && rec.pid !== undefined) {
        const alive = livePids ? livePids.has(rec.pid) : isPidAlive(rec.pid);
        if (!alive) {
          this.processes.set(id, {
            ...rec,
            status: "stale",
            error: `process pid ${rec.pid} is no longer running (stale state detected)`,
          });
          staleCount++;
          changed = true;
        }
      } else if (rec.status === "stale") {
        staleCount++;
      }
    }
    if (changed) this.persist();
    return staleCount;
  }

  startMonitor(): void {
    if (this.monitorActive) return;
    this.monitorActive = true;
    this.timer = setInterval(() => {
      this.reconcileStaleProcesses();
    }, this.pollIntervalMs);
    this.timer.unref?.();
  }

  stopMonitor(): void {
    this.monitorActive = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  async shutdown(): Promise<void> {
    this.stopMonitor();
    this.reconcileStaleProcesses();
  }

  getStatus(): GatewayStatusSnapshot {
    const staleProcessCount = this.reconcileStaleProcesses();
    const caps = detectCapabilities();
    const nodeCompatible = isNodeVersionCompatible();
    const processes = [...this.processes.values()];
    const crashedCount = processes.filter((p) => p.status === "crashed").length;
    const warnings: string[] = [];

    if (!nodeCompatible) {
      warnings.push(`Node.js ${process.versions.node} is unsupported; Pincullis requires Node.js >= 20.`);
    }
    if (!caps.osSandbox.available) {
      warnings.push(`OS-level process sandbox unavailable (${caps.osSandbox.backend}): ${caps.osSandbox.reason}`);
    }
    if (!caps.processObserver.available) {
      warnings.push(`Process observer unavailable (${caps.processObserver.id}): ${caps.processObserver.reason}`);
    }
    if (staleProcessCount > 0) {
      warnings.push(`${staleProcessCount} stale gateway process record(s) detected.`);
    }
    if (crashedCount > 0) {
      warnings.push(`${crashedCount} gateway process(es) crashed; direct upstream fallback is disabled.`);
    }

    return {
      healthy: nodeCompatible && crashedCount === 0,
      monitorActive: this.monitorActive,
      engineVersion: PINCULLIS_VERSION,
      nodeVersion: process.versions.node,
      nodeCompatible,
      platform: process.platform,
      arch: process.arch,
      osSandboxAvailable: caps.osSandbox.available,
      osSandboxBackend: caps.osSandbox.backend,
      osSandboxReason: caps.osSandbox.reason,
      processObserverAvailable: caps.processObserver.available,
      processObserverId: caps.processObserver.id,
      processes,
      staleProcessCount,
      warnings,
      checkedAt: new Date().toISOString(),
    };
  }
}
