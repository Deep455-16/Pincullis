import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow } from "../safefs.js";
import { withP9FileLock } from "./coordination.js";
import type { P9TransportClient } from "./protocol.js";
import {
  canonicalJson,
  hmacSha256Hex,
  isValidAuditKey,
  safeEqualHex,
  safeJsonParse,
  sha256Hex,
} from "./types.js";

export interface ReplayConsumeRequest {
  replayKey: string;
  expiresAt: number;
  gatewayId: string;
  operation: string;
  now?: number;
}

export interface ReplayConsumeResult {
  accepted: boolean;
  duplicate?: boolean;
  rule: string;
  reason: string;
  epoch: number;
  sequence: number;
}

export interface ReplayHealthResult {
  ok: boolean;
  epoch: number;
  sequence: number;
  reason?: string;
}

export interface DistributedReplayBackend {
  readonly name: string;
  readonly consistency: "linearizable-shared-fs" | "linearizable-coordinator-rpc";
  consume(req: ReplayConsumeRequest): Promise<ReplayConsumeResult>;
  health(now?: number): Promise<ReplayHealthResult>;
  close(): Promise<void>;
}

interface ReplayEntryRecord {
  expiresAt: number;
  gatewayId: string;
  consumedAt: number;
}

interface ReplayStatePayload {
  epoch: number;
  sequence: number;
  entries: Record<string, ReplayEntryRecord>;
}

interface ReplayCheckpointPayload {
  epoch: number;
  sequence: number;
  stateHash: string;
  mac: string;
}

function isBehind(a: { epoch: number; sequence: number }, b: { epoch: number; sequence: number }): boolean {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch;
  return a.sequence < b.sequence;
}

export class SharedFsReplayBackend implements DistributedReplayBackend {
  readonly name = "shared-fs";
  readonly consistency = "linearizable-shared-fs" as const;

  private readonly stateFile: string;
  private readonly checkpointFile: string;
  private readonly lockFile: string;
  private readonly hmacKey: string;
  private readonly maxEntries: number;
  private readonly lockTimeoutMs: number;
  private highWater = { epoch: 1, sequence: 0 };

  constructor(options: {
    stateDir: string;
    hmacKey: string;
    maxEntries?: number;
    lockTimeoutMs?: number;
  }) {
    if (!isValidAuditKey(options.hmacKey)) {
      throw new Error("P9 shared-fs replay HMAC key must be at least 32 characters");
    }
    this.hmacKey = options.hmacKey;
    this.maxEntries = options.maxEntries ?? 100_000;
    this.lockTimeoutMs = options.lockTimeoutMs ?? 5_000;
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
    this.stateFile = join(options.stateDir, "replay.state.json");
    this.checkpointFile = join(options.stateDir, "replay.checkpoint.json");
    this.lockFile = join(options.stateDir, "replay.lock");
  }

  private loadVerifiedState(): ReplayStatePayload {
    const hasState = existsSync(this.stateFile);
    const hasCp = existsSync(this.checkpointFile);
    if (!hasState && !hasCp) {
      if (this.highWater.sequence > 0) {
        throw new Error("p9.replay.rollback: replay state and checkpoint disappeared after prior consumption");
      }
      return { epoch: this.highWater.epoch, sequence: 0, entries: {} };
    }
    if (hasState !== hasCp) {
      throw new Error("p9.replay.state-corrupt: replay state/checkpoint pair is incomplete");
    }
    let wrapper: { payload?: unknown; mac?: unknown };
    let cp: ReplayCheckpointPayload;
    try {
      wrapper = safeJsonParse(readFileSync(this.stateFile, "utf8")) as { payload?: unknown; mac?: unknown };
      cp = safeJsonParse(readFileSync(this.checkpointFile, "utf8")) as ReplayCheckpointPayload;
    } catch {
      throw new Error("p9.replay.state-corrupt: replay state or checkpoint JSON is corrupt");
    }
    if (!wrapper.payload || typeof wrapper.mac !== "string") {
      throw new Error("p9.replay.state-corrupt: replay state envelope invalid");
    }
    const serialized = canonicalJson(wrapper.payload);
    const expectedStateMac = hmacSha256Hex(this.hmacKey, `p9.replay.state/1:${serialized}`);
    if (!safeEqualHex(wrapper.mac, expectedStateMac)) {
      throw new Error("p9.replay.state-corrupt: replay state HMAC verification failed");
    }
    const expectedCpMac = hmacSha256Hex(this.hmacKey, `p9.replay.cp/1:${cp.epoch}:${cp.sequence}:${cp.stateHash}`);
    if (
      !Number.isSafeInteger(cp.epoch) ||
      !Number.isSafeInteger(cp.sequence) ||
      typeof cp.stateHash !== "string" ||
      typeof cp.mac !== "string" ||
      !safeEqualHex(cp.mac, expectedCpMac)
    ) {
      throw new Error("p9.replay.state-corrupt: replay checkpoint HMAC verification failed");
    }
    const stateHash = sha256Hex(serialized);
    if (!safeEqualHex(stateHash, cp.stateHash)) {
      throw new Error("p9.replay.state-corrupt: replay state hash does not match checkpoint");
    }
    const state = wrapper.payload as ReplayStatePayload;
    if (
      !Number.isSafeInteger(state.epoch) ||
      !Number.isSafeInteger(state.sequence) ||
      state.epoch !== cp.epoch ||
      state.sequence !== cp.sequence ||
      !state.entries ||
      typeof state.entries !== "object"
    ) {
      throw new Error("p9.replay.state-corrupt: replay state metadata mismatch");
    }
    if (isBehind({ epoch: state.epoch, sequence: state.sequence }, this.highWater)) {
      throw new Error(
        `p9.replay.rollback: disk state (${state.epoch}:${state.sequence}) is behind high-water mark (${this.highWater.epoch}:${this.highWater.sequence})`,
      );
    }
    this.highWater = { epoch: state.epoch, sequence: state.sequence };
    return {
      epoch: state.epoch,
      sequence: state.sequence,
      entries: { ...state.entries },
    };
  }

  private persistState(state: ReplayStatePayload): void {
    const serialized = canonicalJson(state);
    const stateMac = hmacSha256Hex(this.hmacKey, `p9.replay.state/1:${serialized}`);
    const stateHash = sha256Hex(serialized);
    const cpMac = hmacSha256Hex(this.hmacKey, `p9.replay.cp/1:${state.epoch}:${state.sequence}:${stateHash}`);
    const cp: ReplayCheckpointPayload = {
      epoch: state.epoch,
      sequence: state.sequence,
      stateHash,
      mac: cpMac,
    };
    safeAtomicWriteNoFollow(this.stateFile, JSON.stringify({ payload: state, mac: stateMac }) + "\n", 0o600, {
      rejectHardlinks: true,
    });
    safeAtomicWriteNoFollow(this.checkpointFile, JSON.stringify(cp) + "\n", 0o600, {
      rejectHardlinks: true,
    });
    this.highWater = { epoch: state.epoch, sequence: state.sequence };
  }

  async consume(req: ReplayConsumeRequest): Promise<ReplayConsumeResult> {
    const now = req.now ?? Date.now();
    if (!req.replayKey || typeof req.replayKey !== "string") {
      return {
        accepted: false,
        rule: "p9.replay.invalid-key",
        reason: "replay key must be a non-empty string",
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
      };
    }
    if (!Number.isFinite(req.expiresAt) || req.expiresAt <= now) {
      return {
        accepted: false,
        rule: "p9.replay.expired",
        reason: "replay key has already expired",
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
      };
    }

    const keyHash = sha256Hex(req.replayKey);
    try {
      return withP9FileLock(this.lockFile, this.lockTimeoutMs, () => {
        const state = this.loadVerifiedState();
        // Prune expired entries first to keep state bounded.
        for (const [k, entry] of Object.entries(state.entries)) {
          if (entry.expiresAt <= now) delete state.entries[k];
        }
        const existing = state.entries[keyHash];
        if (existing && existing.expiresAt > now) {
          return {
            accepted: false,
            duplicate: true,
            rule: "p9.replay.duplicate",
            reason: `replay key already consumed by gateway "${existing.gatewayId}"`,
            epoch: state.epoch,
            sequence: state.sequence,
          };
        }
        if (Object.keys(state.entries).length >= this.maxEntries) {
          return {
            accepted: false,
            rule: "p9.replay.capacity-exceeded",
            reason: "distributed replay store capacity reached",
            epoch: state.epoch,
            sequence: state.sequence,
          };
        }
        state.entries[keyHash] = {
          expiresAt: req.expiresAt,
          gatewayId: req.gatewayId,
          consumedAt: now,
        };
        state.sequence += 1;
        this.persistState(state);
        return {
          accepted: true,
          rule: "p9.replay.accepted",
          reason: "replay key atomically consumed",
          epoch: state.epoch,
          sequence: state.sequence,
        };
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      const rule = msg.startsWith("p9.replay.rollback")
        ? "p9.replay.rollback"
        : msg.startsWith("p9.replay.state-corrupt")
          ? "p9.replay.state-corrupt"
          : "p9.replay.backend-unavailable";
      return {
        accepted: false,
        rule,
        reason: msg,
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
      };
    }
  }

  async health(): Promise<ReplayHealthResult> {
    try {
      return withP9FileLock(this.lockFile, this.lockTimeoutMs, () => {
        const state = this.loadVerifiedState();
        return { ok: true, epoch: state.epoch, sequence: state.sequence };
      });
    } catch (e) {
      return {
        ok: false,
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
        reason: e instanceof Error ? e.message : String(e),
      };
    }
  }

  async close(): Promise<void> {
    // No persistent file handles held between locked operations.
  }
}

export class HttpCoordinatorReplayBackend implements DistributedReplayBackend {
  readonly name = "coordinator";
  readonly consistency = "linearizable-coordinator-rpc" as const;

  private readonly watermarkFile: string;
  private readonly hmacKey: string;
  private highWater = { epoch: 0, sequence: 0 };

  constructor(options: {
    client: P9TransportClient;
    localStateDir: string;
    hmacKey: string;
  }) {
    if (!isValidAuditKey(options.hmacKey)) {
      throw new Error("P9 coordinator replay watermark HMAC key must be at least 32 characters");
    }
    this.client = options.client;
    this.hmacKey = options.hmacKey;
    if (!existsSync(options.localStateDir)) {
      mkdirSync(options.localStateDir, { recursive: true });
      if (process.platform !== "win32") {
        try {
          applyOwnerOnlyPermissions(options.localStateDir, 0o700, true);
        } catch {
          // ignore on pre-existing dirs
        }
      }
    }
    this.watermarkFile = join(options.localStateDir, "replay.watermark.json");
    this.loadWatermark();
  }

  private readonly client: P9TransportClient;

  private loadWatermark(): void {
    if (!existsSync(this.watermarkFile)) return;
    let wm: { epoch?: unknown; sequence?: unknown; mac?: unknown };
    try {
      wm = safeJsonParse(readFileSync(this.watermarkFile, "utf8")) as { epoch?: unknown; sequence?: unknown; mac?: unknown };
    } catch {
      throw new Error("P9 replay watermark file is corrupt");
    }
    if (!Number.isSafeInteger(wm.epoch) || !Number.isSafeInteger(wm.sequence) || typeof wm.mac !== "string") {
      throw new Error("P9 replay watermark schema invalid");
    }
    const expected = hmacSha256Hex(this.hmacKey, `p9.replay.wm/1:${wm.epoch}:${wm.sequence}`);
    if (!safeEqualHex(wm.mac, expected)) {
      throw new Error("P9 replay watermark HMAC verification failed");
    }
    this.highWater = { epoch: wm.epoch as number, sequence: wm.sequence as number };
  }

  private advanceWatermark(epoch: number, sequence: number): boolean {
    if (isBehind({ epoch, sequence }, this.highWater)) {
      return false;
    }
    if (epoch === this.highWater.epoch && sequence === this.highWater.sequence) {
      return true;
    }
    const mac = hmacSha256Hex(this.hmacKey, `p9.replay.wm/1:${epoch}:${sequence}`);
    safeAtomicWriteNoFollow(this.watermarkFile, JSON.stringify({ epoch, sequence, mac }) + "\n", 0o600, {
      rejectHardlinks: true,
    });
    this.highWater = { epoch, sequence };
    return true;
  }

  async consume(req: ReplayConsumeRequest): Promise<ReplayConsumeResult> {
    try {
      const resp = await this.client.call<{
        accepted?: boolean;
        duplicate?: boolean;
        epoch?: number;
        sequence?: number;
      }>("replay.consume", {
        replayKeyHash: sha256Hex(req.replayKey),
        expiresAt: req.expiresAt,
        gatewayId: req.gatewayId,
        operation: req.operation,
      });

      const epoch = typeof resp.payload?.epoch === "number" ? resp.payload.epoch : this.highWater.epoch;
      const sequence = typeof resp.payload?.sequence === "number" ? resp.payload.sequence : this.highWater.sequence;

      if (resp.payload?.epoch !== undefined && resp.payload?.sequence !== undefined) {
        if (!this.advanceWatermark(epoch, sequence)) {
          return {
            accepted: false,
            rule: "p9.replay.rollback",
            reason: `coordinator replay state (${epoch}:${sequence}) rolled back behind local watermark (${this.highWater.epoch}:${this.highWater.sequence})`,
            epoch,
            sequence,
          };
        }
      }

      if (!resp.ok) {
        const rule =
          resp.rule === "p9.coord.stale"
            ? "p9.replay.stale-replica"
            : resp.rule ?? "p9.replay.backend-unavailable";
        return {
          accepted: false,
          duplicate: Boolean(resp.payload?.duplicate || rule === "p9.replay.duplicate"),
          rule,
          reason: resp.error ?? "coordinator rejected replay consumption",
          epoch,
          sequence,
        };
      }

      return {
        accepted: true,
        rule: resp.rule ?? "p9.replay.accepted",
        reason: "replay key atomically consumed by coordinator",
        epoch,
        sequence,
      };
    } catch (e) {
      // NEVER fall back silently to process-local replay when distributed backend fails.
      return {
        accepted: false,
        rule: "p9.replay.backend-unavailable",
        reason: e instanceof Error ? e.message : String(e),
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
      };
    }
  }

  async health(): Promise<ReplayHealthResult> {
    try {
      const resp = await this.client.call<{ ok?: boolean; epoch?: number; sequence?: number; reason?: string }>(
        "replay.health",
        {},
      );
      if (!resp.ok || !resp.payload) {
        return {
          ok: false,
          epoch: this.highWater.epoch,
          sequence: this.highWater.sequence,
          reason: resp.error ?? "coordinator replay health check failed",
        };
      }
      const epoch = typeof resp.payload.epoch === "number" ? resp.payload.epoch : 0;
      const sequence = typeof resp.payload.sequence === "number" ? resp.payload.sequence : 0;
      if (isBehind({ epoch, sequence }, this.highWater)) {
        return {
          ok: false,
          epoch,
          sequence,
          reason: `p9.replay.rollback: coordinator health state (${epoch}:${sequence}) behind watermark (${this.highWater.epoch}:${this.highWater.sequence})`,
        };
      }
      this.advanceWatermark(epoch, sequence);
      return { ok: Boolean(resp.payload.ok), epoch, sequence, reason: resp.payload.reason };
    } catch (e) {
      return {
        ok: false,
        epoch: this.highWater.epoch,
        sequence: this.highWater.sequence,
        reason: e instanceof Error ? e.message : String(e),
      };
    }
  }

  async close(): Promise<void> {
    // Client lifecycle is owned by P9GatewayRuntime.
  }
}
