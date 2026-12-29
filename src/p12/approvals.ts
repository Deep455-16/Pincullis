import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { redactSecrets } from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAppendAuditNoFollow } from "../safefs.js";
import { DesktopBackendError } from "./types.js";

export type ApprovalStatus = "pending" | "approved" | "denied" | "timeout";

export interface ApprovalRequestInput {
  agentId: string;
  serverName: string;
  toolName: string;
  rule: string;
  sanitizedSummary: string;
  requestHash: string;
  timeoutMs?: number;
  reason?: string;
  toolDefinitionHash?: string;
  policyVersion?: string;
}

export interface ApprovalRecord {
  approvalId: string;
  agentId: string;
  serverName: string;
  toolName: string;
  rule: string;
  sanitizedSummary: string;
  requestHash: string;
  reason: string;
  toolDefinitionHash?: string;
  policyVersion?: string;
  status: ApprovalStatus;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string;
  note?: string;
}

export interface ApprovalDecisionOutcome {
  approved: boolean;
  status: ApprovalStatus;
  approvalId: string;
  rule: string;
  reason: string;
}

export interface ApprovalRequester {
  requestApproval(input: ApprovalRequestInput): Promise<ApprovalDecisionOutcome>;
}

interface PendingEntry {
  record: ApprovalRecord;
  timer: NodeJS.Timeout;
  resolve: (outcome: ApprovalDecisionOutcome) => void;
}

/**
 * Call-holding interactive approval broker.
 * - Default DENY on timeout.
 * - Single-use, request-hash-bound decisions (prevents replay or cross-request reuse).
 * - Sanitizes summaries with redactSecrets() and audits every state transition via O_NOFOLLOW.
 */
export class ApprovalBroker implements ApprovalRequester {
  private readonly pending = new Map<string, PendingEntry>();
  private readonly completed: ApprovalRecord[] = [];
  private readonly auditFile?: string;
  private readonly maxHistory = 500;

  constructor(options: { stateDir?: string } = {}) {
    if (options.stateDir) {
      this.auditFile = join(resolve(options.stateDir), "approvals.audit.jsonl");
    }
  }

  private writeAudit(record: ApprovalRecord): void {
    if (!this.auditFile) return;
    const dir = dirname(this.auditFile);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
      applyOwnerOnlyPermissions(dir, 0o700, true);
    }
    safeAppendAuditNoFollow(
      this.auditFile,
      JSON.stringify({
        timestamp: new Date().toISOString(),
        approvalId: record.approvalId,
        agentId: record.agentId,
        server: record.serverName,
        tool: record.toolName,
        status: record.status,
        rule: record.rule,
        requestHash: record.requestHash,
        summary: redactSecrets(record.sanitizedSummary),
        reason: redactSecrets(record.reason),
      }) + "\n",
    );
  }

  private finalize(entry: PendingEntry, status: Exclude<ApprovalStatus, "pending">, note?: string): ApprovalDecisionOutcome {
    clearTimeout(entry.timer);
    this.pending.delete(entry.record.approvalId);
    entry.record.status = status;
    entry.record.decidedAt = new Date().toISOString();
    if (note) entry.record.note = redactSecrets(note).slice(0, 256);
    this.completed.unshift({ ...entry.record });
    if (this.completed.length > this.maxHistory) this.completed.pop();
    this.writeAudit(entry.record);

    const outcome: ApprovalDecisionOutcome =
      status === "approved"
        ? {
            approved: true,
            status,
            approvalId: entry.record.approvalId,
            rule: entry.record.rule,
            reason: "approved by user",
          }
        : status === "denied"
          ? {
              approved: false,
              status,
              approvalId: entry.record.approvalId,
              rule: "approval.denied",
              reason: entry.record.note ? `denied by user: ${entry.record.note}` : "denied by user",
            }
          : {
              approved: false,
              status: "timeout",
              approvalId: entry.record.approvalId,
              rule: "approval.timeout",
              reason: "approval request timed out (default deny)",
            };
    entry.resolve(outcome);
    return outcome;
  }

  requestApproval(input: ApprovalRequestInput): Promise<ApprovalDecisionOutcome> {
    const approvalId = `apr-${Date.now()}-${randomBytes(4).toString("hex")}`;
    const timeoutMs = Math.max(100, Math.min(300_000, input.timeoutMs ?? 30_000));
    const now = Date.now();
    const record: ApprovalRecord = {
      approvalId,
      agentId: input.agentId,
      serverName: input.serverName,
      toolName: input.toolName,
      rule: input.rule,
      sanitizedSummary: redactSecrets(input.sanitizedSummary).slice(0, 512),
      requestHash: input.requestHash,
      reason: redactSecrets(input.reason ?? "Explicit approval required by policy").slice(0, 256),
      ...(input.toolDefinitionHash ? { toolDefinitionHash: input.toolDefinitionHash } : {}),
      ...(input.policyVersion ? { policyVersion: input.policyVersion } : {}),
      status: "pending",
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutMs).toISOString(),
    };

    return new Promise<ApprovalDecisionOutcome>((resolvePromise) => {
      const timer = setTimeout(() => {
        const active = this.pending.get(approvalId);
        if (active) this.finalize(active, "timeout");
      }, timeoutMs);
      timer.unref?.();
      const entry: PendingEntry = { record, timer, resolve: resolvePromise };
      this.pending.set(approvalId, entry);
      this.writeAudit(record);
    });
  }

  decide(input: {
    approvalId: string;
    decision: "approve" | "deny";
    expectedRequestHash: string;
    expectedToolDefinitionHash?: string;
    note?: string;
  }): ApprovalRecord {
    const entry = this.pending.get(input.approvalId);
    if (!entry) {
      const already = this.completed.find((r) => r.approvalId === input.approvalId);
      if (already) {
        throw new DesktopBackendError(
          "APPROVAL_ALREADY_DECIDED",
          "approval.already-decided",
          `approval "${input.approvalId}" was already finalized with status "${already.status}"`,
        );
      }
      throw new DesktopBackendError(
        "APPROVAL_NOT_FOUND",
        "approval.missing",
        `pending approval "${input.approvalId}" not found`,
      );
    }

    const expiresMs = Date.parse(entry.record.expiresAt);
    if (Number.isFinite(expiresMs) && Date.now() > expiresMs) {
      this.finalize(entry, "timeout", "approval expired before decision");
      throw new DesktopBackendError(
        "APPROVAL_EXPIRED",
        "approval.timeout",
        `approval "${input.approvalId}" has expired (default deny)`,
      );
    }

    if (entry.record.requestHash !== input.expectedRequestHash) {
      throw new DesktopBackendError(
        "APPROVAL_REQUEST_MISMATCH",
        "approval.request-mismatch",
        `approval "${input.approvalId}" request hash does not match the bound operation`,
      );
    }

    if (
      entry.record.toolDefinitionHash &&
      input.expectedToolDefinitionHash &&
      entry.record.toolDefinitionHash !== input.expectedToolDefinitionHash
    ) {
      this.finalize(entry, "denied", "tool definition hash changed before decision");
      throw new DesktopBackendError(
        "APPROVAL_TOOL_MODIFIED",
        "approval.tool-modified",
        `approval "${input.approvalId}" tool definition hash no longer matches`,
      );
    }

    this.finalize(entry, input.decision === "approve" ? "approved" : "denied", input.note);
    return { ...entry.record };
  }

  list(filter: { status?: ApprovalStatus } = {}): ApprovalRecord[] {
    const pend = [...this.pending.values()].map((e) => ({ ...e.record }));
    const all = [...pend, ...this.completed];
    return filter.status ? all.filter((r) => r.status === filter.status) : all;
  }

  /** Invalidates pending approvals for a tool when its SHA-256 definition pin changes. */
  invalidateForTool(serverName: string, toolName: string, reason: string): number {
    let count = 0;
    for (const entry of [...this.pending.values()]) {
      if (entry.record.serverName === serverName && entry.record.toolName === toolName) {
        this.finalize(entry, "denied", reason);
        count++;
      }
    }
    return count;
  }

  closeAllAsDenied(): void {
    for (const entry of [...this.pending.values()]) {
      this.finalize(entry, "denied", "broker shut down");
    }
  }
}

/**
 * Out-of-process approval client allowing CLI `pincullis run` proxies to request
 * live approvals from the authenticated loopback Pincullis Desktop server.
 * Fails closed (`approval.unavailable`) if the broker is unreachable.
 */
export class HttpApprovalClient implements ApprovalRequester {
  constructor(
    private readonly baseUrl: string,
    private readonly bearerToken: string,
  ) {}

  async requestApproval(input: ApprovalRequestInput): Promise<ApprovalDecisionOutcome> {
    const controller = new AbortController();
    const timeoutMs = (input.timeoutMs ?? 30_000) + 5_000;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl.replace(/\/+$/, "")}/api/approvals/request`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.bearerToken}`,
        },
        body: JSON.stringify(input),
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          approved: false,
          status: "denied",
          approvalId: "unavailable",
          rule: "approval.unavailable",
          reason: `approval broker returned HTTP ${res.status} (fail-closed)`,
        };
      }
      return (await res.json()) as ApprovalDecisionOutcome;
    } catch (e) {
      return {
        approved: false,
        status: "denied",
        approvalId: "unavailable",
        rule: "approval.unavailable",
        reason: `approval broker unreachable: ${e instanceof Error ? e.message : String(e)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
