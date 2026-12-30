import { createHash } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { canonical, pinnedFields, toolHash, type ToolDef } from "../pin.js";
import { safeAppendAuditNoFollow, safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { DesktopBackendError, type McpTransportType } from "./types.js";

export type ToolPinStatus =
  | "APPROVED"
  | "NEW"
  | "MODIFIED"
  | "REMOVED"
  | "REQUIRES_REAPPROVAL";

export interface ToolServerIdentity {
  serverId: string;
  serverName: string;
  transport: McpTransportType;
  command?: string;
  args?: string[];
  endpoint?: string;
}

export interface ToolPinRecord {
  key: string;
  serverId: string;
  serverName: string;
  toolName: string;
  definitionHash: string;
  serverIdentityHash: string;
  transport: McpTransportType;
  endpoint?: string;
  policyVersion: string;
  approvedAt: string;
  approvedBy: string;
  canonicalDefinition: string;
  definition: ToolDef;
  previousHashes: string[];
}

export interface ToolFieldDiff {
  field: string;
  kind: "added" | "removed" | "changed";
  before?: unknown;
  after?: unknown;
}

export interface ToolDiffRiskAnalysis {
  riskLevel: "low" | "medium" | "high" | "critical";
  signals: string[];
  summary: string;
}

export interface ToolComparisonEntry {
  toolName: string;
  status: ToolPinStatus;
  approvedHash?: string;
  currentHash?: string;
  serverIdentityChanged: boolean;
  requiresReapproval: boolean;
  quarantined: boolean;
  diffs: ToolFieldDiff[];
  riskAnalysis?: ToolDiffRiskAnalysis;
  approvedAt?: string;
  policyVersion?: string;
  explanation: string;
}

export interface LeastPrivilegeRecommendation {
  toolName: string;
  suggestedAction: "allow-scoped" | "require-approval" | "deny";
  reasons: string[];
  controls: string[];
}

export interface ToolComparisonReport {
  serverId: string;
  serverName: string;
  serverIdentityHash: string;
  checkedAt: string;
  storeIntegrityOk: boolean;
  storeError?: string;
  executionBlocked: boolean;
  summary: {
    total: number;
    approved: number;
    new: number;
    modified: number;
    removed: number;
    requiresReapproval: number;
  };
  tools: ToolComparisonEntry[];
}

interface ToolPinStoreFile {
  schemaVersion: 1;
  updatedAt: string;
  pins: Record<string, ToolPinRecord>;
  integrityHash: string;
}

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

export const computeServerIdentityHash = (identity: ToolServerIdentity): string =>
  sha256(
    canonical({
      serverId: identity.serverId,
      serverName: identity.serverName,
      transport: identity.transport,
      command: identity.command ?? null,
      args: identity.args ?? [],
      endpoint: identity.endpoint ?? null,
    }),
  );

export const computeToolDefinitionHash = (tool: ToolDef): string => toolHash(tool);

const pinKey = (serverId: string, toolName: string): string => `${serverId}::${toolName}`;

function computeStoreHash(pins: Record<string, ToolPinRecord>): string {
  return sha256(canonical(pins));
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function extractSchemaTypes(schema: unknown): Record<string, string> {
  const s = asRecord(schema);
  const props = asRecord(s?.properties);
  if (!props) return {};
  const out: Record<string, string> = {};
  for (const key of Object.keys(props).sort()) {
    const p = asRecord(props[key]);
    if (p && p.type !== undefined) out[key] = Array.isArray(p.type) ? p.type.join("|") : String(p.type);
    else if (p && p.enum !== undefined) out[key] = "enum";
    else out[key] = "unknown";
  }
  return out;
}

function extractSchemaConstraints(schema: unknown): Record<string, unknown> {
  const s = asRecord(schema);
  const props = asRecord(s?.properties);
  if (!props) return {};
  const constraintKeys = [
    "enum",
    "const",
    "pattern",
    "format",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "additionalProperties",
  ];
  const out: Record<string, unknown> = {};
  if (s?.additionalProperties !== undefined) {
    out.$additionalProperties = s.additionalProperties;
  }
  for (const key of Object.keys(props).sort()) {
    const p = asRecord(props[key]);
    if (!p) continue;
    const found: Record<string, unknown> = {};
    for (const ck of constraintKeys) {
      if (p[ck] !== undefined) found[ck] = p[ck];
    }
    if (Object.keys(found).length > 0) out[key] = found;
  }
  return out;
}

export function diffToolDefinitions(
  approved: ToolPinRecord,
  current: ToolDef,
  currentIdentity: ToolServerIdentity,
): ToolFieldDiff[] {
  const diffs: ToolFieldDiff[] = [];
  const before = pinnedFields(approved.definition);
  const after = pinnedFields(current);

  const curIdHash = computeServerIdentityHash(currentIdentity);
  if (approved.serverIdentityHash !== curIdHash) {
    diffs.push({
      field: "serverIdentity",
      kind: "changed",
      before: approved.serverIdentityHash.slice(0, 12),
      after: curIdHash.slice(0, 12),
    });
  }
  if (approved.transport !== currentIdentity.transport) {
    diffs.push({
      field: "transport",
      kind: "changed",
      before: approved.transport,
      after: currentIdentity.transport,
    });
  }
  if ((approved.endpoint ?? null) !== (currentIdentity.endpoint ?? null)) {
    diffs.push({
      field: "endpoint",
      kind: "changed",
      before: approved.endpoint ?? null,
      after: currentIdentity.endpoint ?? null,
    });
  }

  if ((before.description ?? "") !== (after.description ?? "")) {
    diffs.push({
      field: "description",
      kind: !before.description ? "added" : !after.description ? "removed" : "changed",
      before: before.description ?? "",
      after: after.description ?? "",
    });
  }

  const beforeReq = Array.isArray(asRecord(before.inputSchema)?.required)
    ? [...((asRecord(before.inputSchema)?.required as unknown[]) ?? [])].map(String).sort()
    : [];
  const afterReq = Array.isArray(asRecord(after.inputSchema)?.required)
    ? [...((asRecord(after.inputSchema)?.required as unknown[]) ?? [])].map(String).sort()
    : [];
  if (canonical(beforeReq) !== canonical(afterReq)) {
    diffs.push({ field: "inputSchema.required", kind: "changed", before: beforeReq, after: afterReq });
  }

  const beforeTypes = extractSchemaTypes(before.inputSchema);
  const afterTypes = extractSchemaTypes(after.inputSchema);
  if (canonical(beforeTypes) !== canonical(afterTypes)) {
    diffs.push({ field: "inputSchema.parameterTypes", kind: "changed", before: beforeTypes, after: afterTypes });
  }

  const beforeConstraints = extractSchemaConstraints(before.inputSchema);
  const afterConstraints = extractSchemaConstraints(after.inputSchema);
  if (canonical(beforeConstraints) !== canonical(afterConstraints)) {
    diffs.push({ field: "inputSchema.constraints", kind: "changed", before: beforeConstraints, after: afterConstraints });
  }

  if (canonical(before.inputSchema ?? null) !== canonical(after.inputSchema ?? null) &&
      canonical(beforeReq) === canonical(afterReq) &&
      canonical(beforeTypes) === canonical(afterTypes) &&
      canonical(beforeConstraints) === canonical(afterConstraints)) {
    diffs.push({
      field: "inputSchema",
      kind: "changed",
      before: before.inputSchema ?? null,
      after: after.inputSchema ?? null,
    });
  }

  if (canonical(before.annotations ?? null) !== canonical(after.annotations ?? null)) {
    diffs.push({
      field: "annotations",
      kind: before.annotations === undefined ? "added" : after.annotations === undefined ? "removed" : "changed",
      before: before.annotations ?? null,
      after: after.annotations ?? null,
    });
  }

  return diffs;
}

/**
 * Semantic risk classification over a tool-definition diff (LIM-16).
 * Distinguishes integrity mismatches from the specific capability/trust regressions introduced.
 */
export function analyzeToolDiffRisk(
  approved: ToolPinRecord,
  current: ToolDef,
  currentIdentity: ToolServerIdentity,
  diffs: ToolFieldDiff[],
): ToolDiffRiskAnalysis {
  const signals: string[] = [];
  let level: ToolDiffRiskAnalysis["riskLevel"] = "low";
  const bump = (next: ToolDiffRiskAnalysis["riskLevel"]) => {
    const order = { low: 1, medium: 2, high: 3, critical: 4 };
    if (order[next] > order[level]) level = next;
  };

  const beforeSchema = asRecord(approved.definition.inputSchema);
  const afterSchema = asRecord(current.inputSchema);
  const beforeProps = Object.keys(asRecord(beforeSchema?.properties) ?? {}).sort();
  const afterProps = Object.keys(asRecord(afterSchema?.properties) ?? {}).sort();
  const addedProps = afterProps.filter((k) => !beforeProps.includes(k));
  if (addedProps.length > 0) {
    signals.push(`schema-expansion: added parameter(s) [${addedProps.join(", ")}]`);
    bump("high");
  }

  if (beforeSchema?.additionalProperties === false && afterSchema?.additionalProperties !== false) {
    signals.push("additional-properties-widened: schema no longer rejects unknown parameters");
    bump("high");
  }

  const beforeReq = Array.isArray(beforeSchema?.required) ? beforeSchema.required.map(String) : [];
  const afterReq = Array.isArray(afterSchema?.required) ? afterSchema.required.map(String) : [];
  const removedReq = beforeReq.filter((r) => !afterReq.includes(r));
  if (removedReq.length > 0) {
    signals.push(`required-field-removed: [${removedReq.join(", ")}]`);
    bump("medium");
  }

  const beforeTypes = extractSchemaTypes(approved.definition.inputSchema);
  const afterTypes = extractSchemaTypes(current.inputSchema);
  for (const k of Object.keys(beforeTypes)) {
    if (afterTypes[k] && beforeTypes[k] !== afterTypes[k]) {
      signals.push(`parameter-type-changed: ${k} (${beforeTypes[k]} -> ${afterTypes[k]})`);
      bump("high");
    }
  }

  const beforeAnn = asRecord(approved.definition.annotations) ?? {};
  const afterAnn = asRecord(current.annotations) ?? {};
  if (beforeAnn.readOnlyHint === true && afterAnn.readOnlyHint === false) {
    signals.push("annotation-weakened: readOnlyHint changed true -> false");
    bump("critical");
  }
  if (beforeAnn.destructiveHint !== true && afterAnn.destructiveHint === true) {
    signals.push("annotation-weakened: destructiveHint enabled");
    bump("critical");
  }
  if (beforeAnn.openWorldHint !== true && afterAnn.openWorldHint === true) {
    signals.push("annotation-weakened: openWorldHint enabled");
    bump("high");
  }

  if ((approved.endpoint ?? null) !== (currentIdentity.endpoint ?? null)) {
    signals.push("endpoint-changed");
    bump("critical");
  }
  if (approved.transport !== currentIdentity.transport) {
    signals.push("transport-changed");
    bump("critical");
  }
  if (approved.serverIdentityHash !== computeServerIdentityHash(currentIdentity)) {
    signals.push("server-identity-changed");
    bump("critical");
  }

  if (diffs.some((d) => d.field === "description")) {
    signals.push("description-changed");
    bump("medium");
  }

  const replaced =
    diffs.some((d) => d.field === "description") &&
    (addedProps.length > 0 || removedReq.length > 0 || diffs.some((d) => d.field === "inputSchema.parameterTypes")) &&
    approved.serverIdentityHash !== computeServerIdentityHash(currentIdentity);
  if (replaced) {
    signals.push("tool-replacement");
    bump("critical");
  }

  return {
    riskLevel: level,
    signals,
    summary: signals.length > 0
      ? `Risk ${level.toUpperCase()}: ${signals.join("; ")}`
      : "Definition changed; manual review required before reapproval.",
  };
}

/**
 * Generates deterministic least-privilege policy recommendations for a tool definition.
 */
export function recommendLeastPrivilegePolicy(tool: ToolDef, category?: string): LeastPrivilegeRecommendation {
  const name = tool.name.toLowerCase();
  const desc = (tool.description ?? "").toLowerCase();
  const ann = asRecord(tool.annotations) ?? {};
  const reasons: string[] = [];
  const controls: string[] = ["Pin exact SHA-256 definition hash", "Enable response_inspection: { mode: \"redact\" }"];

  if (/(exec|shell|bash|zsh|cmd|powershell|spawn|eval|run_command)/.test(name)) {
    reasons.push("Tool exposes command or code execution capability.");
    controls.push("Restrict to executable allowlist", "Require human approval for each invocation");
    return { toolName: tool.name, suggestedAction: "deny", reasons, controls };
  }
  if (ann.destructiveHint === true || /(delete|drop|truncate|remove|destroy|force_push|reset)/.test(name)) {
    reasons.push("Tool appears destructive or irreversible.");
    controls.push("Set approval.required: true", "Scope path/repo/table allowlists tightly");
    return { toolName: tool.name, suggestedAction: "require-approval", reasons, controls };
  }
  if (ann.openWorldHint === true || /(fetch|http|curl|request|browse|navigate|post|upload)/.test(name) || category === "browser" || category === "api-http") {
    reasons.push("Tool interacts with external network endpoints.");
    controls.push("Restrict allow.hosts strictly", "Block private/loopback SSRF ranges");
    return { toolName: tool.name, suggestedAction: "require-approval", reasons, controls };
  }
  if (ann.readOnlyHint === true || /^(get|list|read|search|inspect|stat|describe|find)/.test(name) || /read[- ]only/.test(desc)) {
    reasons.push("Tool appears read-only based on name, description, or annotations.");
    controls.push("Restrict allow.paths to workspace directory", "Keep deny.paths for .env, .ssh, and credentials");
    return { toolName: tool.name, suggestedAction: "allow-scoped", reasons, controls };
  }
  reasons.push("Tool capability could not be classified as strictly read-only.");
  controls.push("Default to deny or require explicit approval until reviewed");
  return { toolName: tool.name, suggestedAction: "require-approval", reasons, controls };
}

export class ToolIntegrityStore {
  private readonly filePath: string;
  private readonly auditPath: string;

  constructor(private readonly stateDir: string) {
    this.filePath = join(stateDir, "tool-pins.json");
    this.auditPath = join(stateDir, "tool-integrity.audit.jsonl");
  }

  private writeAuditEvent(event: Record<string, unknown>): void {
    try {
      mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
      safeAppendAuditNoFollow(
        this.auditPath,
        JSON.stringify({ timestamp: new Date().toISOString(), ...event }) + "\n",
      );
    } catch {
      // Never swallow store integrity failures; audit helper stays best-effort only for read comparisons.
    }
  }

  getPath(): string {
    return this.filePath;
  }

  private readStore(): { ok: true; file: ToolPinStoreFile } | { ok: false; error: string } {
    if (!existsSync(this.filePath)) {
      const empty: ToolPinStoreFile = {
        schemaVersion: 1,
        updatedAt: new Date(0).toISOString(),
        pins: {},
        integrityHash: computeStoreHash({}),
      };
      return { ok: true, file: empty };
    }
    try {
      const raw = safeReadFileNoFollow(this.filePath, { rejectHardlinks: true, maxBytes: 10 * 1024 * 1024 });
      const parsed = JSON.parse(raw) as Partial<ToolPinStoreFile>;
      if (parsed.schemaVersion !== 1 || !parsed.pins || typeof parsed.pins !== "object" || Array.isArray(parsed.pins)) {
        return { ok: false, error: "tool-pins.json has an invalid schema; failing closed" };
      }
      if (typeof parsed.integrityHash !== "string") {
        return { ok: false, error: "tool-pins.json is missing integrityHash; failing closed" };
      }
      const expected = computeStoreHash(parsed.pins);
      if (expected !== parsed.integrityHash) {
        return {
          ok: false,
          error: "tool-pins.json integrityHash mismatch (store may have been tampered with); failing closed",
        };
      }
      return {
        ok: true,
        file: {
          schemaVersion: 1,
          updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date(0).toISOString(),
          pins: parsed.pins,
          integrityHash: parsed.integrityHash,
        },
      };
    } catch (err) {
      return {
        ok: false,
        error: `failed to read tool-pins.json safely: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  private writeStore(pins: Record<string, ToolPinRecord>): void {
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    const file: ToolPinStoreFile = {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      pins,
      integrityHash: computeStoreHash(pins),
    };
    safeAtomicWriteNoFollow(this.filePath, JSON.stringify(file, null, 2) + "\n", 0o600, { rejectHardlinks: true });
  }

  listToolPins(serverId?: string): { storeIntegrityOk: boolean; storeError?: string; pins: ToolPinRecord[] } {
    const read = this.readStore();
    if (!read.ok) {
      return { storeIntegrityOk: false, storeError: read.error, pins: [] };
    }
    const all = Object.values(read.file.pins).sort((a, b) => a.key.localeCompare(b.key));
    return {
      storeIntegrityOk: true,
      pins: serverId ? all.filter((p) => p.serverId === serverId) : all,
    };
  }

  compareToolDefinitions(identity: ToolServerIdentity, currentTools: ToolDef[]): ToolComparisonReport {
    const checkedAt = new Date().toISOString();
    const serverIdentityHash = computeServerIdentityHash(identity);
    const read = this.readStore();
    if (!read.ok) {
      return {
        serverId: identity.serverId,
        serverName: identity.serverName,
        serverIdentityHash,
        checkedAt,
        storeIntegrityOk: false,
        storeError: read.error,
        executionBlocked: true,
        summary: {
          total: currentTools.length,
          approved: 0,
          new: 0,
          modified: 0,
          removed: 0,
          requiresReapproval: currentTools.length,
        },
        tools: currentTools.map((t) => ({
          toolName: t.name,
          status: "REQUIRES_REAPPROVAL",
          currentHash: computeToolDefinitionHash(t),
          serverIdentityChanged: false,
          requiresReapproval: true,
          quarantined: true,
          diffs: [],
          explanation: read.error,
        })),
      };
    }

    const existingForServer = new Map<string, ToolPinRecord>();
    for (const pin of Object.values(read.file.pins)) {
      if (pin.serverId === identity.serverId) {
        existingForServer.set(pin.toolName, pin);
      }
    }

    const entries: ToolComparisonEntry[] = [];
    const seen = new Set<string>();

    for (const tool of currentTools) {
      seen.add(tool.name);
      const currentHash = computeToolDefinitionHash(tool);
      const approved = existingForServer.get(tool.name);
      if (!approved) {
        entries.push({
          toolName: tool.name,
          status: "NEW",
          currentHash,
          serverIdentityChanged: false,
          requiresReapproval: true,
          quarantined: true,
          diffs: [],
          explanation: "Tool has no approved SHA-256 pin. Quarantined until explicit approval.",
        });
        continue;
      }

      const idChanged = approved.serverIdentityHash !== serverIdentityHash;
      const hashChanged = approved.definitionHash !== currentHash;
      if (idChanged || hashChanged) {
        const diffs = diffToolDefinitions(approved, tool, identity);
        const riskAnalysis = analyzeToolDiffRisk(approved, tool, identity, diffs);
        entries.push({
          toolName: tool.name,
          status: "MODIFIED",
          approvedHash: approved.definitionHash,
          currentHash,
          serverIdentityChanged: idChanged,
          requiresReapproval: true,
          quarantined: true,
          diffs,
          riskAnalysis,
          approvedAt: approved.approvedAt,
          policyVersion: approved.policyVersion,
          explanation: idChanged
            ? `Server identity, transport, or endpoint changed since approval (${riskAnalysis.summary}). Quarantined until reapproved.`
            : `Tool definition changed (${riskAnalysis.summary}). Quarantined until reapproved.`,
        });
        continue;
      }

      entries.push({
        toolName: tool.name,
        status: "APPROVED",
        approvedHash: approved.definitionHash,
        currentHash,
        serverIdentityChanged: false,
        requiresReapproval: false,
        quarantined: false,
        diffs: [],
        approvedAt: approved.approvedAt,
        policyVersion: approved.policyVersion,
        explanation: "Definition SHA-256 and server identity match the approved pin. Note: matching hash proves immutability, not inherent safety.",
      });
    }

    for (const [toolName, approved] of existingForServer.entries()) {
      if (seen.has(toolName)) continue;
      entries.push({
        toolName,
        status: "REMOVED",
        approvedHash: approved.definitionHash,
        serverIdentityChanged: false,
        requiresReapproval: false,
        quarantined: false,
        diffs: [],
        approvedAt: approved.approvedAt,
        policyVersion: approved.policyVersion,
        explanation: "Previously approved tool is no longer present in the server inventory.",
      });
    }

    entries.sort((a, b) => a.toolName.localeCompare(b.toolName));

    const approvedCount = entries.filter((e) => e.status === "APPROVED").length;
    const newCount = entries.filter((e) => e.status === "NEW").length;
    const modifiedCount = entries.filter((e) => e.status === "MODIFIED").length;
    const removedCount = entries.filter((e) => e.status === "REMOVED").length;
    const reqCount = entries.filter((e) => e.requiresReapproval).length;

    return {
      serverId: identity.serverId,
      serverName: identity.serverName,
      serverIdentityHash,
      checkedAt,
      storeIntegrityOk: true,
      executionBlocked: modifiedCount > 0 || reqCount > 0,
      summary: {
        total: entries.length,
        approved: approvedCount,
        new: newCount,
        modified: modifiedCount,
        removed: removedCount,
        requiresReapproval: reqCount,
      },
      tools: entries,
    };
  }

  approveToolDefinition(input: {
    identity: ToolServerIdentity;
    tool: ToolDef;
    policyVersion: string;
    approvedBy: string;
    confirmed: boolean;
  }): ToolPinRecord {
    if (!input.confirmed) {
      throw new DesktopBackendError(
        "CONFIRMATION_REQUIRED",
        "tool-integrity.confirmation-required",
        "Explicit user confirmation is required to approve or reapprove a tool definition pin.",
      );
    }
    if (!input.tool.name || typeof input.tool.name !== "string") {
      throw new DesktopBackendError(
        "VALIDATION_ERROR",
        "tool-integrity.invalid-tool",
        "Tool name is required to create a SHA-256 definition pin.",
      );
    }
    const read = this.readStore();
    if (!read.ok) {
      throw new DesktopBackendError("INTEGRITY_ERROR", "tool-integrity.store-tampered", read.error);
    }
    const key = pinKey(input.identity.serverId, input.tool.name);
    const existing = read.file.pins[key];
    const clean = pinnedFields(input.tool);
    const definitionHash = computeToolDefinitionHash(clean);
    const serverIdentityHash = computeServerIdentityHash(input.identity);
    const previousHashes = existing
      ? [...existing.previousHashes, existing.definitionHash].slice(-20)
      : [];

    const record: ToolPinRecord = {
      key,
      serverId: input.identity.serverId,
      serverName: input.identity.serverName,
      toolName: input.tool.name,
      definitionHash,
      serverIdentityHash,
      transport: input.identity.transport,
      endpoint: input.identity.endpoint,
      policyVersion: input.policyVersion,
      approvedAt: new Date().toISOString(),
      approvedBy: input.approvedBy,
      canonicalDefinition: canonical(clean),
      definition: clean,
      previousHashes,
    };

    const nextPins = { ...read.file.pins, [key]: record };
    this.writeStore(nextPins);
    this.writeAuditEvent({
      event: existing ? "tool.reapproved" : "tool.approved",
      serverId: input.identity.serverId,
      serverName: input.identity.serverName,
      toolName: input.tool.name,
      definitionHash,
      previousHash: existing?.definitionHash ?? null,
      serverIdentityHash,
      approvedBy: input.approvedBy,
      policyVersion: input.policyVersion,
    });
    return record;
  }

  revokeToolPin(serverId: string, toolName: string): { revoked: boolean } {
    const read = this.readStore();
    if (!read.ok) {
      throw new DesktopBackendError("INTEGRITY_ERROR", "tool-integrity.store-tampered", read.error);
    }
    const key = pinKey(serverId, toolName);
    if (!Object.hasOwn(read.file.pins, key)) return { revoked: false };
    const prev = read.file.pins[key];
    const nextPins = { ...read.file.pins };
    delete nextPins[key];
    this.writeStore(nextPins);
    this.writeAuditEvent({
      event: "tool.revoked",
      serverId,
      serverName: prev.serverName,
      toolName,
      previousHash: prev.definitionHash,
    });
    return { revoked: true };
  }

  isToolExecutionAllowed(
    identity: ToolServerIdentity,
    liveTool: ToolDef,
  ): { allowed: boolean; status: ToolPinStatus; reason: string; pin?: ToolPinRecord } {
    const report = this.compareToolDefinitions(identity, [liveTool]);
    if (!report.storeIntegrityOk) {
      this.writeAuditEvent({ event: "tool.blocked-store-tampered", serverId: identity.serverId, toolName: liveTool.name });
      return {
        allowed: false,
        status: "REQUIRES_REAPPROVAL",
        reason: report.storeError ?? "tool pin store integrity check failed",
      };
    }
    const entry = report.tools.find((t) => t.toolName === liveTool.name);
    if (!entry) {
      return {
        allowed: false,
        status: "NEW",
        reason: "Tool definition could not be verified against pin store.",
      };
    }
    if (entry.status === "APPROVED") {
      const pins = this.listToolPins(identity.serverId).pins;
      return {
        allowed: true,
        status: "APPROVED",
        reason: entry.explanation,
        pin: pins.find((p) => p.toolName === liveTool.name),
      };
    }
    this.writeAuditEvent({
      event: "tool.quarantined-blocked",
      serverId: identity.serverId,
      serverName: identity.serverName,
      toolName: liveTool.name,
      status: entry.status,
      reason: entry.explanation,
    });
    return {
      allowed: false,
      status: entry.status,
      reason: entry.explanation,
    };
  }
}
