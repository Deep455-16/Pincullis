import { createHash } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { canonical, pinnedFields, toolHash, type ToolDef } from "../pin.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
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

export interface ToolComparisonEntry {
  toolName: string;
  status: ToolPinStatus;
  approvedHash?: string;
  currentHash?: string;
  serverIdentityChanged: boolean;
  requiresReapproval: boolean;
  diffs: ToolFieldDiff[];
  approvedAt?: string;
  policyVersion?: string;
  explanation: string;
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

export class ToolIntegrityStore {
  private readonly filePath: string;

  constructor(private readonly stateDir: string) {
    this.filePath = join(stateDir, "tool-pins.json");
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
          diffs: [],
          explanation: "Tool has no approved SHA-256 pin. Explicit approval is required before execution.",
        });
        continue;
      }

      const idChanged = approved.serverIdentityHash !== serverIdentityHash;
      const hashChanged = approved.definitionHash !== currentHash;
      if (idChanged || hashChanged) {
        const diffs = diffToolDefinitions(approved, tool, identity);
        entries.push({
          toolName: tool.name,
          status: "MODIFIED",
          approvedHash: approved.definitionHash,
          currentHash,
          serverIdentityChanged: idChanged,
          requiresReapproval: true,
          diffs,
          approvedAt: approved.approvedAt,
          policyVersion: approved.policyVersion,
          explanation: idChanged
            ? "Server identity, transport, or endpoint changed since approval. Execution is blocked until reapproved."
            : `Tool definition changed (${diffs.map((d) => d.field).join(", ") || "content"}). Execution is blocked until reapproved.`,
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
        diffs: [],
        approvedAt: approved.approvedAt,
        policyVersion: approved.policyVersion,
        explanation: "Definition SHA-256 and server identity match the approved pin.",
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
    return record;
  }

  revokeToolPin(serverId: string, toolName: string): { revoked: boolean } {
    const read = this.readStore();
    if (!read.ok) {
      throw new DesktopBackendError("INTEGRITY_ERROR", "tool-integrity.store-tampered", read.error);
    }
    const key = pinKey(serverId, toolName);
    if (!Object.hasOwn(read.file.pins, key)) return { revoked: false };
    const nextPins = { ...read.file.pins };
    delete nextPins[key];
    this.writeStore(nextPins);
    return { revoked: true };
  }

  isToolExecutionAllowed(
    identity: ToolServerIdentity,
    liveTool: ToolDef,
  ): { allowed: boolean; status: ToolPinStatus; reason: string; pin?: ToolPinRecord } {
    const report = this.compareToolDefinitions(identity, [liveTool]);
    if (!report.storeIntegrityOk) {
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
    return {
      allowed: false,
      status: entry.status,
      reason: entry.explanation,
    };
  }
}
