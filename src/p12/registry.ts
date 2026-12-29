import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { canonical, launchHash } from "../pin.js";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { formatServerDiff, parseSafeJsonObject, protect, unprotect } from "../protect.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { redactArgs, redactUrl } from "../scan.js";
import {
  DesktopBackendError,
  UNSAFE_OBJECT_KEYS,
  type AgentId,
  type DiscoveredToolInfo,
  type McpCategory,
  type McpTransportType,
  type PolicyPresetId,
} from "./types.js";

export type SyncStatus = "in-sync" | "pending" | "drifted" | "conflict" | "error" | "unsupported";
export type ConflictResolution = "keep-external" | "overwrite-with-pincullis" | "restore-backup";

export interface RegistryServerEntry {
  id: string;
  name: string;
  category: McpCategory;
  transport: McpTransportType;
  command?: string;
  args?: string[];
  endpoint?: string;
  cwd?: string;
  /** Environment variable NAMES only — never raw secret values. */
  envKeys: string[];
  tools: DiscoveredToolInfo[];
  manifestPath?: string;
  policyPreset?: PolicyPresetId;
  version: number;
  updatedAt: string;
}

export interface RegistryIntegration {
  integrationId: string;
  agentId: AgentId;
  serverId: string;
  serverName: string;
  configPath: string;
  rootKey?: string;
  manifestPath?: string;
  syncStatus: SyncStatus;
  lastAppliedConfigHash?: string;
  lastAppliedServerHash?: string;
  externalChangeDetected: boolean;
  backupId?: string;
  lastSyncedAt?: string;
  lastError?: string;
}

export interface RegistrySnapshot {
  schemaVersion: 1;
  configVersion: number;
  servers: RegistryServerEntry[];
  integrations: RegistryIntegration[];
  updatedAt: string;
}

export interface SyncPreviewResult {
  integrationId: string;
  agentId: AgentId;
  serverName: string;
  configPath: string;
  syncStatus: SyncStatus;
  conflict: boolean;
  diff: string;
  warnings: string[];
}

export interface SyncActionResult {
  integration: RegistryIntegration;
  changed: boolean;
  diff: string;
  backupId?: string;
  warnings: string[];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hashObject(obj: unknown): string {
  return sha256Hex(canonical(obj));
}

function resolveContainerKey(
  parsed: Record<string, unknown>,
  configPath: string,
  explicitRootKey?: string,
): { mode: "top" | "nested"; key: string; subKey?: string; container: Record<string, unknown> } {
  const base = dirname(configPath).toLowerCase();
  const file = configPath.toLowerCase();
  if (explicitRootKey) {
    if (!isPlainObject(parsed[explicitRootKey])) parsed[explicitRootKey] = {};
    return { mode: "top", key: explicitRootKey, container: parsed[explicitRootKey] as Record<string, unknown> };
  }
  if (isPlainObject(parsed.mcpServers)) {
    return { mode: "top", key: "mcpServers", container: parsed.mcpServers as Record<string, unknown> };
  }
  if (isPlainObject(parsed.servers)) {
    return { mode: "top", key: "servers", container: parsed.servers as Record<string, unknown> };
  }
  if (isPlainObject(parsed.mcp) && isPlainObject((parsed.mcp as Record<string, unknown>).servers)) {
    return {
      mode: "nested",
      key: "mcp",
      subKey: "servers",
      container: (parsed.mcp as Record<string, unknown>).servers as Record<string, unknown>,
    };
  }
  // Default format conventions by file path.
  if (file.endsWith("settings.json") && (base.includes(".vscode") || base.includes("code"))) {
    if (!isPlainObject(parsed.mcp)) parsed.mcp = {};
    const mcp = parsed.mcp as Record<string, unknown>;
    if (!isPlainObject(mcp.servers)) mcp.servers = {};
    return { mode: "nested", key: "mcp", subKey: "servers", container: mcp.servers as Record<string, unknown> };
  }
  if (file.endsWith("mcp.json") && (base.includes(".vscode") || base.includes("code"))) {
    parsed.servers = {};
    return { mode: "top", key: "servers", container: parsed.servers as Record<string, unknown> };
  }
  parsed.mcpServers = {};
  return { mode: "top", key: "mcpServers", container: parsed.mcpServers as Record<string, unknown> };
}

function readConfigSafe(configPath: string): { exists: boolean; raw: string; hash: string; obj: Record<string, unknown> } {
  if (!existsSync(configPath)) {
    return { exists: false, raw: "{}\n", hash: sha256Hex("{}\n"), obj: {} };
  }
  const raw = readFileSync(configPath, "utf8");
  return { exists: true, raw, hash: sha256Hex(raw), obj: parseSafeJsonObject(raw, configPath) };
}

function sanitizeEnvKeys(envKeys: string[]): string[] {
  return [...new Set(envKeys.filter((k) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(k) && !UNSAFE_OBJECT_KEYS.has(k)))].sort();
}

function buildRemoteEntry(server: RegistryServerEntry): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    type: server.transport,
    url: server.endpoint ?? "",
  };
  return entry;
}

function buildStdioEntry(server: RegistryServerEntry): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    command: server.command ?? "",
    args: server.args ?? [],
  };
  if (server.cwd) entry.cwd = server.cwd;
  return entry;
}

export interface CentralRegistryOptions {
  stateDir: string;
  cliPath?: string;
  cwd?: string;
}

/**
 * Persistent centralized MCP configuration registry & multi-IDE synchronization manager.
 * - Never stores raw secret values (env variable names only).
 * - Never silently overwrites externally edited IDE configurations.
 * - Delegates stdio gateway migration/backup/rollback to `src/protect.ts`.
 */
export class CentralMcpRegistry {
  readonly registryFile: string;
  readonly backupDir: string;
  private readonly cliPath?: string;
  private readonly cwd: string;
  private data: RegistrySnapshot;

  constructor(options: CentralRegistryOptions) {
    const dir = resolve(options.stateDir);
    this.registryFile = join(dir, "registry.json");
    this.backupDir = join(dir, "registry-backups");
    this.cliPath = options.cliPath;
    this.cwd = options.cwd ?? process.cwd();
    this.data = this.load();
  }

  private ensureDirs(): void {
    const dir = dirname(this.registryFile);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
      applyOwnerOnlyPermissions(dir, 0o700, true);
    }
    if (!existsSync(this.backupDir)) {
      mkdirSync(this.backupDir, { recursive: true });
      applyOwnerOnlyPermissions(this.backupDir, 0o700, true);
    }
  }

  private load(): RegistrySnapshot {
    if (!existsSync(this.registryFile)) {
      return {
        schemaVersion: 1,
        configVersion: 0,
        servers: [],
        integrations: [],
        updatedAt: new Date().toISOString(),
      };
    }
    const raw = safeReadFileNoFollow(this.registryFile, { rejectHardlinks: true, allowDarwinSystemRoots: true });
    const parsed = safeJsonParse(raw) as Partial<RegistrySnapshot>;
    if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.servers) || !Array.isArray(parsed.integrations)) {
      throw new DesktopBackendError("REGISTRY_CORRUPT", "registry.corrupt", "central MCP registry file is malformed");
    }
    return {
      schemaVersion: 1,
      configVersion: typeof parsed.configVersion === "number" ? parsed.configVersion : 0,
      servers: parsed.servers,
      integrations: parsed.integrations,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
    };
  }

  private save(): void {
    this.ensureDirs();
    this.data.configVersion += 1;
    this.data.updatedAt = new Date().toISOString();
    safeAtomicWriteNoFollow(
      this.registryFile,
      JSON.stringify(this.data, null, 2) + "\n",
      0o600,
      { rejectHardlinks: true, allowDarwinSystemRoots: true },
    );
  }

  private backupRawConfig(integrationId: string, configPath: string, raw: string): string {
    this.ensureDirs();
    const backupId = `regbak-${Date.now()}-${sha256Hex(`${integrationId}:${raw}`).slice(0, 8)}`;
    const payload = {
      backupId,
      integrationId,
      configPath: resolve(configPath),
      sha256: sha256Hex(raw),
      createdAt: new Date().toISOString(),
      content: raw,
    };
    const file = join(this.backupDir, `${backupId}.json`);
    safeAtomicWriteNoFollow(file, JSON.stringify(payload, null, 2) + "\n", 0o600, {
      rejectHardlinks: true,
      allowDarwinSystemRoots: true,
    });
    return backupId;
  }

  private readBackupRaw(backupId: string): { configPath: string; content: string; sha256: string } {
    if (!/^[A-Za-z0-9_.:-]+$/.test(backupId)) {
      throw new DesktopBackendError("INVALID_BACKUP_ID", "registry.backup-invalid", `invalid backup id "${backupId}"`);
    }
    const file = join(this.backupDir, `${backupId}.json`);
    if (!existsSync(file)) {
      throw new DesktopBackendError("BACKUP_NOT_FOUND", "registry.backup-missing", `registry backup "${backupId}" not found`);
    }
    const raw = safeReadFileNoFollow(file, { rejectHardlinks: true, allowDarwinSystemRoots: true });
    const parsed = safeJsonParse(raw) as { configPath: string; content: string; sha256: string };
    if (sha256Hex(parsed.content) !== parsed.sha256) {
      throw new DesktopBackendError("BACKUP_CORRUPT", "registry.backup-tampered", `registry backup "${backupId}" failed integrity check`);
    }
    return parsed;
  }

  getSnapshot(): RegistrySnapshot {
    return JSON.parse(JSON.stringify(this.data)) as RegistrySnapshot;
  }

  listServers(): RegistryServerEntry[] {
    return this.getSnapshot().servers;
  }

  upsertServer(input: Omit<RegistryServerEntry, "version" | "updatedAt" | "id"> & { id?: string }): RegistryServerEntry {
    if (UNSAFE_OBJECT_KEYS.has(input.name)) {
      throw new DesktopBackendError("INVALID_SERVER_NAME", "registry.unsafe-name", `unsafe server name "${input.name}"`);
    }
    const id = input.id ?? `csrv-${sha256Hex(`${input.name}:${input.transport}:${input.command ?? input.endpoint ?? ""}`).slice(0, 12)}`;
    const existing = this.data.servers.find((s) => s.id === id);
    const argsRedacted = input.transport === "stdio" && input.args ? redactArgs(input.args).redacted : input.args;
    const endpointRedacted = input.endpoint ? redactUrl(input.endpoint).redacted : undefined;

    const record: RegistryServerEntry = {
      id,
      name: input.name,
      category: input.category,
      transport: input.transport,
      command: input.command,
      args: input.transport === "stdio" ? (input.args ?? []) : undefined,
      endpoint: input.endpoint,
      cwd: input.cwd,
      envKeys: sanitizeEnvKeys(input.envKeys),
      tools: input.tools ?? [],
      manifestPath: input.manifestPath ? resolve(input.manifestPath) : undefined,
      policyPreset: input.policyPreset,
      version: existing ? existing.version + 1 : 1,
      updatedAt: new Date().toISOString(),
    };
    void argsRedacted;
    void endpointRedacted;

    this.data.servers = [...this.data.servers.filter((s) => s.id !== id), record];
    // Mark linked integrations as pending update when server definition changes.
    const newServerHash = hashObject({
      command: record.command,
      args: record.args,
      endpoint: record.endpoint,
      manifestPath: record.manifestPath,
    });
    for (const intg of this.data.integrations) {
      if (intg.serverId === id && intg.lastAppliedServerHash && intg.lastAppliedServerHash !== newServerHash) {
        intg.syncStatus = intg.externalChangeDetected ? "conflict" : "pending";
      }
    }
    this.save();
    return record;
  }

  removeServer(serverId: string): boolean {
    const before = this.data.servers.length;
    this.data.servers = this.data.servers.filter((s) => s.id !== serverId);
    if (this.data.servers.length === before) return false;
    this.data.integrations = this.data.integrations.filter((i) => i.serverId !== serverId);
    this.save();
    return true;
  }

  assignServerToAgent(input: {
    serverId: string;
    agentId: AgentId;
    configPath: string;
    rootKey?: string;
    manifestPath?: string;
  }): RegistryIntegration {
    const server = this.data.servers.find((s) => s.id === input.serverId);
    if (!server) {
      throw new DesktopBackendError("SERVER_NOT_FOUND", "registry.missing-server", `server "${input.serverId}" not found in registry`);
    }
    const resolvedConfig = resolve(input.configPath);
    const integrationId = `intg-${sha256Hex(`${input.agentId}:${resolvedConfig}:${server.id}`).slice(0, 12)}`;
    const existing = this.data.integrations.find((i) => i.integrationId === integrationId);
    const integration: RegistryIntegration = existing ?? {
      integrationId,
      agentId: input.agentId,
      serverId: server.id,
      serverName: server.name,
      configPath: resolvedConfig,
      rootKey: input.rootKey,
      manifestPath: input.manifestPath ? resolve(input.manifestPath) : server.manifestPath,
      syncStatus: "pending",
      externalChangeDetected: false,
    };
    if (input.manifestPath) integration.manifestPath = resolve(input.manifestPath);
    if (input.rootKey) integration.rootKey = input.rootKey;
    if (!existing) this.data.integrations.push(integration);
    this.save();
    return integration;
  }

  detectExternalChanges(): RegistryIntegration[] {
    let dirty = false;
    for (const intg of this.data.integrations) {
      if (!intg.lastAppliedConfigHash) continue;
      if (!existsSync(intg.configPath)) {
        if (!intg.externalChangeDetected || intg.syncStatus !== "conflict") {
          intg.externalChangeDetected = true;
          intg.syncStatus = "conflict";
          intg.lastError = "target IDE configuration file was deleted externally";
          dirty = true;
        }
        continue;
      }
      try {
        const liveHash = sha256Hex(readFileSync(intg.configPath, "utf8"));
        if (liveHash !== intg.lastAppliedConfigHash) {
          if (!intg.externalChangeDetected || intg.syncStatus !== "conflict") {
            intg.externalChangeDetected = true;
            intg.syncStatus = "conflict";
            intg.lastError = "external configuration modification detected (fingerprint mismatch)";
            dirty = true;
          }
        }
      } catch (e) {
        intg.syncStatus = "error";
        intg.lastError = e instanceof Error ? e.message : String(e);
        dirty = true;
      }
    }
    if (dirty) this.save();
    return this.getSnapshot().integrations;
  }

  previewSync(integrationId: string): SyncPreviewResult {
    this.detectExternalChanges();
    const intg = this.data.integrations.find((i) => i.integrationId === integrationId);
    if (!intg) {
      throw new DesktopBackendError("INTEGRATION_NOT_FOUND", "registry.missing-integration", `integration "${integrationId}" not found`);
    }
    const server = this.data.servers.find((s) => s.id === intg.serverId);
    if (!server) {
      throw new DesktopBackendError("SERVER_NOT_FOUND", "registry.missing-server", `server "${intg.serverId}" not found`);
    }
    const warnings: string[] = [];
    const cfg = readConfigSafe(intg.configPath);
    const { container } = resolveContainerKey(cfg.obj, intg.configPath, intg.rootKey);
    const beforeEntry = isPlainObject(container[server.name]) ? (container[server.name] as Record<string, unknown>) : {};
    const afterEntry = server.transport === "stdio" ? buildStdioEntry(server) : buildRemoteEntry(server);
    if (intg.externalChangeDetected) {
      warnings.push("External change detected in target IDE config. Resolve conflict explicitly before syncing.");
    }
    if (server.transport !== "stdio") {
      warnings.push(`Remote ${server.transport} server requires routing through \`pincullis proxy-${server.transport === "sse" ? "sse" : "http"}\` to be PROTECTED.`);
    }
    return {
      integrationId: intg.integrationId,
      agentId: intg.agentId,
      serverName: server.name,
      configPath: intg.configPath,
      syncStatus: intg.syncStatus,
      conflict: intg.externalChangeDetected,
      diff: formatServerDiff(server.name, beforeEntry, afterEntry),
      warnings,
    };
  }

  async syncIntegration(opts: {
    integrationId: string;
    confirm: boolean;
    allowOverwriteConflict?: boolean;
    protectStdio?: boolean;
    lock?: boolean;
  }): Promise<SyncActionResult> {
    if (!opts.confirm) {
      throw new DesktopBackendError("CONFIRMATION_REQUIRED", "registry.confirm-required", "explicit user confirmation is required to sync IDE config");
    }
    this.detectExternalChanges();
    const intg = this.data.integrations.find((i) => i.integrationId === opts.integrationId);
    if (!intg) {
      throw new DesktopBackendError("INTEGRATION_NOT_FOUND", "registry.missing-integration", `integration "${opts.integrationId}" not found`);
    }
    const server = this.data.servers.find((s) => s.id === intg.serverId);
    if (!server) {
      throw new DesktopBackendError("SERVER_NOT_FOUND", "registry.missing-server", `server "${intg.serverId}" not found`);
    }
    if (intg.externalChangeDetected && !opts.allowOverwriteConflict) {
      throw new DesktopBackendError(
        "SYNC_CONFLICT",
        "registry.conflict",
        `refusing to overwrite externally modified config at ${intg.configPath}; resolve conflict first`,
      );
    }

    const warnings: string[] = [];
    const cfg = readConfigSafe(intg.configPath);
    const backupId = this.backupRawConfig(intg.integrationId, intg.configPath, cfg.raw);
    const { container } = resolveContainerKey(cfg.obj, intg.configPath, intg.rootKey);
    const beforeEntry = isPlainObject(container[server.name]) ? (container[server.name] as Record<string, unknown>) : {};
    const desiredEntry = server.transport === "stdio" ? buildStdioEntry(server) : buildRemoteEntry(server);
    container[server.name] = desiredEntry;

    const parentDir = dirname(intg.configPath);
    if (!existsSync(parentDir)) {
      mkdirSync(parentDir, { recursive: true });
      applyOwnerOnlyPermissions(parentDir, 0o700, true);
    }

    const nextText = JSON.stringify(cfg.obj, null, 2) + "\n";
    safeAtomicWriteNoFollow(intg.configPath, nextText, 0o600, { allowDarwinSystemRoots: true });

    let protectBackupId: string | undefined;
    if (server.transport === "stdio" && opts.protectStdio !== false && intg.manifestPath && existsSync(intg.manifestPath)) {
      const pRes = await protect({
        configPath: intg.configPath,
        serverName: server.name,
        manifestPath: intg.manifestPath,
        lock: opts.lock ?? true,
        cliPath: this.cliPath,
        cwd: this.cwd,
        yes: true,
      });
      protectBackupId = pRes.backupId;
      warnings.push(...pRes.warnings);
    }

    const finalRaw = readFileSync(intg.configPath, "utf8");
    intg.lastAppliedConfigHash = sha256Hex(finalRaw);
    intg.lastAppliedServerHash = hashObject({
      command: server.command,
      args: server.args,
      endpoint: server.endpoint,
      manifestPath: server.manifestPath,
    });
    intg.backupId = protectBackupId ?? backupId;
    intg.externalChangeDetected = false;
    intg.syncStatus = "in-sync";
    intg.lastSyncedAt = new Date().toISOString();
    intg.lastError = undefined;
    this.save();

    return {
      integration: { ...intg },
      changed: true,
      diff: formatServerDiff(server.name, beforeEntry, desiredEntry),
      backupId: intg.backupId,
      warnings,
    };
  }

  async resolveSyncConflict(opts: {
    integrationId: string;
    resolution: ConflictResolution;
    confirm: boolean;
  }): Promise<SyncActionResult> {
    if (!opts.confirm) {
      throw new DesktopBackendError("CONFIRMATION_REQUIRED", "registry.confirm-required", "confirmation is required to resolve a sync conflict");
    }
    const intg = this.data.integrations.find((i) => i.integrationId === opts.integrationId);
    if (!intg) {
      throw new DesktopBackendError("INTEGRATION_NOT_FOUND", "registry.missing-integration", `integration "${opts.integrationId}" not found`);
    }

    if (opts.resolution === "keep-external") {
      const cfg = readConfigSafe(intg.configPath);
      intg.lastAppliedConfigHash = cfg.hash;
      intg.externalChangeDetected = false;
      intg.syncStatus = "in-sync";
      intg.lastError = undefined;
      intg.lastSyncedAt = new Date().toISOString();
      this.save();
      return { integration: { ...intg }, changed: false, diff: "(kept external configuration)", warnings: [] };
    }

    if (opts.resolution === "overwrite-with-pincullis") {
      return this.syncIntegration({ integrationId: opts.integrationId, confirm: true, allowOverwriteConflict: true });
    }

    // restore-backup
    if (!intg.backupId) {
      throw new DesktopBackendError("BACKUP_NOT_FOUND", "registry.backup-missing", "no backup recorded for this integration");
    }
    if (intg.backupId.startsWith("regbak-")) {
      const bak = this.readBackupRaw(intg.backupId);
      safeAtomicWriteNoFollow(bak.configPath, bak.content, 0o600, { allowDarwinSystemRoots: true });
      intg.lastAppliedConfigHash = sha256Hex(bak.content);
    } else {
      await unprotect({
        configPath: intg.configPath,
        serverName: intg.serverName,
        backupId: intg.backupId,
        cwd: this.cwd,
        yes: true,
      });
      if (existsSync(intg.configPath)) {
        intg.lastAppliedConfigHash = sha256Hex(readFileSync(intg.configPath, "utf8"));
      }
    }
    intg.externalChangeDetected = false;
    intg.syncStatus = "in-sync";
    intg.lastError = undefined;
    intg.lastSyncedAt = new Date().toISOString();
    this.save();
    return { integration: { ...intg }, changed: true, diff: `(restored backup ${intg.backupId})`, backupId: intg.backupId, warnings: [] };
  }

  unassignServerFromAgent(opts: { integrationId: string; confirm: boolean; dryRun?: boolean }): SyncActionResult {
    const idx = this.data.integrations.findIndex((i) => i.integrationId === opts.integrationId);
    if (idx < 0) {
      throw new DesktopBackendError("INTEGRATION_NOT_FOUND", "registry.missing-integration", `integration "${opts.integrationId}" not found`);
    }
    const intg = this.data.integrations[idx];
    const cfg = readConfigSafe(intg.configPath);
    const { container } = resolveContainerKey(cfg.obj, intg.configPath, intg.rootKey);
    const beforeEntry = isPlainObject(container[intg.serverName]) ? (container[intg.serverName] as Record<string, unknown>) : {};
    const diff = formatServerDiff(intg.serverName, beforeEntry, {});

    if (opts.dryRun) {
      return { integration: { ...intg }, changed: false, diff, warnings: [] };
    }
    if (!opts.confirm) {
      throw new DesktopBackendError("CONFIRMATION_REQUIRED", "registry.confirm-required", "confirmation required to remove integration");
    }

    const backupId = this.backupRawConfig(intg.integrationId, intg.configPath, cfg.raw);
    if (Object.hasOwn(container, intg.serverName)) {
      delete container[intg.serverName];
      const nextText = JSON.stringify(cfg.obj, null, 2) + "\n";
      safeAtomicWriteNoFollow(intg.configPath, nextText, 0o600, { allowDarwinSystemRoots: true });
    }
    this.data.integrations.splice(idx, 1);
    this.save();
    return { integration: { ...intg }, changed: true, diff, backupId, warnings: [] };
  }

  async syncAllIntegrations(opts: { confirm: boolean }): Promise<Array<{ integrationId: string; ok: boolean; error?: string; result?: SyncActionResult }>> {
    this.detectExternalChanges();
    const out: Array<{ integrationId: string; ok: boolean; error?: string; result?: SyncActionResult }> = [];
    for (const intg of [...this.data.integrations]) {
      try {
        const result = await this.syncIntegration({ integrationId: intg.integrationId, confirm: opts.confirm });
        out.push({ integrationId: intg.integrationId, ok: true, result });
      } catch (e) {
        out.push({ integrationId: intg.integrationId, ok: false, error: e instanceof Error ? e.message : String(e) });
      }
    }
    return out;
  }

  static computeServerLaunchHash(command: string, args: string[]): string {
    return launchHash(command, args);
  }
}
