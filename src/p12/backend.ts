import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { z } from "zod";
import { readLock } from "../lock.js";
import { loadManifest } from "../manifest.js";
import { toolHash, type ToolDef } from "../pin.js";
import { detectCapabilities } from "../platform.js";
import { BACKUP_DIR_NAME, PINCULLIS_VERSION, type ProtectResult, type UnprotectResult } from "../protect.js";
import { safeReadFileNoFollow } from "../safefs.js";
import { AgentAdapterRegistry, type RawDiscoveredServerEntry } from "./adapters.js";
import { GatewaySupervisor, isNodeVersionCompatible } from "./gateway.js";
import {
  buildServerId,
  DesktopStateStore,
  importMcpConfiguration,
  inferMcpCategory,
  type ImportConfigurationResult,
} from "./mcp.js";
import { collectAuditStatus, collectSecurityEvents, exportEvidenceBundle } from "./monitoring.js";
import {
  categoryPolicyLimitations,
  generatePolicyFromPreset,
  PolicyHistoryStore,
  validatePolicyYaml,
  type GeneratedPolicyResult,
} from "./policy-editor.js";
import { SiemExporter, type SiemStatusSnapshot } from "./siem.js";
import { assessBypassPosture, isolateCredentialsFromConfig, SecretVaultStore, type BypassPostureReport } from "./bypass-mitigation.js";
import { ApprovalBroker, type ApprovalRecord, type ApprovalRequestInput, type ApprovalDecisionOutcome } from "./approvals.js";
import { CentralMcpRegistry, type ConflictResolution, type ReconcileRegistryResult, type RegistryIntegration, type RegistrySnapshot, type SyncActionResult, type SyncPreviewResult } from "./registry.js";
import {
  buildThreatDetectionSummary,
  evaluateProtectionGates,
  runSubsystemDiagnostics,
  type DiagnosticsReport,
  type ProtectionGateOverview,
  type ThreatDetectionSummary,
} from "./protection-gate.js";
import { defaultTransportRegistry, TransportRegistry } from "./transports.js";
import { ToolIntegrityStore, type ToolComparisonReport, type ToolPinRecord } from "./tool-integrity.js";
import { inspectMcpServerSecurity, type ServerSecurityInspection } from "./security-inspector.js";
import {
  checkVersionCompatibility,
  executeSkillIntent,
  PincullisSkillManager,
  type SkillCommandResult,
  type SkillStatusReport,
  type VersionCompatibilityReport,
} from "./skill-manager.js";
import { buildInterceptionCenterSnapshot, type InterceptionCenterSnapshot } from "./interception.js";
import {
  activateProtectionInputSchema,
  addCustomAgentInputSchema,
  addMcpServerInputSchema,
  checkForUpdatesInputSchema,
  deactivateProtectionInputSchema,
  DESKTOP_API_VERSION,
  DesktopBackendError,
  discoverAgentsInputSchema,
  exportEvidenceInputSchema,
  generatePolicyInputSchema,
  importMcpConfigInputSchema,
  inspectMcpServerInputSchema,
  previewConfigInputSchema,
  rollbackPolicyInputSchema,
  savePolicyInputSchema,
  securityEventQuerySchema,
  updateSettingsInputSchema,
  validatePolicyInputSchema,
  verifyProtectionInputSchema,
  type AgentRecord,
  type ApplicationInfo,
  type DesktopAuditStatus,
  type DesktopSettings,
  type DesktopState,
  type DiscoveredToolInfo,
  type EngineStatusSnapshot,
  type EvidenceExportResult,
  type GatewayStatusSnapshot,
  type McpServerRecord,
  type OverviewSnapshot,
  type PolicyHistoryEntry,
  type PolicyValidationResult,
  type SecurityEventPage,
  type SystemCheckResult,
  type UpdateCheckResult,
  type VerificationResult,
} from "./types.js";
import { verifyUpdateManifest } from "./updates.js";
import { verifyServerProtection } from "./verify.js";

export interface DesktopBackendOptions {
  stateDir?: string;
  cwd?: string;
  home?: string;
  cliPath?: string;
  defaultTimeoutMs?: number;
}

export function defaultDesktopStateDir(home: string = homedir()): string {
  if (process.platform === "darwin") return join(home, "Library", "Application Support", "Pincullis");
  if (process.platform === "win32" && process.env.APPDATA) return join(process.env.APPDATA, "Pincullis");
  return join(home, ".config", "pincullis");
}

function discoveredToolToToolDef(t: DiscoveredToolInfo): ToolDef {
  return {
    name: t.name,
    description: t.description,
    inputSchema: t.inputSchema ?? { required: t.requiredArgs, keys: t.inputSchemaKeys },
    ...(t.annotations !== undefined ? { annotations: t.annotations } : {}),
  };
}

function toolDefToDiscoveredTool(t: ToolDef): DiscoveredToolInfo {
  const schema = t.inputSchema && typeof t.inputSchema === "object" && !Array.isArray(t.inputSchema)
    ? (t.inputSchema as Record<string, unknown>)
    : undefined;
  const props = schema && schema.properties && typeof schema.properties === "object" && !Array.isArray(schema.properties)
    ? Object.keys(schema.properties as Record<string, unknown>)
    : [];
  const required = schema && Array.isArray(schema.required)
    ? schema.required.filter((x): x is string => typeof x === "string")
    : [];
  const annotations = t.annotations && typeof t.annotations === "object" && !Array.isArray(t.annotations)
    ? (t.annotations as Record<string, unknown>)
    : undefined;
  const desc = typeof t.description === "string" ? t.description : "";
  const combined = `${t.name} ${desc}`.toLowerCase();
  const riskHint: DiscoveredToolInfo["riskHint"] =
    /(delete|remove|drop|truncate|destroy|purge|rmdir|unlink|force.?push|reset.?hard)/.test(combined) ? "destructive"
    : /(exec|spawn|shell|command|terminal|run.?script|bash|powershell|eval)/.test(combined) ? "exec"
    : /(fetch|http|request|curl|browse|navigate|scrape|download|upload|url)/.test(combined) ? "network"
    : /(write|edit|append|create|update|insert|patch|move|copy|rename|commit|push|merge|post|put|set)/.test(combined) ? "write"
    : /(read|get|list|search|find|query|select|show|info|describe|inspect|tree|view|stat|cat)/.test(combined) ? "read"
    : "unknown";
  return {
    name: t.name,
    description: desc,
    inputSchemaKeys: props,
    requiredArgs: required,
    riskHint,
    ...(schema ? { inputSchema: schema } : {}),
    ...(annotations !== undefined ? { annotations } : {}),
  };
}

function loadToolsFromLock(manifestPath: string | undefined, serverNameHint?: string): DiscoveredToolInfo[] {
  if (!manifestPath || !existsSync(manifestPath)) return [];
  try {
    const manifest = loadManifest(manifestPath);
    const lock = readLock(manifest);
    const srvKey = serverNameHint && Object.hasOwn(lock.servers, serverNameHint)
      ? serverNameHint
      : Object.keys(lock.servers)[0];
    if (!srvKey || !lock.servers[srvKey]) return [];
    const out: DiscoveredToolInfo[] = [];
    for (const locked of Object.values(lock.servers[srvKey].tools)) {
      try {
        const def = JSON.parse(locked.definition) as ToolDef;
        if (def && typeof def.name === "string") out.push(toolDefToDiscoveredTool(def));
      } catch {
        // Ignore malformed locked tool definition.
      }
    }
    return out;
  } catch {
    return [];
  }
}

function parseOrThrow<T>(schema: z.ZodType<T>, input: unknown, rule: string): T {
  const res = schema.safeParse(input);
  if (!res.success) {
    throw new DesktopBackendError(
      "VALIDATION_ERROR",
      rule,
      res.error.issues.map((i) => `${i.path.join(".") || "input"}: ${i.message}`).join("; "),
    );
  }
  return res.data;
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new DesktopBackendError("TIMEOUT", "operation.timeout", `${label} timed out after ${timeoutMs}ms`)),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export class PincullisDesktopBackend {
  readonly stateDir: string;
  private readonly cwd: string;
  private readonly home: string;
  private readonly cliPath?: string;
  private readonly defaultTimeoutMs: number;
  private readonly startedAt = Date.now();
  private readonly stateStore: DesktopStateStore;
  private readonly policyHistory: PolicyHistoryStore;
  private readonly gateway: GatewaySupervisor;
  private readonly registry: CentralMcpRegistry;
  private readonly toolIntegrity: ToolIntegrityStore;
  private readonly skillManager: PincullisSkillManager;
  readonly approvals: ApprovalBroker;
  private readonly secretVault: SecretVaultStore;
  private readonly siem = new SiemExporter();
  private readonly adapters = new AgentAdapterRegistry();
  private readonly transports: TransportRegistry = defaultTransportRegistry;
  private state: DesktopState;
  private lastRawServers = new Map<string, RawDiscoveredServerEntry>();
  private lastAgents: AgentRecord[] = [];
  private lastServers: McpServerRecord[] = [];

  constructor(options: DesktopBackendOptions = {}) {
    this.home = options.home ?? homedir();
    this.cwd = options.cwd ?? process.cwd();
    this.stateDir = resolve(options.stateDir ?? defaultDesktopStateDir(this.home));
    this.cliPath = options.cliPath;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 20_000;
    this.stateStore = new DesktopStateStore(this.stateDir);
    this.policyHistory = new PolicyHistoryStore(this.stateDir);
    this.gateway = new GatewaySupervisor({ stateDir: this.stateDir });
    this.registry = new CentralMcpRegistry({ stateDir: this.stateDir, cliPath: this.cliPath, cwd: this.cwd });
    this.toolIntegrity = new ToolIntegrityStore(this.stateDir);
    this.skillManager = new PincullisSkillManager({ home: this.home });
    this.approvals = new ApprovalBroker({ stateDir: this.stateDir });
    this.secretVault = new SecretVaultStore(this.stateDir);
    this.state = this.stateStore.load();

    for (const custom of this.state.customAgents) {
      this.adapters.registerCustomAgent(custom);
    }
  }

  private persistState(): void {
    this.stateStore.save(this.state);
  }

  private collectManifestDirs(): { dirs: string[]; agentByDir: Map<string, string>; backupDirs: string[] } {
    const dirs = new Set<string>();
    const agentByDir = new Map<string, string>();
    const backupDirs = new Set<string>();
    for (const s of this.lastServers) {
      if (s.manifestPath) {
        const d = dirname(resolve(s.manifestPath));
        dirs.add(d);
        agentByDir.set(d, s.agentId);
      }
      if (s.configPath) {
        backupDirs.add(join(dirname(resolve(s.configPath)), BACKUP_DIR_NAME));
      }
    }
    for (const m of this.state.manualServers) {
      if (m.manifestPath) {
        const d = dirname(resolve(m.manifestPath));
        dirs.add(d);
        agentByDir.set(d, m.agentId);
      }
    }
    dirs.add(this.stateDir);
    return { dirs: [...dirs], agentByDir, backupDirs: [...backupDirs] };
  }

  private buildServerRecord(
    raw: RawDiscoveredServerEntry,
    displayName: string,
    verification?: VerificationResult,
    toolsOverride?: DiscoveredToolInfo[],
  ): McpServerRecord {
    const id = buildServerId(raw.agentId, raw.configPath, raw.name);
    const transportAdapter = this.transports.get(raw.transport);
    const verifiedTools = this.state.lastVerifiedToolsByServer?.[id];
    const manualTools = this.state.manualServers.find((m) => m.id === id)?.tools;
    const tools =
      toolsOverride ??
      (verifiedTools && verifiedTools.length > 0 ? verifiedTools : undefined) ??
      (manualTools && manualTools.length > 0 ? manualTools : undefined) ??
      loadToolsFromLock(raw.manifestPath, raw.manifestServer ?? raw.name);
    const category = inferMcpCategory({
      name: raw.name,
      command: raw.upstreamCommand ?? raw.command,
      args: raw.upstreamArgs ?? raw.args,
      endpoint: raw.endpoint,
      tools,
    });
    const prevVer = verification ?? this.state.lastVerificationByServer[id];
    const protectionStatus = prevVer
      ? prevVer.status
      : !transportAdapter.supportedForProtection
        ? "UNPROTECTED"
        : raw.behindPincullis
          ? "PARTIALLY_PROTECTED"
          : "UNPROTECTED";
    const statusReason = prevVer
      ? prevVer.reason
      : !transportAdapter.supportedForProtection
        ? `transport "${raw.transport}" is UNSUPPORTED / UNPROTECTED`
        : raw.behindPincullis
          ? "routed through `pincullis run`; run Verify Now to confirm live protection"
          : "direct upstream launch without Pincullis gateway";

    return {
      id,
      name: raw.name,
      category,
      agentId: raw.agentId,
      agentDisplayName: displayName,
      configPath: raw.configPath,
      configHash: raw.configHash,
      transport: raw.transport,
      transportSupportedForProtection: transportAdapter.supportedForProtection,
      command: raw.command,
      args: raw.args,
      upstreamCommand: raw.upstreamCommand,
      upstreamArgs: raw.upstreamArgs,
      endpoint: raw.endpoint,
      cwd: raw.cwd,
      envKeys: raw.envKeys,
      tools,
      behindPincullis: raw.behindPincullis,
      pinned: raw.pinned,
      locked: Boolean(prevVer?.checks.some((c) => c.id === "lock-valid" && c.status === "pass")),
      liveVerified: Boolean(prevVer?.checks.some((c) => c.id === "live-verify" && c.status === "pass")),
      manifestPath: raw.manifestPath,
      manifestServer: raw.manifestServer,
      protectionStatus,
      statusReason,
      policyStatus: raw.manifestPath && existsSync(raw.manifestPath) ? "configured" : "missing",
      lastVerifiedAt: prevVer?.verifiedAt,
      warnings: raw.warnings,
      knownLimitations: [...transportAdapter.knownLimitations, ...categoryPolicyLimitations(category)],
      source: "discovered",
    };
  }

  getApplicationInfo(): ApplicationInfo {
    return {
      name: "Pincullis Desktop",
      version: PINCULLIS_VERSION,
      apiVersion: DESKTOP_API_VERSION,
      platform: process.platform,
      arch: process.arch,
      nodeVersion: process.versions.node,
      stateDir: this.stateDir,
      codeSigningConfigured: Boolean(process.env.PINCULLIS_CODE_SIGNING_CONFIGURED === "1"),
      limitations: [
        "Direct external Streamable HTTP and legacy SSE endpoints remain UNPROTECTED unless routed through `pincullis proxy-http` / `proxy-sse`.",
        "P9 coordinator HTTP is for gateway-to-gateway coordination and is NOT remote MCP transport protection.",
        "Unattached CLI stdio proxies fail closed (`approval.unavailable`) when `approval.required: true` is configured without a live approval broker.",
        "Pincullis cannot prevent direct upstream bypass if an AI client launches an executable directly under the same OS user.",
      ],
    };
  }

  getSystemCheck(): SystemCheckResult {
    const caps = detectCapabilities();
    const nodeOk = isNodeVersionCompatible();
    const checks: SystemCheckResult["checks"] = [
      {
        id: "node-version",
        label: "Node.js runtime compatibility (>= 20)",
        status: nodeOk ? "pass" : "fail",
        detail: `Node.js ${process.versions.node}`,
      },
      {
        id: "os-platform",
        label: "Operating system & architecture",
        status: process.platform === "darwin" || process.platform === "win32" || process.platform === "linux" ? "pass" : "warn",
        detail: `${process.platform} / ${process.arch}`,
      },
      {
        id: "os-sandbox",
        label: "OS-level process sandbox",
        status: caps.osSandbox.available ? "pass" : "warn",
        detail: `${caps.osSandbox.backend}: ${caps.osSandbox.reason}`,
      },
      {
        id: "process-observer",
        label: "Process tree observer",
        status: caps.processObserver.available ? "pass" : "warn",
        detail: `${caps.processObserver.id}: ${caps.processObserver.reason}`,
      },
      {
        id: "kernel-nofollow",
        label: "Kernel O_NOFOLLOW protection",
        status: caps.kernelNoFollow ? "pass" : "warn",
        detail: caps.kernelNoFollow ? "available" : "unavailable on Windows; fallback checks active",
      },
      {
        id: "state-dir",
        label: "Desktop state directory",
        status: "pass",
        detail: this.stateDir,
      },
    ];
    return {
      ok: checks.every((c) => c.status !== "fail"),
      checkedAt: new Date().toISOString(),
      checks,
    };
  }

  getEngineStatus(): EngineStatusSnapshot {
    const caps = detectCapabilities();
    return {
      apiVersion: DESKTOP_API_VERSION,
      pincullisVersion: PINCULLIS_VERSION,
      nodeVersion: process.versions.node,
      nodeCompatible: isNodeVersionCompatible(),
      platform: process.platform,
      arch: process.arch,
      stateDir: this.stateDir,
      capabilities: {
        osSandbox: caps.osSandbox,
        processObserver: caps.processObserver,
        processIsolation: caps.processIsolation,
        jobObject: caps.jobObject,
        kernelNoFollow: caps.kernelNoFollow,
        symlinks: caps.symlinks,
        notes: caps.notes,
      },
      supportedTransports: this.transports.list(),
      uptimeMs: Date.now() - this.startedAt,
    };
  }

  getGatewayStatus(): GatewayStatusSnapshot {
    return this.gateway.getStatus();
  }

  startGatewayMonitor(): GatewayStatusSnapshot {
    this.gateway.startMonitor();
    return this.gateway.getStatus();
  }

  stopGatewayMonitor(): GatewayStatusSnapshot {
    this.gateway.stopMonitor();
    return this.gateway.getStatus();
  }

  async discoverAgents(rawInput: unknown = {}): Promise<{ agents: AgentRecord[]; servers: McpServerRecord[] }> {
    const input = parseOrThrow(discoverAgentsInputSchema, rawInput, "agents.discover.invalid");
    const ctx = {
      home: input.home ?? this.home,
      cwd: input.cwd ?? this.cwd,
      platform: process.platform,
      env: process.env,
    };
    const results = this.adapters.discoverAll(ctx);

    // Also inspect any extra user-supplied config paths via custom adapter.
    const extraPaths = [...new Set([...(input.extraPaths ?? []), ...this.state.settings.extraScanPaths])];
    const customAdapter = this.adapters.get("custom")!;
    const extraRawServers: RawDiscoveredServerEntry[] = [];
    for (const p of extraPaths) {
      if (!existsSync(p)) continue;
      const read = customAdapter.readServers(p);
      extraRawServers.push(...read.servers);
      const customRes = results.find((r) => r.record.id === "custom");
      if (customRes) {
        customRes.record.configFiles.push(read.config);
        customRes.servers.push(...read.servers);
      }
    }

    const rawMap = new Map<string, RawDiscoveredServerEntry>();
    const allServerRecords: McpServerRecord[] = [];
    const agents: AgentRecord[] = [];

    for (const item of results) {
      let prot = 0;
      let partial = 0;
      let unprot = 0;
      let unk = 0;
      for (const s of item.servers) {
        const rec = this.buildServerRecord(s, item.record.displayName);
        rawMap.set(rec.id, s);
        allServerRecords.push(rec);
        if (rec.protectionStatus === "PROTECTED") prot++;
        else if (rec.protectionStatus === "PARTIALLY_PROTECTED") partial++;
        else if (rec.protectionStatus === "UNPROTECTED") unprot++;
        else unk++;
      }
      agents.push({
        ...item.record,
        serverCount: item.servers.length,
        protectedCount: prot,
        partialCount: partial,
        unprotectedCount: unprot,
        unknownCount: unk,
      });
    }

    // Include manual/imported entries that do not correspond to a discovered config entry.
    for (const m of this.state.manualServers) {
      if (rawMap.has(m.id)) continue;
      const adapter = this.transports.get(m.transport);
      const ver = this.state.lastVerificationByServer[m.id];
      allServerRecords.push({
        id: m.id,
        name: m.name,
        category: m.category,
        agentId: m.agentId,
        agentDisplayName: this.adapters.get(m.agentId)?.displayName ?? m.agentId,
        configPath: m.configPath ?? "",
        transport: m.transport,
        transportSupportedForProtection: adapter.supportedForProtection,
        command: m.command,
        args: m.args,
        endpoint: m.endpoint,
        cwd: m.cwd,
        envKeys: m.envKeys,
        tools: m.tools,
        behindPincullis: false,
        pinned: false,
        locked: false,
        liveVerified: false,
        manifestPath: m.manifestPath,
        protectionStatus: ver?.status ?? (adapter.supportedForProtection ? "UNKNOWN" : "UNPROTECTED"),
        statusReason: ver?.reason ?? (adapter.supportedForProtection ? "not yet attached to an agent config or verified" : `transport "${m.transport}" is UNSUPPORTED / UNPROTECTED`),
        policyStatus: m.manifestPath && existsSync(m.manifestPath) ? "configured" : "missing",
        lastVerifiedAt: ver?.verifiedAt,
        warnings: [],
        knownLimitations: [...adapter.knownLimitations, ...categoryPolicyLimitations(m.category)],
        source: m.source,
      });
    }

    this.lastRawServers = rawMap;
    this.lastAgents = agents;
    this.lastServers = allServerRecords;
    this.state.lastDiscoveryAt = new Date().toISOString();
    // Non-destructively register discovered IDE configurations as drift-detection baselines.
    this.registry.reconcileDiscovered(allServerRecords);
    this.persistState();

    return { agents, servers: allServerRecords };
  }

  async listAgents(): Promise<AgentRecord[]> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    return this.lastAgents;
  }

  async addCustomAgent(rawInput: unknown): Promise<AgentRecord> {
    const input = parseOrThrow(addCustomAgentInputSchema, rawInput, "agents.custom.invalid");
    if (this.adapters.get(input.id) && input.id !== "custom") {
      throw new DesktopBackendError("AGENT_EXISTS", "agents.duplicate", `agent "${input.id}" is already registered`);
    }
    const def = {
      id: input.id,
      displayName: input.displayName,
      configPath: resolve(input.configPath),
      configFormat: input.configFormat,
      rootKey: input.rootKey,
      supportedTransports: input.supportedTransports,
    };
    this.adapters.registerCustomAgent(def);
    this.state.customAgents = [
      ...this.state.customAgents.filter((a) => a.id !== def.id),
      def,
    ];
    this.persistState();
    const { agents } = await this.discoverAgents();
    return agents.find((a) => a.id === def.id)!;
  }

  async listMcpServers(): Promise<McpServerRecord[]> {
    if (this.lastServers.length === 0) await this.discoverAgents();
    return this.lastServers;
  }

  async inspectMcpServer(rawInput: unknown): Promise<McpServerRecord & { probeError?: string }> {
    const input = parseOrThrow(inspectMcpServerInputSchema, rawInput, "mcp.inspect.invalid");
    if (this.lastServers.length === 0) await this.discoverAgents();

    let server: McpServerRecord | undefined;
    if (input.serverId) {
      server = this.lastServers.find((s) => s.id === input.serverId);
    } else if (input.configPath && input.serverName) {
      const rp = resolve(input.configPath);
      server = this.lastServers.find((s) => resolve(s.configPath) === rp && s.name === input.serverName);
    }

    if (!server) {
      throw new DesktopBackendError("SERVER_NOT_FOUND", "mcp.missing", "MCP server not found");
    }

    if (!input.probeLive) return server;

    const raw = this.lastRawServers.get(server.id);
    const transportAdapter = this.transports.get(server.transport);
    const probe = await transportAdapter.inspectLive(
      {
        transport: server.transport,
        command: raw?.upstreamCommand ?? server.command,
        args: raw?.upstreamArgs ?? server.args,
        cwd: server.cwd ?? (server.configPath ? dirname(server.configPath) : this.cwd),
        endpoint: server.endpoint,
        envKeys: server.envKeys,
      },
      input.timeoutMs,
    );

    if (probe.ok) {
      const updatedCategory = inferMcpCategory({
        name: server.name,
        command: server.upstreamCommand ?? server.command,
        args: server.upstreamArgs ?? server.args,
        endpoint: server.endpoint,
        tools: probe.tools,
      });
      const updated: McpServerRecord = {
        ...server,
        category: updatedCategory,
        tools: probe.tools,
        knownLimitations: [...transportAdapter.knownLimitations, ...categoryPolicyLimitations(updatedCategory)],
      };
      this.lastServers = this.lastServers.map((s) => (s.id === updated.id ? updated : s));
      return updated;
    }

    return { ...server, probeError: probe.error };
  }

  async addMcpServer(rawInput: unknown): Promise<{ server: McpServerRecord; validation: ReturnType<TransportRegistry["get"]> extends { validateConfig: (...a: never[]) => infer R } ? R : never; probeError?: string }> {
    const input = parseOrThrow(addMcpServerInputSchema, rawInput, "mcp.add.invalid");
    const adapter = this.transports.get(input.transport);
    const validation = adapter.validateConfig({
      transport: input.transport,
      command: input.command,
      args: input.args,
      cwd: input.cwd,
      endpoint: input.endpoint,
      envKeys: input.envKeys,
    });
    if (!validation.valid) {
      throw new DesktopBackendError(
        "SERVER_INVALID",
        "mcp.validation-failed",
        validation.errors.join("; "),
        { errors: validation.errors, warnings: validation.warnings },
      );
    }

    let tools: DiscoveredToolInfo[] = [];
    let probeError: string | undefined;
    if (input.probeLive && adapter.supportedForProtection) {
      const probe = await adapter.inspectLive(
        {
          transport: input.transport,
          command: input.command,
          args: input.args,
          cwd: input.cwd,
          envKeys: input.envKeys,
        },
        10_000,
      );
      if (probe.ok) tools = probe.tools;
      else probeError = probe.error;
    }

    const id = buildServerId(input.agentId, input.configPath, input.displayName);
    const category =
      input.category ??
      inferMcpCategory({
        name: input.displayName,
        command: input.command,
        args: input.args,
        endpoint: input.endpoint,
        tools,
      });

    const entry = {
      id,
      name: input.displayName,
      agentId: input.agentId,
      configPath: input.configPath ? resolve(input.configPath) : undefined,
      category,
      transport: input.transport,
      command: input.command,
      args: input.transport === "stdio" ? validation.redactedArgs ?? input.args : undefined,
      endpoint: validation.redactedEndpoint ?? input.endpoint,
      cwd: input.cwd,
      envKeys: input.envKeys,
      tools,
      source: "manual" as const,
      createdAt: new Date().toISOString(),
    };
    this.state.manualServers = [
      ...this.state.manualServers.filter((s) => s.id !== id),
      entry,
    ];
    this.persistState();
    await this.discoverAgents();
    const record = this.lastServers.find((s) => s.id === id)!;
    return { server: record, validation, ...(probeError ? { probeError } : {}) };
  }

  async importMcpConfiguration(rawInput: unknown): Promise<ImportConfigurationResult> {
    const input = parseOrThrow(importMcpConfigInputSchema, rawInput, "mcp.import.invalid");
    const existingNames = new Set(this.lastServers.map((s) => s.name.toLowerCase()));
    const result = importMcpConfiguration(input, existingNames, this.transports);

    if (!input.dryRun && result.errors.length === 0) {
      for (const s of result.servers) {
        if (s.errors.length > 0 || s.duplicate) continue;
        const id = buildServerId(input.agentId, result.sourcePath, s.name);
        this.state.manualServers.push({
          id,
          name: s.name,
          agentId: input.agentId,
          configPath: result.sourcePath,
          category: s.category,
          transport: s.transport,
          command: s.command,
          args: s.argsRedacted,
          endpoint: s.endpoint,
          envKeys: s.envKeys,
          tools: [],
          source: "imported",
          createdAt: new Date().toISOString(),
        });
      }
      this.persistState();
      await this.discoverAgents();
    }

    return result;
  }

  async previewConfiguration(rawInput: unknown): Promise<ProtectResult> {
    const input = parseOrThrow(previewConfigInputSchema, rawInput, "config.preview.invalid");
    const adapter = this.adapters.get("custom")!;
    return withTimeout(
      adapter.previewMigration({
        configPath: resolve(input.configPath),
        serverName: input.serverName,
        manifestPath: input.manifestPath ? resolve(input.manifestPath) : undefined,
        lock: input.lock,
        cliPath: this.cliPath,
        cwd: this.cwd,
      }),
      this.defaultTimeoutMs,
      "previewConfiguration",
    );
  }

  generatePolicy(rawInput: unknown): GeneratedPolicyResult {
    const input = parseOrThrow(generatePolicyInputSchema, rawInput, "policy.generate.invalid");
    return generatePolicyFromPreset({
      ...input,
      tools: input.tools.map((t) => ({ ...t, description: t.description ?? "" })),
    });
  }

  validatePolicy(rawInput: unknown): PolicyValidationResult {
    const input = parseOrThrow(validatePolicyInputSchema, rawInput, "policy.validate.invalid");
    return validatePolicyYaml(input.yaml, input.baseDir ?? this.cwd);
  }

  savePolicy(rawInput: unknown): PolicyHistoryEntry {
    const input = parseOrThrow(savePolicyInputSchema, rawInput, "policy.save.invalid");
    return this.policyHistory.savePolicyWithHistory(input.manifestPath, input.yaml, input.reason, input.preset);
  }

  getPolicyHistory(manifestPath?: string): PolicyHistoryEntry[] {
    return this.policyHistory.list(manifestPath);
  }

  rollbackPolicy(rawInput: unknown): PolicyHistoryEntry {
    const input = parseOrThrow(rollbackPolicyInputSchema, rawInput, "policy.rollback.invalid");
    return this.policyHistory.rollback(input.manifestPath, input.snapshotId);
  }

  async activateProtection(rawInput: unknown): Promise<ProtectResult> {
    const input = parseOrThrow(activateProtectionInputSchema, rawInput, "protection.activate.invalid");
    const adapter = this.adapters.get("custom")!;
    const res = await withTimeout(
      adapter.activateProtection({
        configPath: resolve(input.configPath),
        serverName: input.serverName,
        manifestPath: input.manifestPath ? resolve(input.manifestPath) : undefined,
        lock: input.lock,
        verify: input.verify,
        cliPath: input.cliPath ?? this.cliPath,
        cwd: this.cwd,
      }),
      60_000,
      "activateProtection",
    );
    await this.discoverAgents();
    return res;
  }

  async verifyProtection(rawInput: unknown = {}): Promise<VerificationResult[]> {
    const input = parseOrThrow(verifyProtectionInputSchema, rawInput, "protection.verify.invalid");
    await this.discoverAgents();

    let targets: McpServerRecord[] = this.lastServers;
    if (input.serverId) {
      targets = this.lastServers.filter((s) => s.id === input.serverId);
    } else if (input.configPath && input.serverName) {
      const rp = resolve(input.configPath);
      targets = this.lastServers.filter((s) => resolve(s.configPath) === rp && s.name === input.serverName);
    } else if (input.configPath) {
      const rp = resolve(input.configPath);
      targets = this.lastServers.filter((s) => resolve(s.configPath) === rp);
    }

    const results: VerificationResult[] = [];
    for (const s of targets) {
      const raw = this.lastRawServers.get(s.id);
      if (!raw) continue;
      const ver = await verifyServerProtection({
        serverId: s.id,
        entry: raw,
        live: input.live,
        timeoutMs: input.timeoutMs,
      });

      // Persist live-enumerated tool definitions & reconcile SHA-256 tool pins fail-closed.
      if (ver.liveChecked && ver.liveTools && ver.liveTools.length > 0) {
        const liveToolDefs = ver.liveTools as ToolDef[];
        this.state.lastVerifiedToolsByServer = this.state.lastVerifiedToolsByServer ?? {};
        this.state.lastVerifiedToolsByServer[s.id] = liveToolDefs.map(toolDefToDiscoveredTool);
        const identity = {
          serverId: s.id,
          serverName: s.name,
          transport: s.transport,
          command: s.upstreamCommand ?? s.command,
          args: s.upstreamArgs ?? s.args,
          endpoint: s.endpoint,
        };
        let pinReport = this.toolIntegrity.compareToolDefinitions(identity, liveToolDefs);
        if (!pinReport.storeIntegrityOk) {
          ver.status = "UNPROTECTED";
          ver.reason = pinReport.storeError ?? "tool-pins.json integrity check failed";
          ver.checks.push({
            id: "lock-valid",
            label: "Desktop tool-pin store integrity",
            status: "fail",
            detail: ver.reason,
            rule: "tool-integrity.store-tampered",
          });
        } else if (pinReport.summary.modified > 0) {
          for (const entry of pinReport.tools) {
            if (entry.status === "MODIFIED" || entry.status === "REQUIRES_REAPPROVAL") {
              this.approvals.invalidateForTool(s.name, entry.toolName, "Tool definition modified during live verification; previous approval invalidated");
            }
          }
          ver.status = "UNPROTECTED";
          ver.reason = `${pinReport.summary.modified} tool definition(s) differ from approved Desktop SHA-256 pins`;
          ver.checks.push({
            id: "lock-valid",
            label: "Desktop tool-pin integrity",
            status: "fail",
            detail: ver.reason,
            rule: "tool-integrity.modified",
          });
        } else if (ver.status === "PROTECTED" && raw.manifestPath && existsSync(raw.manifestPath)) {
          // Bootstrap initial Desktop SHA-256 pins ONLY for NEW tools already verified against
          // the user-approved pincullis.lock.json hash (never auto-approve MODIFIED tools).
          try {
            const manifest = loadManifest(raw.manifestPath);
            const lock = readLock(manifest);
            const mName = raw.manifestServer && Object.hasOwn(lock.servers, raw.manifestServer)
              ? raw.manifestServer
              : Object.hasOwn(lock.servers, s.name)
                ? s.name
                : Object.keys(lock.servers)[0];
            const lockedTools = mName ? lock.servers[mName]?.tools ?? {} : {};
            for (const entry of pinReport.tools) {
              if (entry.status !== "NEW") continue;
              const liveTool = liveToolDefs.find((t) => t.name === entry.toolName);
              const locked = Object.hasOwn(lockedTools, entry.toolName) ? lockedTools[entry.toolName] : undefined;
              if (liveTool && locked && toolHash(liveTool) === locked.hash) {
                this.toolIntegrity.approveToolDefinition({
                  identity,
                  tool: liveTool,
                  policyVersion: "1",
                  approvedBy: "verified-lockfile",
                  confirmed: true,
                });
              }
            }
            pinReport = this.toolIntegrity.compareToolDefinitions(identity, liveToolDefs);
          } catch {
            // Keep existing status if lockfile cannot be re-read for pin bootstrapping.
          }
        }
      }

      // Omit bulky liveTools array from persisted verification summary (stored in lastVerifiedToolsByServer).
      const { liveTools: _omitLiveTools, ...summaryVer } = ver;
      void _omitLiveTools;
      this.state.lastVerificationByServer[s.id] = summaryVer;
      results.push(summaryVer);
    }
    this.persistState();
    await this.discoverAgents();
    return results;
  }

  async deactivateProtection(rawInput: unknown): Promise<UnprotectResult> {
    const input = parseOrThrow(deactivateProtectionInputSchema, rawInput, "protection.deactivate.invalid");
    if (!input.dryRun && !input.confirm) {
      throw new DesktopBackendError(
        "CONFIRMATION_REQUIRED",
        "protection.confirm-required",
        "explicit user confirmation is required before restoring configuration",
      );
    }
    const adapter = this.adapters.get("custom")!;
    const res = await withTimeout(
      adapter.rollbackConfiguration({
        configPath: resolve(input.configPath),
        serverName: input.serverName,
        backupId: input.backupId,
        dryRun: input.dryRun,
        cwd: this.cwd,
      }),
      30_000,
      "deactivateProtection",
    );
    if (!input.dryRun) {
      await this.discoverAgents();
    }
    return res;
  }

  async restoreConfiguration(rawInput: unknown): Promise<UnprotectResult> {
    return this.deactivateProtection(rawInput);
  }

  getSecurityEvents(rawInput: unknown = {}): SecurityEventPage {
    const query = parseOrThrow(securityEventQuerySchema, rawInput, "events.query.invalid");
    const { dirs, agentByDir } = this.collectManifestDirs();
    return collectSecurityEvents(dirs, query, agentByDir);
  }

  getAuditStatus(): DesktopAuditStatus {
    const { dirs, backupDirs } = this.collectManifestDirs();
    const keyEnv = this.state.settings.auditKeyEnvName ?? "PINCULLIS_P10_AUDIT_KEY";
    const p10AuditKey = process.env[keyEnv];
    return collectAuditStatus(dirs, this.stateDir, {
      p10AuditKey,
      backupDirs,
      policyHistoryCount: this.policyHistory.list().length,
    });
  }

  async exportEvidence(rawInput: unknown): Promise<EvidenceExportResult> {
    const input = parseOrThrow(exportEvidenceInputSchema, rawInput, "evidence.export.invalid");
    return exportEvidenceBundle({
      outputPath: input.outputPath,
      format: input.format,
      manifestPath: input.manifestPath,
      auditPath: input.auditPath,
      runSuite: input.runSuite,
      cwd: this.cwd,
    });
  }

  checkForUpdates(rawInput: unknown = {}): UpdateCheckResult {
    const input = parseOrThrow(checkForUpdatesInputSchema, rawInput, "updates.check.invalid");
    return verifyUpdateManifest(input.manifestJson, input.trustedPublicKeyPem, {
      currentVersion: PINCULLIS_VERSION,
      platform: process.platform,
      arch: process.arch,
      codeSigningConfigured: Boolean(process.env.PINCULLIS_CODE_SIGNING_CONFIGURED === "1"),
    });
  }

  getRegistry(): RegistrySnapshot {
    this.registry.detectExternalChanges();
    return this.registry.getSnapshot();
  }

  async reconcileRegistry(): Promise<ReconcileRegistryResult> {
    if (this.lastServers.length === 0) {
      await this.discoverAgents();
    }
    const res = this.registry.reconcileDiscovered(this.lastServers);
    this.registry.detectExternalChanges();
    return { ...res, snapshot: this.registry.getSnapshot() };
  }

  assignServerToAgent(rawInput: unknown): RegistryIntegration {
    const schema = z.strictObject({
      serverId: z.string().min(1),
      agentId: z.string().min(1),
      configPath: z.string().min(1),
      rootKey: z.string().min(1).optional(),
      manifestPath: z.string().min(1).optional(),
    });
    const input = parseOrThrow(schema, rawInput, "registry.assign.invalid");
    const srv = this.lastServers.find((s) => s.id === input.serverId);
    if (srv && !this.registry.listServers().some((rs) => rs.id === srv.id)) {
      this.registry.upsertServer({
        id: srv.id,
        name: srv.name,
        category: srv.category,
        transport: srv.transport,
        command: srv.upstreamCommand ?? srv.command,
        args: srv.upstreamArgs ?? srv.args,
        endpoint: srv.endpoint,
        cwd: srv.cwd,
        envKeys: srv.envKeys,
        tools: srv.tools,
        manifestPath: input.manifestPath ?? srv.manifestPath,
      });
    }
    return this.registry.assignServerToAgent(input);
  }

  unassignServerFromAgent(rawInput: unknown): SyncActionResult {
    const schema = z.strictObject({
      integrationId: z.string().min(1),
      confirm: z.boolean().default(false),
      dryRun: z.boolean().default(false),
    });
    const input = parseOrThrow(schema, rawInput, "registry.unassign.invalid");
    return this.registry.unassignServerFromAgent(input);
  }

  previewSync(rawInput: unknown): SyncPreviewResult {
    const schema = z.strictObject({ integrationId: z.string().min(1) });
    const input = parseOrThrow(schema, rawInput, "registry.preview.invalid");
    return this.registry.previewSync(input.integrationId);
  }

  async syncIntegration(rawInput: unknown): Promise<SyncActionResult> {
    const schema = z.strictObject({
      integrationId: z.string().min(1),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
      allowOverwriteConflict: z.boolean().optional(),
      protectStdio: z.boolean().optional(),
      lock: z.boolean().optional(),
    });
    const input = parseOrThrow(schema, rawInput, "registry.sync.invalid");
    const res = await this.registry.syncIntegration(input);
    await this.discoverAgents();
    return res;
  }

  async syncAllIntegrations(rawInput: unknown): Promise<Array<{ integrationId: string; ok: boolean; error?: string; result?: SyncActionResult }>> {
    const schema = z.strictObject({
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "registry.sync-all.invalid");
    const res = await this.registry.syncAllIntegrations(input);
    await this.discoverAgents();
    return res;
  }

  detectExternalChanges(): RegistryIntegration[] {
    return this.registry.detectExternalChanges();
  }

  async resolveSyncConflict(rawInput: unknown): Promise<SyncActionResult> {
    const schema = z.strictObject({
      integrationId: z.string().min(1),
      resolution: z.enum(["keep-external", "overwrite-with-pincullis", "restore-backup"]),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "registry.resolve.invalid");
    const res = await this.registry.resolveSyncConflict({
      integrationId: input.integrationId,
      resolution: input.resolution as ConflictResolution,
      confirm: input.confirm,
    });
    await this.discoverAgents();
    return res;
  }

  listApprovals(rawInput?: unknown): ApprovalRecord[] {
    const schema = z.strictObject({ status: z.enum(["pending", "approved", "denied", "timeout"]).optional() }).default({});
    const input = parseOrThrow(schema, rawInput ?? {}, "approvals.list.invalid");
    return this.approvals.list(input);
  }

  decideApproval(rawInput: unknown): ApprovalRecord {
    const schema = z.strictObject({
      approvalId: z.string().min(1),
      decision: z.enum(["approve", "deny"]),
      expectedRequestHash: z.string().regex(/^[0-9a-f]{64}$/),
      expectedToolDefinitionHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
      note: z.string().max(256).optional(),
    });
    const input = parseOrThrow(schema, rawInput, "approvals.decide.invalid");
    return this.approvals.decide(input);
  }

  requestApprovalFromProxy(input: ApprovalRequestInput): Promise<ApprovalDecisionOutcome> {
    return this.approvals.requestApproval(input);
  }

  async assessBypassPosture(): Promise<BypassPostureReport> {
    if (this.lastServers.length === 0) await this.discoverAgents();
    return assessBypassPosture(this.lastServers, {
      registry: this.registry.getSnapshot(),
      checkRunningProcesses: true,
    });
  }

  isolateServerCredentials(rawInput: unknown): { refId: string; isolatedKeys: string[]; vaultPath: string } {
    const schema = z.strictObject({
      configPath: z.string().min(1),
      serverName: z.string().min(1),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "bypass.isolate.invalid");
    return isolateCredentialsFromConfig(input.configPath, input.serverName, this.secretVault);
  }

  getSiemStatus(): SiemStatusSnapshot {
    return this.siem.getStatus();
  }

  configureSiem(rawInput: unknown): SiemStatusSnapshot {
    return this.siem.configure(rawInput);
  }

  async flushSiem(): Promise<SiemStatusSnapshot> {
    const events = this.getSecurityEvents({ limit: 200, offset: 0 }).events;
    for (const ev of events) this.siem.enqueue(ev);
    return this.siem.flush();
  }

  async evaluateProtectionGates(): Promise<ProtectionGateOverview> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    const bypass = await this.assessBypassPosture();
    const toolReports = this.lastServers.map((server) =>
      this.toolIntegrity.compareToolDefinitions(
        {
          serverId: server.id,
          serverName: server.name,
          transport: server.transport,
          command: server.upstreamCommand ?? server.command,
          args: server.upstreamArgs ?? server.args,
          endpoint: server.endpoint,
        },
        server.tools.map(discoveredToolToToolDef),
      ),
    );
    return evaluateProtectionGates({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: Boolean(this.state.emergencyShutdown),
      emergencyReason: this.state.emergencyReason,
      revokedServerIds: new Set(this.state.revokedServerIds ?? []),
      agents: this.lastAgents,
      servers: this.lastServers,
      registry: this.registry.getSnapshot(),
      gateway: this.getGatewayStatus(),
      audit: this.getAuditStatus(),
      bypass,
      toolReports,
    });
  }

  emergencyShutdown(rawInput?: unknown): { emergencyShutdown: boolean; emergencyReason: string; deniedApprovals: boolean } {
    const schema = z.strictObject({
      reason: z.string().min(1).max(512).default("Manual emergency shutdown triggered from Control Center"),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "gate.emergency-shutdown.invalid");
    this.state.emergencyShutdown = true;
    this.state.emergencyReason = input.reason;
    this.approvals.closeAllAsDenied();
    this.gateway.stopMonitor();
    this.persistState();
    return {
      emergencyShutdown: true,
      emergencyReason: input.reason,
      deniedApprovals: true,
    };
  }

  clearEmergencyShutdown(rawInput?: unknown): { emergencyShutdown: boolean; note: string } {
    const schema = z.strictObject({
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    parseOrThrow(schema, rawInput, "gate.clear-lockdown.invalid");
    this.state.emergencyShutdown = false;
    this.state.emergencyReason = undefined;
    // Require fresh verification after leaving lockdown — never keep stale PROTECTED badges.
    this.state.lastVerificationByServer = {};
    this.persistState();
    return {
      emergencyShutdown: false,
      note: "Emergency lockdown cleared. Cached verifications reset; run Verify All to confirm protection.",
    };
  }

  revokeIntegrationAuthorization(rawInput: unknown): { serverId: string; revoked: boolean } {
    const schema = z.strictObject({
      serverId: z.string().min(1).max(512),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "gate.revoke.invalid");
    const next = new Set(this.state.revokedServerIds ?? []);
    next.add(input.serverId);
    this.state.revokedServerIds = [...next];
    delete this.state.lastVerificationByServer[input.serverId];
    this.persistState();
    return { serverId: input.serverId, revoked: true };
  }

  restoreIntegrationAuthorization(rawInput: unknown): { serverId: string; revoked: boolean; note: string } {
    const schema = z.strictObject({
      serverId: z.string().min(1).max(512),
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    const input = parseOrThrow(schema, rawInput, "gate.restore.invalid");
    this.state.revokedServerIds = (this.state.revokedServerIds ?? []).filter((id) => id !== input.serverId);
    this.persistState();
    return {
      serverId: input.serverId,
      revoked: false,
      note: "Authorization restored. Run live verification before treating this integration as PROTECTED.",
    };
  }

  async runDiagnostics(): Promise<DiagnosticsReport> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    return runSubsystemDiagnostics({
      backendReady: true,
      ipcReady: true,
      emergencyShutdown: Boolean(this.state.emergencyShutdown),
      emergencyReason: this.state.emergencyReason,
      agents: this.lastAgents,
      servers: this.lastServers,
      registry: this.registry.getSnapshot(),
      gateway: this.getGatewayStatus(),
      audit: this.getAuditStatus(),
      siem: this.getSiemStatus(),
      stateDir: this.stateDir,
      transports: this.transports.list(),
    });
  }

  async runRecoveryAction(rawInput: unknown): Promise<{ action: string; ok: boolean; detail: string }> {
    const schema = z.strictObject({
      action: z.enum([
        "restart-gateway-monitor",
        "rediscover-agents",
        "revalidate-policies",
        "reconcile-registry",
        "reverify-all",
      ]),
    });
    const input = parseOrThrow(schema, rawInput, "diagnostics.recovery.invalid");
    if (input.action === "restart-gateway-monitor") {
      this.gateway.stopMonitor();
      this.gateway.startMonitor();
      const gw = this.gateway.getStatus();
      return { action: input.action, ok: gw.healthy, detail: `Gateway monitor restarted (healthy=${gw.healthy})` };
    }
    if (input.action === "rediscover-agents") {
      const res = await this.discoverAgents({});
      return { action: input.action, ok: true, detail: `Rediscovered ${res.agents.length} agent(s) and ${res.servers.length} server(s)` };
    }
    if (input.action === "revalidate-policies") {
      let valid = 0;
      let invalid = 0;
      for (const s of this.lastServers) {
        if (!s.manifestPath) continue;
        try {
          if (!existsSync(s.manifestPath)) {
            invalid++;
            continue;
          }
          const raw = safeReadFileNoFollow(s.manifestPath!, { allowDarwinSystemRoots: true, maxBytes: 2 * 1024 * 1024 });
          if (validatePolicyYaml(raw).valid) valid++;
          else invalid++;
        } catch {
          invalid++;
        }
      }
      return {
        action: input.action,
        ok: invalid === 0,
        detail: `Validated ${valid + invalid} manifest(s): ${valid} valid, ${invalid} invalid (no policies weakened)`,
      };
    }
    if (input.action === "reconcile-registry") {
      const rec = await this.reconcileRegistry();
      const drifted = rec.snapshot.integrations.filter((i) => i.externalChangeDetected || i.syncStatus === "conflict").length;
      return {
        action: input.action,
        ok: true,
        detail: `Reconciled registry (+${rec.importedServers} server(s), +${rec.importedIntegrations} baseline(s)); ${rec.totalIntegrations} tracked, ${drifted} conflict(s)/drift detected`,
      };
    }
    const ver = await this.verifyProtection({ live: false });
    return { action: input.action, ok: true, detail: `Re-verified ${ver.length} integration(s) (no policies weakened)` };
  }

  async getThreatDetectionSummary(): Promise<ThreatDetectionSummary> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    const events = this.getSecurityEvents({ limit: 500, offset: 0 }).events;
    const bypass = await this.assessBypassPosture();
    const pendingApprovals = this.approvals.list({ status: "pending" }).length;
    return buildThreatDetectionSummary({
      events,
      bypass,
      registry: this.registry.getSnapshot(),
      revokedServerIds: new Set(this.state.revokedServerIds ?? []),
      pendingApprovals,
    });
  }

  private async resolveServerById(serverId?: string): Promise<McpServerRecord> {
    if (this.lastServers.length === 0) await this.discoverAgents();
    const target = serverId
      ? this.lastServers.find((s) => s.id === serverId || s.name === serverId)
      : this.lastServers[0];
    if (!target) {
      throw new DesktopBackendError("NOT_FOUND", "server.not-found", serverId ? `MCP server "${serverId}" not found` : "No MCP servers discovered");
    }
    return target;
  }

  async inspectServerSecurity(rawInput: unknown = {}): Promise<ServerSecurityInspection> {
    const schema = z.strictObject({ serverId: z.string().min(1).max(512).optional() }).default({});
    const input = parseOrThrow(schema, rawInput ?? {}, "inspector.invalid");
    const server = await this.resolveServerById(input.serverId);
    const pinReport = this.toolIntegrity.compareToolDefinitions(
      {
        serverId: server.id,
        serverName: server.name,
        transport: server.transport,
        command: server.upstreamCommand ?? server.command,
        args: server.upstreamArgs ?? server.args,
        endpoint: server.endpoint,
      },
      server.tools.map(discoveredToolToToolDef),
    );
    return inspectMcpServerSecurity(server, pinReport);
  }

  async compareToolDefinitions(rawInput: unknown = {}): Promise<ToolComparisonReport> {
    const schema = z.strictObject({ serverId: z.string().min(1).max(512).optional() }).default({});
    const input = parseOrThrow(schema, rawInput ?? {}, "tool-integrity.compare.invalid");
    const server = await this.resolveServerById(input.serverId);
    const report = this.toolIntegrity.compareToolDefinitions(
      {
        serverId: server.id,
        serverName: server.name,
        transport: server.transport,
        command: server.upstreamCommand ?? server.command,
        args: server.upstreamArgs ?? server.args,
        endpoint: server.endpoint,
      },
      server.tools.map(discoveredToolToToolDef),
    );
    // Invalidate any pending approvals bound to a tool whose definition changed.
    for (const entry of report.tools) {
      if (entry.status === "MODIFIED" || entry.status === "REQUIRES_REAPPROVAL") {
        this.approvals.invalidateForTool(server.name, entry.toolName, "Tool definition modified; previous approval invalidated");
      }
    }
    return report;
  }

  async approveToolDefinition(rawInput: unknown): Promise<ToolPinRecord> {
    const schema = z.strictObject({
      serverId: z.string().min(1).max(512),
      toolName: z.string().min(1).max(256),
      policyVersion: z.string().min(1).max(64).default("1"),
      confirmed: z.boolean(),
    });
    const input = parseOrThrow(schema, rawInput, "tool-integrity.approve.invalid");
    const server = await this.resolveServerById(input.serverId);
    const tool = server.tools.find((t) => t.name === input.toolName);
    if (!tool) {
      throw new DesktopBackendError("NOT_FOUND", "tool-integrity.tool-not-found", `Tool "${input.toolName}" not found on server "${server.name}"`);
    }
    return this.toolIntegrity.approveToolDefinition({
      identity: {
        serverId: server.id,
        serverName: server.name,
        transport: server.transport,
        command: server.upstreamCommand ?? server.command,
        args: server.upstreamArgs ?? server.args,
        endpoint: server.endpoint,
      },
      tool: discoveredToolToToolDef(tool),
      policyVersion: input.policyVersion,
      approvedBy: "desktop-user",
      confirmed: input.confirmed,
    });
  }

  listToolPins(rawInput: unknown = {}): { storeIntegrityOk: boolean; storeError?: string; pins: ToolPinRecord[] } {
    const schema = z.strictObject({ serverId: z.string().min(1).max(512).optional() }).default({});
    const input = parseOrThrow(schema, rawInput ?? {}, "tool-integrity.list.invalid");
    return this.toolIntegrity.listToolPins(input.serverId);
  }

  getSkillStatus(): SkillStatusReport {
    return this.skillManager.getStatus();
  }

  installSkill(rawInput: unknown): { results: Array<{ hostId: string; displayName: string; path: string; backupPath?: string; version: string }> } {
    const schema = z.strictObject({
      hostId: z.enum(["all", "antigravity", "cursor", "claude-desktop", "claude", "vscode"]).default("all"),
      confirm: z.boolean(),
    });
    const input = parseOrThrow(schema, rawInput, "skill.install.invalid");
    return this.skillManager.install(input.hostId, input.confirm);
  }

  removeSkill(rawInput: unknown): { results: Array<{ hostId: string; removed: boolean; path: string }> } {
    const schema = z.strictObject({
      hostId: z.enum(["all", "antigravity", "cursor", "claude-desktop", "claude", "vscode"]).default("all"),
      confirm: z.boolean(),
    });
    const input = parseOrThrow(schema, rawInput, "skill.remove.invalid");
    return this.skillManager.remove(input.hostId, input.confirm);
  }

  async runSkillCommand(rawInput: unknown): Promise<SkillCommandResult> {
    const schema = z.strictObject({
      command: z.string().min(1).max(512),
      confirm: z.boolean().default(false),
    });
    const input = parseOrThrow(schema, rawInput, "skill.run.invalid");
    return executeSkillIntent(this, input.command, { confirm: input.confirm });
  }

  checkVersionCompatibility(rawInput: unknown = {}): VersionCompatibilityReport {
    const schema = z
      .strictObject({
        skillVersion: z.string().max(64).optional(),
        minEngineVersion: z.string().max(64).optional(),
        desktopVersion: z.string().max(64).optional(),
      })
      .default({});
    const input = parseOrThrow(schema, rawInput ?? {}, "compat.check.invalid");
    return checkVersionCompatibility({
      engineVersion: PINCULLIS_VERSION,
      desktopVersion: input.desktopVersion ?? PINCULLIS_VERSION,
      skillVersion: input.skillVersion ?? this.skillManager.getStatus().packageVersion,
      minEngineVersion: input.minEngineVersion,
    });
  }

  async getInterceptionCenter(): Promise<InterceptionCenterSnapshot> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    const events = this.getSecurityEvents({ limit: 250, offset: 0 }).events;
    const approvals = this.approvals.list({});
    const bypass = await this.assessBypassPosture();
    const toolReports = this.lastServers.map((server) => {
      const report = this.toolIntegrity.compareToolDefinitions(
        {
          serverId: server.id,
          serverName: server.name,
          transport: server.transport,
          command: server.upstreamCommand ?? server.command,
          args: server.upstreamArgs ?? server.args,
          endpoint: server.endpoint,
        },
        server.tools.map(discoveredToolToToolDef),
      );
      for (const entry of report.tools) {
        if (entry.status === "MODIFIED" || entry.status === "REQUIRES_REAPPROVAL") {
          this.approvals.invalidateForTool(server.name, entry.toolName, "Tool definition modified; previous approval invalidated");
        }
      }
      return report;
    });
    return buildInterceptionCenterSnapshot({
      events,
      approvals,
      servers: this.lastServers,
      toolReports,
      registry: this.registry.getSnapshot(),
      bypass,
      emergencyShutdown: Boolean(this.state.emergencyShutdown),
      emergencyReason: this.state.emergencyReason,
    });
  }

  resetSettingsToDefaults(rawInput: unknown): DesktopSettings {
    const schema = z.strictObject({
      confirm: z.boolean().refine((v) => v === true, "explicit confirmation required"),
    });
    parseOrThrow(schema, rawInput, "settings.reset.invalid");
    this.state.settings = {
      ...this.state.settings,
      theme: "dark",
      minimizeToTray: false,
      autoCheckUpdates: false,
      defaultPolicyPreset: "strict",
      advancedMode: false,
      auditKeyEnvName: "PINCULLIS_P10_AUDIT_KEY",
    };
    this.persistState();
    return { ...this.state.settings };
  }

  getSettings(): DesktopSettings {
    return { ...this.state.settings };
  }

  updateSettings(rawInput: unknown): DesktopSettings {
    const patch = parseOrThrow(updateSettingsInputSchema, rawInput, "settings.update.invalid");
    this.state.settings = { ...this.state.settings, ...patch };
    this.persistState();
    return { ...this.state.settings };
  }

  async getOverview(): Promise<OverviewSnapshot> {
    if (this.lastAgents.length === 0) await this.discoverAgents();
    const gw = this.getGatewayStatus();
    const events = this.getSecurityEvents({ limit: 500, offset: 0 });
    const audit = this.getAuditStatus();

    const protectedServers = this.lastServers.filter((s) => s.protectionStatus === "PROTECTED").length;
    const partiallyProtectedServers = this.lastServers.filter((s) => s.protectionStatus === "PARTIALLY_PROTECTED").length;
    const unprotectedServers = this.lastServers.filter((s) => s.protectionStatus === "UNPROTECTED").length;
    const unknownServers = this.lastServers.filter((s) => s.protectionStatus === "UNKNOWN").length;
    const lastVerificationAt = this.lastServers
      .map((s) => s.lastVerifiedAt)
      .filter((v): v is string => Boolean(v))
      .sort()
      .pop();

    return {
      version: PINCULLIS_VERSION,
      gatewayHealthy: gw.healthy,
      discoveredIdeCount: this.lastAgents.filter((a) => a.installed && !a.custom).length,
      connectedAgentCount: this.lastAgents.filter((a) => a.serverCount > 0).length,
      mcpServerCount: this.lastServers.length,
      protectedServers,
      partiallyProtectedServers,
      unprotectedServers,
      unknownServers,
      securityEventCount: events.total,
      blockedRequestCount: events.events.filter((e) => e.decision === "block").length,
      policyViolationCount: events.events.filter((e) => e.decision === "block" && /deny\.|allow\.|traversal|protected|secret/.test(e.rule)).length,
      lastVerificationAt,
      auditHealthy: audit.healthy,
      firstRunCompleted: this.state.settings.firstRunCompleted,
    };
  }

  async dispatch(method: string, params: unknown): Promise<unknown> {
    switch (method) {
      case "getApplicationInfo":
        return this.getApplicationInfo();
      case "getSystemCheck":
        return this.getSystemCheck();
      case "getEngineStatus":
        return this.getEngineStatus();
      case "getGatewayStatus":
        return this.getGatewayStatus();
      case "startGatewayMonitor":
        return this.startGatewayMonitor();
      case "stopGatewayMonitor":
        return this.stopGatewayMonitor();
      case "getOverview":
        return this.getOverview();
      case "discoverAgents":
        return this.discoverAgents(params);
      case "listAgents":
        return this.listAgents();
      case "addCustomAgent":
        return this.addCustomAgent(params);
      case "listMcpServers":
        return this.listMcpServers();
      case "inspectMcpServer":
        return this.inspectMcpServer(params);
      case "addMcpServer":
        return this.addMcpServer(params);
      case "importMcpConfiguration":
        return this.importMcpConfiguration(params);
      case "previewConfiguration":
        return this.previewConfiguration(params);
      case "generatePolicy":
        return this.generatePolicy(params);
      case "validatePolicy":
        return this.validatePolicy(params);
      case "savePolicy":
        return this.savePolicy(params);
      case "getPolicyHistory":
        return this.getPolicyHistory(typeof params === "object" && params !== null && "manifestPath" in params ? String((params as { manifestPath?: unknown }).manifestPath ?? "") || undefined : undefined);
      case "rollbackPolicy":
        return this.rollbackPolicy(params);
      case "activateProtection":
        return this.activateProtection(params);
      case "verifyProtection":
        return this.verifyProtection(params);
      case "deactivateProtection":
        return this.deactivateProtection(params);
      case "restoreConfiguration":
        return this.restoreConfiguration(params);
      case "getSecurityEvents":
        return this.getSecurityEvents(params);
      case "getAuditStatus":
        return this.getAuditStatus();
      case "exportEvidence":
        return this.exportEvidence(params);
      case "checkForUpdates":
        return this.checkForUpdates(params);
      case "getSettings":
        return this.getSettings();
      case "updateSettings":
        return this.updateSettings(params);
      case "getRegistry":
        return this.getRegistry();
      case "assignServerToAgent":
        return this.assignServerToAgent(params);
      case "unassignServerFromAgent":
        return this.unassignServerFromAgent(params);
      case "previewSync":
        return this.previewSync(params);
      case "syncIntegration":
        return this.syncIntegration(params);
      case "syncAllIntegrations":
        return this.syncAllIntegrations(params);
      case "detectExternalChanges":
        return this.detectExternalChanges();
      case "resolveSyncConflict":
        return this.resolveSyncConflict(params);
      case "listApprovals":
        return this.listApprovals(params);
      case "decideApproval":
        return this.decideApproval(params);
      case "assessBypassPosture":
        return this.assessBypassPosture();
      case "isolateServerCredentials":
        return this.isolateServerCredentials(params);
      case "getSiemStatus":
        return this.getSiemStatus();
      case "configureSiem":
        return this.configureSiem(params);
      case "flushSiem":
        return this.flushSiem();
      case "evaluateProtectionGates":
        return this.evaluateProtectionGates();
      case "emergencyShutdown":
        return this.emergencyShutdown(params);
      case "clearEmergencyShutdown":
        return this.clearEmergencyShutdown(params);
      case "revokeIntegrationAuthorization":
        return this.revokeIntegrationAuthorization(params);
      case "restoreIntegrationAuthorization":
        return this.restoreIntegrationAuthorization(params);
      case "runDiagnostics":
        return this.runDiagnostics();
      case "runRecoveryAction":
        return this.runRecoveryAction(params);
      case "getThreatDetectionSummary":
        return this.getThreatDetectionSummary();
      case "inspectServerSecurity":
        return this.inspectServerSecurity(params);
      case "compareToolDefinitions":
        return this.compareToolDefinitions(params);
      case "approveToolDefinition":
        return this.approveToolDefinition(params);
      case "listToolPins":
        return this.listToolPins(params);
      case "getSkillStatus":
        return this.getSkillStatus();
      case "installSkill":
        return this.installSkill(params);
      case "removeSkill":
        return this.removeSkill(params);
      case "runSkillCommand":
        return this.runSkillCommand(params);
      case "checkVersionCompatibility":
        return this.checkVersionCompatibility(params);
      case "getInterceptionCenter":
        return this.getInterceptionCenter();
      case "resetSettingsToDefaults":
        return this.resetSettingsToDefaults(params);
      case "reconcileRegistry":
        return this.reconcileRegistry();
      default:
        throw new DesktopBackendError("METHOD_NOT_ALLOWED", "rpc.unknown-method", `unsupported management method "${method}"`);
    }
  }

  async shutdown(): Promise<void> {
    this.approvals.closeAllAsDenied();
    await this.gateway.shutdown();
    this.persistState();
  }
}
