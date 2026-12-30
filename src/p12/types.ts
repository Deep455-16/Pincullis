import { z } from "zod";

export const DESKTOP_API_VERSION = "1.0.0" as const;

export const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
export const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

export class DesktopBackendError extends Error {
  constructor(
    public readonly code: string,
    public readonly rule: string,
    message: string,
    public readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "DesktopBackendError";
  }

  toJSON(): { code: string; rule: string; message: string; details?: Record<string, unknown> } {
    return {
      code: this.code,
      rule: this.rule,
      message: this.message,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export const safeString = (maxLen = 4096) =>
  z
    .string()
    .max(maxLen)
    .refine((v) => !CONTROL_CHAR_RE.test(v), "string contains forbidden control characters");

export const nonEmptySafeString = (maxLen = 4096) =>
  z
    .string()
    .min(1)
    .max(maxLen)
    .refine((v) => !CONTROL_CHAR_RE.test(v), "string contains forbidden control characters");

export const safeEnvKeySchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "invalid environment variable name");

export const desktopProtectionStatusSchema = z.enum([
  "PROTECTED",
  "PARTIALLY_PROTECTED",
  "UNPROTECTED",
  "UNKNOWN",
]);
export type DesktopProtectionStatus = z.infer<typeof desktopProtectionStatusSchema>;

export const builtInAgentIdSchema = z.enum([
  "antigravity",
  "cursor",
  "claude-desktop",
  "vscode",
  "custom",
]);
export type BuiltInAgentId = z.infer<typeof builtInAgentIdSchema>;
export type AgentId = BuiltInAgentId | (string & {});

export const mcpCategorySchema = z.enum([
  "filesystem",
  "browser",
  "database",
  "github",
  "git",
  "cloud",
  "terminal",
  "api-http",
  "custom",
]);
export type McpCategory = z.infer<typeof mcpCategorySchema>;

export const mcpTransportTypeSchema = z.enum([
  "stdio",
  "streamable-http",
  "sse",
  "unknown",
]);
export type McpTransportType = z.infer<typeof mcpTransportTypeSchema>;

export const policyPresetIdSchema = z.enum([
  "strict",
  "balanced",
  "development",
  "read-only",
  "custom",
]);
export type PolicyPresetId = z.infer<typeof policyPresetIdSchema>;

export interface DiscoveredToolInfo {
  name: string;
  description: string;
  inputSchemaKeys: string[];
  requiredArgs: string[];
  riskHint: "read" | "write" | "destructive" | "network" | "exec" | "unknown";
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface DiscoveredConfigFile {
  path: string;
  exists: boolean;
  readable: boolean;
  parseError?: string;
  configHash?: string;
  serverCount: number;
  warnings: string[];
  configFormat: "json-mcpServers" | "json-servers" | "yaml-manifest" | "custom-json";
}

export interface AgentRecord {
  id: AgentId;
  displayName: string;
  supportedPlatforms: NodeJS.Platform[];
  supportedTransports: McpTransportType[];
  configFormat: string;
  installed: boolean;
  installEvidence: string;
  configFiles: DiscoveredConfigFile[];
  serverCount: number;
  protectedCount: number;
  partialCount: number;
  unprotectedCount: number;
  unknownCount: number;
  knownLimitations: string[];
  custom: boolean;
}

export interface McpServerRecord {
  id: string;
  name: string;
  category: McpCategory;
  agentId: AgentId;
  agentDisplayName: string;
  configPath: string;
  configHash?: string;
  transport: McpTransportType;
  transportSupportedForProtection: boolean;
  command?: string;
  args?: string[];
  upstreamCommand?: string;
  upstreamArgs?: string[];
  endpoint?: string;
  cwd?: string;
  envKeys: string[];
  tools: DiscoveredToolInfo[];
  behindPincullis: boolean;
  pinned: boolean;
  locked: boolean;
  liveVerified: boolean;
  manifestPath?: string;
  manifestServer?: string;
  protectionStatus: DesktopProtectionStatus;
  statusReason: string;
  policyStatus: "configured" | "missing" | "invalid" | "unverified";
  lastVerifiedAt?: string;
  warnings: string[];
  knownLimitations: string[];
  source: "discovered" | "manual" | "imported";
}

export interface VisualToolPolicy {
  name: string;
  description?: string;
  enabled: boolean;
  accessLevel: "read" | "write" | "destructive" | "custom" | "denied";
  pathArgs: string[];
  urlArgs: string[];
  args: string[];
  allowPaths: string[];
  denyPaths: string[];
  allowHosts: string[];
  denyHosts: string[];
  argRules?: Record<
    string,
    {
      type?: "string" | "number" | "boolean" | "array" | "object";
      max_length?: number;
      max_depth?: number;
      pattern?: string;
      deny_patterns?: string[];
    }
  >;
}

export interface VisualServerPolicy {
  serverName: string;
  command: string;
  args: string[];
  envAllow: string[];
  category: McpCategory;
  preset: PolicyPresetId;
  sandboxMode?: "auto" | "required" | "off";
  sandboxNetwork?: "auto" | "allow" | "deny";
  tools: VisualToolPolicy[];
  interactiveApprovalsSupported: false;
  interactiveApprovalsNote: string;
  categoryLimitations: string[];
}

export interface PolicyConflict {
  severity: "high" | "medium" | "low";
  rule: string;
  tool?: string;
  message: string;
  remediation: string;
}

export interface PolicyValidationResult {
  valid: boolean;
  schemaErrors: string[];
  conflicts: PolicyConflict[];
  warnings: string[];
  yaml?: string;
}

export interface PolicyHistoryEntry {
  snapshotId: string;
  createdAt: string;
  manifestPath: string;
  sha256: string;
  preset?: PolicyPresetId;
  serverNames: string[];
  reason: string;
}

export interface VerificationCheck {
  id:
    | "config-readable"
    | "gateway-routed"
    | "transport-supported"
    | "launch-pinned"
    | "manifest-valid"
    | "lock-valid"
    | "live-verify"
    | "enforcement-probe";
  label: string;
  status: "pass" | "fail" | "skipped" | "warn";
  detail: string;
  rule?: string;
}

export interface VerificationResult {
  serverId: string;
  serverName: string;
  agentId: AgentId;
  configPath: string;
  status: DesktopProtectionStatus;
  reason: string;
  verifiedAt: string;
  liveChecked: boolean;
  checks: VerificationCheck[];
  notChecked: string[];
  liveTools?: Array<{ name: string; description?: string; inputSchema?: unknown; annotations?: unknown }>;
}

export interface DesktopSecurityEvent {
  eventId: string;
  timestamp: string;
  timestampMs: number;
  source: "p6-audit" | "p7-detection" | "p10-audit" | "desktop";
  agentId?: string;
  server: string;
  tool?: string;
  action: string;
  decision: "allow" | "block" | "observe" | "info" | "error";
  severity: "info" | "low" | "medium" | "high" | "critical";
  rule: string;
  reason: string;
}

export interface SecurityEventQuery {
  search?: string;
  severity?: "info" | "low" | "medium" | "high" | "critical";
  agent?: string;
  server?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}

export interface SecurityEventPage {
  events: DesktopSecurityEvent[];
  total: number;
  limit: number;
  offset: number;
  sourcesChecked: string[];
  warnings: string[];
}

export interface AuditSourceCheck {
  source: string;
  path: string;
  ok: boolean;
  records?: number;
  lastHash?: string;
  problem?: string;
}

export interface DesktopAuditStatus {
  healthy: boolean;
  checkedAt: string;
  checks: AuditSourceCheck[];
  policyHistoryCount: number;
  backupCount: number;
  warnings: string[];
}

export interface EvidenceExportResult {
  outputPath: string;
  format: "json" | "markdown";
  reportId: string;
  bytesWritten: number;
  exportedAt: string;
}

export interface GatewayProcessRecord {
  id: string;
  serverName: string;
  manifestPath: string;
  pid?: number;
  status: "running" | "stopped" | "crashed" | "stale" | "unknown";
  startedAt?: string;
  lastHeartbeatAt?: string;
  lastExitCode?: number | null;
  restartCount: number;
  error?: string;
}

export interface GatewayStatusSnapshot {
  healthy: boolean;
  monitorActive: boolean;
  engineVersion: string;
  nodeVersion: string;
  nodeCompatible: boolean;
  platform: NodeJS.Platform;
  arch: string;
  osSandboxAvailable: boolean;
  osSandboxBackend: string;
  osSandboxReason: string;
  processObserverAvailable: boolean;
  processObserverId: string;
  processes: GatewayProcessRecord[];
  staleProcessCount: number;
  warnings: string[];
  checkedAt: string;
}

export interface EngineStatusSnapshot {
  apiVersion: string;
  pincullisVersion: string;
  nodeVersion: string;
  nodeCompatible: boolean;
  platform: NodeJS.Platform;
  arch: string;
  stateDir: string;
  capabilities: {
    osSandbox: { available: boolean; backend: string; reason: string };
    processObserver: { available: boolean; id: string; reason: string };
    processIsolation: string;
    jobObject: string;
    kernelNoFollow: boolean;
    symlinks: { fileSymlink: boolean; dirSymlink: boolean; junction: boolean; reason: string };
    notes: string[];
  };
  supportedTransports: Array<{ type: McpTransportType; supported: boolean; reason: string }>;
  uptimeMs: number;
}

export interface SystemCheckResult {
  ok: boolean;
  checkedAt: string;
  checks: Array<{
    id: string;
    label: string;
    status: "pass" | "warn" | "fail";
    detail: string;
  }>;
}

export interface ApplicationInfo {
  name: string;
  version: string;
  apiVersion: string;
  platform: NodeJS.Platform;
  arch: string;
  nodeVersion: string;
  stateDir: string;
  codeSigningConfigured: boolean;
  limitations: string[];
}

export interface OverviewSnapshot {
  version: string;
  gatewayHealthy: boolean;
  discoveredIdeCount: number;
  connectedAgentCount: number;
  mcpServerCount: number;
  protectedServers: number;
  partiallyProtectedServers: number;
  unprotectedServers: number;
  unknownServers: number;
  securityEventCount: number;
  blockedRequestCount: number;
  policyViolationCount: number;
  lastVerificationAt?: string;
  auditHealthy: boolean;
  firstRunCompleted: boolean;
}

export interface UpdateManifest {
  version: string;
  minEngineVersion: string;
  platform: "darwin" | "win32" | "linux";
  arch: "x64" | "arm64";
  releaseUrl: string;
  sha256: string;
  signature: string;
  publishedAt: string;
  keyId?: string;
  channel?: "stable" | "beta" | "canary" | "dev";
  sequence?: number;
  expiresAt?: string;
  artifactBytes?: number;
  isTestManifest?: boolean;
  notes?: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  updateAvailable: boolean;
  latestVersion?: string;
  verified: boolean;
  compatible: boolean;
  codeSigningConfigured: boolean;
  reason: string;
  releaseUrl?: string;
  sha256?: string;
}

export interface DesktopSettings {
  theme: "system" | "light" | "dark";
  minimizeToTray: boolean;
  autoCheckUpdates: boolean;
  firstRunCompleted: boolean;
  firstRunStep: number;
  selectedAgentIds: string[];
  extraScanPaths: string[];
  defaultPolicyPreset: PolicyPresetId;
  auditKeyEnvName?: string;
  advancedMode?: boolean;
}

export interface CustomAgentDefinition {
  id: string;
  displayName: string;
  configPath: string;
  configFormat: "json-mcpServers" | "json-servers" | "custom-json";
  rootKey?: string;
  supportedTransports: McpTransportType[];
}

export interface StoredMcpServerEntry {
  id: string;
  name: string;
  agentId: string;
  configPath?: string;
  category: McpCategory;
  transport: McpTransportType;
  command?: string;
  args?: string[];
  endpoint?: string;
  cwd?: string;
  envKeys: string[];
  tools: DiscoveredToolInfo[];
  manifestPath?: string;
  source: "manual" | "imported";
  createdAt: string;
}

export interface DesktopState {
  schemaVersion: 1;
  settings: DesktopSettings;
  customAgents: CustomAgentDefinition[];
  manualServers: StoredMcpServerEntry[];
  lastVerificationByServer: Record<string, VerificationResult>;
  lastVerifiedToolsByServer?: Record<string, DiscoveredToolInfo[]>;
  lastDiscoveryAt?: string;
  emergencyShutdown?: boolean;
  emergencyReason?: string;
  revokedServerIds?: string[];
}

/* ---------- Strict RPC Input Schemas ---------- */

export const discoverAgentsInputSchema = z
  .strictObject({
    cwd: safeString().optional(),
    home: safeString().optional(),
    extraPaths: z.array(nonEmptySafeString()).max(64).optional(),
  })
  .default({});

export const addCustomAgentInputSchema = z.strictObject({
  id: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9_-]*$/, "custom agent id must be lowercase alphanumeric with - or _"),
  displayName: nonEmptySafeString(120),
  configPath: nonEmptySafeString(4096),
  configFormat: z.enum(["json-mcpServers", "json-servers", "custom-json"]).default("json-mcpServers"),
  rootKey: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[A-Za-z_][A-Za-z0-9_]*$/)
    .optional(),
  supportedTransports: z.array(mcpTransportTypeSchema).min(1).max(4).default(["stdio"]),
});

export const inspectMcpServerInputSchema = z.strictObject({
  serverId: nonEmptySafeString(512).optional(),
  configPath: nonEmptySafeString(4096).optional(),
  serverName: nonEmptySafeString(256).optional(),
  probeLive: z.boolean().default(false),
  timeoutMs: z.number().int().min(500).max(30_000).default(10_000),
});

export const addMcpServerInputSchema = z.strictObject({
  displayName: nonEmptySafeString(128).refine((s) => !UNSAFE_OBJECT_KEYS.has(s), "unsafe server name"),
  agentId: nonEmptySafeString(64),
  category: mcpCategorySchema.optional(),
  transport: mcpTransportTypeSchema,
  command: nonEmptySafeString(4096).optional(),
  args: z.array(safeString(4096)).max(128).default([]),
  cwd: nonEmptySafeString(4096).optional(),
  envKeys: z.array(safeEnvKeySchema).max(64).default([]),
  endpoint: nonEmptySafeString(4096).optional(),
  probeLive: z.boolean().default(false),
  configPath: nonEmptySafeString(4096).optional(),
  initialPreset: policyPresetIdSchema.default("strict"),
});

export const importMcpConfigInputSchema = z.strictObject({
  content: z.string().min(1).max(1_048_576).optional(),
  filePath: nonEmptySafeString(4096).optional(),
  format: z.enum(["auto", "json", "yaml"]).default("auto"),
  agentId: nonEmptySafeString(64).default("custom"),
  dryRun: z.boolean().default(true),
});

export const previewConfigInputSchema = z.strictObject({
  configPath: nonEmptySafeString(4096),
  serverName: nonEmptySafeString(256),
  manifestPath: nonEmptySafeString(4096).optional(),
  lock: z.boolean().default(true),
});

export const generatePolicyInputSchema = z.strictObject({
  serverName: nonEmptySafeString(256),
  command: nonEmptySafeString(4096),
  args: z.array(safeString(4096)).max(128).default([]),
  envAllow: z.array(safeEnvKeySchema).max(64).default([]),
  category: mcpCategorySchema.optional(),
  preset: policyPresetIdSchema.default("strict"),
  workspacePaths: z.array(nonEmptySafeString(4096)).max(64).default([]),
  denyPaths: z.array(nonEmptySafeString(4096)).max(64).default([]),
  allowHosts: z.array(nonEmptySafeString(256)).max(64).default([]),
  denyHosts: z.array(nonEmptySafeString(256)).max(64).default([]),
  tools: z
    .array(
      z.strictObject({
        name: nonEmptySafeString(128),
        description: safeString(1024).optional(),
        inputSchemaKeys: z.array(safeString(128)).max(64).default([]),
        requiredArgs: z.array(safeString(128)).max(64).default([]),
        riskHint: z.enum(["read", "write", "destructive", "network", "exec", "unknown"]).default("unknown"),
        inputSchema: z.record(z.string(), z.unknown()).optional(),
        annotations: z.record(z.string(), z.unknown()).optional(),
      }),
    )
    .max(256)
    .default([]),
});

export const validatePolicyInputSchema = z.strictObject({
  yaml: z.string().min(1).max(524_288),
  baseDir: nonEmptySafeString(4096).optional(),
});

export const savePolicyInputSchema = z.strictObject({
  manifestPath: nonEmptySafeString(4096),
  yaml: z.string().min(1).max(524_288),
  preset: policyPresetIdSchema.optional(),
  reason: safeString(256).default("Visual policy update"),
});

export const rollbackPolicyInputSchema = z.strictObject({
  manifestPath: nonEmptySafeString(4096),
  snapshotId: nonEmptySafeString(128),
});

export const activateProtectionInputSchema = z.strictObject({
  configPath: nonEmptySafeString(4096),
  serverName: nonEmptySafeString(256),
  manifestPath: nonEmptySafeString(4096).optional(),
  lock: z.boolean().default(true),
  verify: z.boolean().default(false),
  confirm: z.boolean().refine((v) => v === true, "explicit user confirmation is required before activating protection"),
  cliPath: nonEmptySafeString(4096).optional(),
});

export const verifyProtectionInputSchema = z.strictObject({
  configPath: nonEmptySafeString(4096).optional(),
  serverName: nonEmptySafeString(256).optional(),
  serverId: nonEmptySafeString(512).optional(),
  live: z.boolean().default(false),
  timeoutMs: z.number().int().min(500).max(30_000).default(15_000),
});

export const deactivateProtectionInputSchema = z.strictObject({
  configPath: nonEmptySafeString(4096),
  serverName: nonEmptySafeString(256),
  backupId: nonEmptySafeString(128).optional(),
  dryRun: z.boolean().default(false),
  confirm: z.boolean().default(false),
});

export const securityEventQuerySchema = z
  .strictObject({
    search: safeString(256).optional(),
    severity: z.enum(["info", "low", "medium", "high", "critical"]).optional(),
    agent: safeString(64).optional(),
    server: safeString(256).optional(),
    from: safeString(64).optional(),
    to: safeString(64).optional(),
    limit: z.number().int().min(1).max(500).default(50),
    offset: z.number().int().min(0).max(1_000_000).default(0),
  })
  .default({ limit: 50, offset: 0 });

export const exportEvidenceInputSchema = z.strictObject({
  outputPath: nonEmptySafeString(4096),
  format: z.enum(["json", "markdown"]).default("json"),
  manifestPath: nonEmptySafeString(4096).optional(),
  auditPath: nonEmptySafeString(4096).optional(),
  runSuite: z.boolean().default(false),
});

export const updateManifestSchema = z.strictObject({
  version: z.string().regex(/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/),
  minEngineVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
  platform: z.enum(["darwin", "win32", "linux"]),
  arch: z.enum(["x64", "arm64"]),
  releaseUrl: z.string().url().refine((u) => u.startsWith("https://"), "update releaseUrl must use HTTPS"),
  sha256: z.string().regex(/^[0-9a-f]{64}$/i),
  signature: z.string().min(16).max(512),
  publishedAt: z.string().min(1),
  keyId: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/).optional(),
  channel: z.enum(["stable", "beta", "canary", "dev"]).optional(),
  sequence: z.number().int().positive().max(1_000_000_000).optional(),
  expiresAt: z.string().min(1).optional(),
  artifactBytes: z.number().int().positive().optional(),
  isTestManifest: z.boolean().optional(),
  notes: safeString(2048).optional(),
});

export const checkForUpdatesInputSchema = z
  .strictObject({
    manifestJson: z.string().max(32_768).optional(),
    trustedPublicKeyPem: z.string().max(4096).optional(),
  })
  .default({});

export const updateSettingsInputSchema = z.strictObject({
  theme: z.enum(["system", "light", "dark"]).optional(),
  minimizeToTray: z.boolean().optional(),
  autoCheckUpdates: z.boolean().optional(),
  firstRunCompleted: z.boolean().optional(),
  firstRunStep: z.number().int().min(0).max(9).optional(),
  selectedAgentIds: z.array(nonEmptySafeString(64)).max(32).optional(),
  extraScanPaths: z.array(nonEmptySafeString(4096)).max(64).optional(),
  defaultPolicyPreset: policyPresetIdSchema.optional(),
  auditKeyEnvName: safeEnvKeySchema.optional(),
  advancedMode: z.boolean().optional(),
});

export const ALLOWED_DESKTOP_METHODS = [
  "getApplicationInfo",
  "getSystemCheck",
  "getEngineStatus",
  "getGatewayStatus",
  "getOverview",
  "discoverAgents",
  "listAgents",
  "addCustomAgent",
  "listMcpServers",
  "inspectMcpServer",
  "addMcpServer",
  "importMcpConfiguration",
  "previewConfiguration",
  "generatePolicy",
  "validatePolicy",
  "savePolicy",
  "getPolicyHistory",
  "rollbackPolicy",
  "activateProtection",
  "verifyProtection",
  "deactivateProtection",
  "restoreConfiguration",
  "getSecurityEvents",
  "getAuditStatus",
  "exportEvidence",
  "checkForUpdates",
  "startGatewayMonitor",
  "stopGatewayMonitor",
  "getSettings",
  "updateSettings",
  "getRegistry",
  "assignServerToAgent",
  "unassignServerFromAgent",
  "previewSync",
  "syncIntegration",
  "syncAllIntegrations",
  "detectExternalChanges",
  "resolveSyncConflict",
  "listApprovals",
  "decideApproval",
  "assessBypassPosture",
  "isolateServerCredentials",
  "getSiemStatus",
  "configureSiem",
  "flushSiem",
  "evaluateProtectionGates",
  "emergencyShutdown",
  "clearEmergencyShutdown",
  "revokeIntegrationAuthorization",
  "restoreIntegrationAuthorization",
  "runDiagnostics",
  "runRecoveryAction",
  "getThreatDetectionSummary",
  "inspectServerSecurity",
  "compareToolDefinitions",
  "approveToolDefinition",
  "listToolPins",
  "getSkillStatus",
  "installSkill",
  "removeSkill",
  "runSkillCommand",
  "checkVersionCompatibility",
  "getInterceptionCenter",
  "resetSettingsToDefaults",
  "reconcileRegistry",
] as const;

export type DesktopRpcMethod = (typeof ALLOWED_DESKTOP_METHODS)[number];
