import { callBackend, getLifecycleStatus, reinitializeBackend, type IpcLifecycleStatus } from "./api.js";

type ViewId =
  | "overview"
  | "workspace"
  | "environments"
  | "servers"
  | "policies"
  | "gates"
  | "gateway"
  | "approvals"
  | "events"
  | "audit"
  | "threats"
  | "diagnostics"
  | "skills"
  | "settings";

interface OverviewData {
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
}

interface AgentData {
  id: string;
  displayName: string;
  configFormat: string;
  supportedTransports: string[];
  installed: boolean;
  installEvidence: string;
  configFiles: Array<{ path: string; serverCount: number; parseError?: string }>;
  protectedCount: number;
  partialCount: number;
  unprotectedCount: number;
  knownLimitations: string[];
}

interface RegistryIntegration {
  integrationId: string;
  agentId: string;
  serverName: string;
  configPath: string;
  syncStatus: string;
  externalChangeDetected: boolean;
  lastSyncedAt?: string;
  lastError?: string;
}

interface RegistryData {
  configVersion: number;
  servers: Array<{ id: string; name: string; category: string; transport: string; version: number }>;
  integrations: RegistryIntegration[];
}

interface ToolData { name: string; description: string; inputSchemaKeys: string[]; requiredArgs: string[]; riskHint: string }

interface ServerData {
  id: string;
  name: string;
  category: string;
  agentId: string;
  agentDisplayName: string;
  configPath: string;
  transport: string;
  transportSupportedForProtection: boolean;
  command?: string;
  args?: string[];
  upstreamCommand?: string;
  upstreamArgs?: string[];
  endpoint?: string;
  envKeys: string[];
  tools: ToolData[];
  behindPincullis: boolean;
  manifestPath?: string;
  protectionStatus: string;
  statusReason: string;
  knownLimitations: string[];
}

interface ToolFieldDiff { field: string; kind: string; before?: unknown; after?: unknown }
interface ToolComparisonEntry {
  toolName: string;
  status: string;
  approvedHash?: string;
  currentHash?: string;
  serverIdentityChanged: boolean;
  requiresReapproval: boolean;
  diffs: ToolFieldDiff[];
  explanation: string;
}
interface ToolComparisonReport {
  serverId: string;
  serverName: string;
  serverIdentityHash: string;
  storeIntegrityOk: boolean;
  storeError?: string;
  executionBlocked: boolean;
  summary: { total: number; approved: number; new: number; modified: number; removed: number; requiresReapproval: number };
  tools: ToolComparisonEntry[];
}

interface SecurityFinding {
  id: string;
  severity: string;
  category: string;
  kind: string;
  title: string;
  toolName?: string;
  evidence: string;
  explanation: string;
  enforcementAvailable: string;
  remediation: string;
  remediationStatus: string;
}
interface ServerSecurityInspection {
  serverId: string;
  serverName: string;
  overallRisk: string;
  counts: { critical: number; high: number; medium: number; low: number; info: number; total: number };
  findings: SecurityFinding[];
  limitations: string[];
}

interface SkillHostStatus {
  hostId: string;
  displayName: string;
  targetPath: string;
  installed: boolean;
  version?: string;
  compatible: boolean;
  sha256Match: boolean;
  reason: string;
}
interface SkillStatusData {
  command: string;
  packageVersion: string;
  sourceAvailable: boolean;
  authorizationModel: string;
  installedCount: number;
  hosts: SkillHostStatus[];
  compatibility: { engineVersion: string; desktopVersion: string; skillVersion?: string; compatible: boolean; warnings: string[] };
  limitations: string[];
}
interface SkillCommandResult {
  command: string;
  intent: string;
  ok: boolean;
  requiresConfirmation: boolean;
  summary: string;
  data?: unknown;
  warnings: string[];
}

interface GateCriteriaCheck { id: string; label: string; status: string; detail: string }
interface IntegrationGateRecord {
  integrationKey: string;
  agentId: string;
  agentDisplayName: string;
  serverId: string;
  serverName: string;
  category: string;
  transport: string;
  state: string;
  discoveryStatus: string;
  configStatus: string;
  gatewayRoutingStatus: string;
  policyStatus: string;
  verificationStatus: string;
  manifestPath?: string;
  lastHealthCheckAt: string;
  lastVerifiedAt?: string;
  lastFailure?: string;
  riskExplanation: string;
  remediations: string[];
  revoked: boolean;
}
interface GateOverviewData {
  globalState: string;
  operationalMode: "enforce" | "emergency-lockdown";
  emergencyShutdown: boolean;
  emergencyReason?: string;
  evaluatedAt: string;
  criteriaChecks: GateCriteriaCheck[];
  summaryCounts: Record<string, number>;
  integrations: IntegrationGateRecord[];
}

interface DiagnosticsData {
  overallStatus: string;
  checkedAt: string;
  subsystems: Array<{
    id: string;
    name: string;
    status: string;
    lastCheck: string;
    detail: string;
    error?: string;
    recoveryAction?: string;
  }>;
}

interface ThreatSummaryData {
  generatedAt: string;
  totalEvents: number;
  blockedCalls: number;
  policyViolations: number;
  p7Detections: number;
  configDriftCount: number;
  bypassRiskCount: number;
  revokedCount: number;
  pendingApprovals: number;
  recentThreats: Array<{ eventId: string; timestamp: string; source: string; server: string; tool?: string; decision: string; severity: string; rule: string; reason: string }>;
  notes: string[];
}

interface ApprovalData {
  approvalId: string;
  agentId: string;
  serverName: string;
  toolName: string;
  sanitizedSummary: string;
  requestHash: string;
  reason: string;
  status: string;
  expiresAt: string;
}

interface BypassData {
  scoreLabel: string;
  directUnroutedCount: number;
  duplicateDirectCount: number;
  exposedCredentialsCount: number;
  permissiveConfigCount: number;
  findings: Array<{ severity: string; rule: string; detail: string; remediation: string }>;
  residualRisks: string[];
}

interface SiemData {
  enabled: boolean;
  format: string;
  endpointConfigured: boolean;
  queueDepth: number;
  deliveredCount: number;
  failedCount: number;
  droppedCount: number;
  lastDeliveryStatus: string;
  lastError?: string;
}

interface GatewayData {
  healthy: boolean;
  monitorActive: boolean;
  nodeVersion: string;
  platform: string;
  arch: string;
  osSandboxAvailable: boolean;
  osSandboxBackend: string;
  osSandboxReason: string;
  processObserverAvailable: boolean;
  processObserverId: string;
  processes: Array<{ id: string; serverName: string; pid?: number; status: string; restartCount: number; error?: string }>;
  warnings: string[];
}

interface EventPage {
  events: Array<{ eventId: string; timestamp: string; source: string; server: string; tool?: string; decision: string; severity: string; rule: string; reason: string }>;
  total: number;
  offset: number;
  limit: number;
}

interface AuditData {
  healthy: boolean;
  checkedAt: string;
  checks: Array<{ source: string; path: string; ok: boolean; records?: number; problem?: string }>;
  policyHistoryCount: number;
  backupCount: number;
  warnings: string[];
}

interface PolicyHistoryItem { snapshotId: string; createdAt: string; preset?: string; reason: string }
interface GeneratedPolicy {
  yaml: string;
  visual: { categoryLimitations: string[]; interactiveApprovalsNote: string };
  validation: { valid: boolean; schemaErrors: string[]; conflicts: Array<{ severity: string; rule: string; message: string }> };
}

interface SettingsData {
  theme: "system" | "light" | "dark";
  minimizeToTray: boolean;
  autoCheckUpdates: boolean;
  firstRunCompleted: boolean;
  firstRunStep: number;
  defaultPolicyPreset: string;
  advancedMode?: boolean;
  auditKeyEnvName?: string;
}

const NAV_ITEMS: Array<{ id: ViewId; icon: string; label: string; subtitle: string }> = [
  { id: "overview", icon: "◈", label: "Overview", subtitle: "Live fail-closed MCP security posture across connected AI environments." },
  { id: "workspace", icon: "◫", label: "Workspace", subtitle: "Unified live IDE, MCP server, tool integrity, and activity workspace." },
  { id: "environments", icon: "⌘", label: "IDEs & Agents", subtitle: "Discover environments, connect clients, and resolve config sync conflicts." },
  { id: "servers", icon: "⊞", label: "MCP Server Registry", subtitle: "Centralized MCP registry: add, import, inspect, pin tools, protect, and verify." },
  { id: "policies", icon: "⛨", label: "Security Policies", subtitle: "Visual policy presets, diff validation, YAML editor, and rollback history." },
  { id: "gates", icon: "⊘", label: "Protection Gates", subtitle: "Authoritative fail-closed gate state for every IDE-to-MCP integration." },
  { id: "gateway", icon: "⇄", label: "Gateway Operations", subtitle: "stdio, Streamable HTTP, Legacy SSE gateways, bypass posture, and sandboxing." },
  { id: "approvals", icon: "✓", label: "Approvals", subtitle: "Call-holding interactive approvals bound to request identity (default DENY)." },
  { id: "events", icon: "≡", label: "Security Events", subtitle: "Searchable sanitized security event log with rule references and explanations." },
  { id: "audit", icon: "⌺", label: "Audit & Evidence", subtitle: "HMAC hash-chain verification, checkpoints, backups, and evidence export." },
  { id: "threats", icon: "▲", label: "Threat Detection", subtitle: "Real P7 detections, policy violations, configuration drift, and bypass risks." },
  { id: "diagnostics", icon: "⚕", label: "Diagnostics", subtitle: "15-subsystem health checks and controlled fail-closed recovery actions." },
  { id: "skills", icon: "✦", label: "Skills & Agent Commands", subtitle: "Install, verify compatibility, and run /pincullis via the shared gateway." },
  { id: "settings", icon: "⚙", label: "Settings", subtitle: "11 explained configuration categories, privacy disclosures, and opt-in SIEM export." },
];

const CATEGORIES = ["all", "filesystem", "browser", "database", "github", "git", "cloud", "terminal", "api-http", "custom"];
const PRESETS = ["strict", "balanced", "development", "read-only", "custom"];
const WIZARD_STEPS = ["Welcome", "System Check", "IDE Discovery", "MCP Discovery", "Security Setup", "Preview", "Activation", "Verification", "Dashboard"];

let currentView: ViewId = "overview";
let renderViewSeq = 0;
let cachedServers: ServerData[] = [];
let selectedWorkspaceAgentId = "";
let selectedServerDetailId = "";
let serverFilterCategory = "all";
let serverSearch = "";
let serverSearchTimer: number | undefined;
let serverQuerySeq = 0;

let eventFilter = { search: "", severity: "", server: "", offset: 0, limit: 25 };
let eventSearchTimer: number | undefined;
let eventQuerySeq = 0;

let policyState: { serverId: string; preset: string; yaml: string; manifestPath: string; generated?: GeneratedPolicy } = {
  serverId: "",
  preset: "strict",
  yaml: "",
  manifestPath: "",
};
let lastFocusedBeforeModal: HTMLElement | null = null;
let wizardStep = 0;
let lastKnownLockdown = false;

function esc(value: unknown): string {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function statusBadge(status: string): string {
  const s = status.toUpperCase();
  if (["PROTECTED", "PASS", "HEALTHY", "OK", "ALLOW", "RUNNING", "IN-SYNC", "APPROVED", "HARDENED", "DELIVERED", "VERIFIED", "VALID", "READY", "ENFORCE", "INFO"].includes(s)) {
    return `<span class="badge badge-ok"><span aria-hidden="true">✓</span> ${esc(s)}</span>`;
  }
  if (["PARTIALLY_PROTECTED", "WARN", "MEDIUM", "OBSERVE", "STALE", "PENDING", "DRIFTED", "MODERATE", "DEGRADED", "PARTIAL", "DRIFT", "UNVERIFIED", "INITIALIZING", "NEW", "LOW"].includes(s)) {
    return `<span class="badge badge-warn"><span aria-hidden="true">▲</span> ${esc(s)}</span>`;
  }
  if (["UNPROTECTED", "FAIL", "HIGH", "CRITICAL", "BLOCK", "BLOCKED", "CRASHED", "ERROR", "CONFLICT", "DENIED", "EXPOSED", "FAILED", "TIMEOUT", "INVALID", "EMERGENCY-LOCKDOWN", "STOPPED", "MODIFIED", "REQUIRES_REAPPROVAL"].includes(s)) {
    return `<span class="badge badge-danger"><span aria-hidden="true">✕</span> ${esc(s)}</span>`;
  }
  return `<span class="badge badge-unknown"><span aria-hidden="true">?</span> ${esc(s)}</span>`;
}

function toast(message: string, kind: "ok" | "err" = "ok"): void {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast ${kind === "ok" ? "toast-ok" : "toast-err"}`;
  el.setAttribute("role", kind === "err" ? "alert" : "status");
  el.textContent = message;
  root.appendChild(el);
  window.setTimeout(() => el.remove(), 4500);
}

function closeModal(): void {
  const root = document.getElementById("modal-root");
  if (!root) return;
  root.classList.add("hidden");
  root.innerHTML = "";
  lastFocusedBeforeModal?.focus();
  lastFocusedBeforeModal = null;
}

function openModal(title: string, bodyHtml: string, footerHtml: string): HTMLElement {
  lastFocusedBeforeModal = document.activeElement as HTMLElement | null;
  const root = document.getElementById("modal-root")!;
  root.classList.remove("hidden");
  root.innerHTML = `
    <div class="modal" role="document">
      <div class="card-header">
        <h2 id="modal-title" class="card-title" style="font-size:17px">${esc(title)}</h2>
        <button class="btn btn-ghost btn-sm" id="modal-close-x" type="button" aria-label="Close dialog">Close</button>
      </div>
      <div>${bodyHtml}</div>
      <div class="modal-footer">${footerHtml}</div>
    </div>
  `;
  const closeBtn = root.querySelector("#modal-close-x") as HTMLElement | null;
  closeBtn?.addEventListener("click", closeModal);
  closeBtn?.focus();
  return root;
}

function applyTheme(theme: "system" | "dark" | "light"): void {
  if (theme === "system") {
    const prefersLight = window.matchMedia?.("(prefers-color-scheme: light)").matches;
    document.documentElement.setAttribute("data-theme", prefersLight ? "light" : "dark");
  } else {
    document.documentElement.setAttribute("data-theme", theme);
  }
}

function navigate(view: ViewId): void {
  currentView = view;
  void renderView();
}

function showLifecycleOverlay(st: IpcLifecycleStatus): void {
  const overlay = document.getElementById("lifecycle-overlay")!;
  overlay.classList.remove("hidden");
  const isInit = st.state === "INITIALIZING" || st.state === "UNINITIALIZED";
  overlay.innerHTML = `
    <div class="lifecycle-card">
      <div class="card-header">
        <h2 id="lifecycle-title" class="card-title" style="font-size:18px">${isInit ? "Initializing Pincullis Security Backend" : "Security Backend Unavailable (Fail-Closed)"}</h2>
        ${statusBadge(st.state)}
      </div>
      <p>${isInit
        ? "Pincullis is starting the authoritative security engine and IPC dispatcher. Dashboard controls remain locked until verification completes."
        : "The management backend or IPC dispatcher is not ready. In accordance with fail-closed policy, the control center will not display unverified status or authorize operations while unavailable."}</p>
      ${st.error ? `<div class="notice notice-danger"><strong>${esc(st.error.code)}:</strong> ${esc(st.error.message)}</div>` : ""}
      <div class="row-actions">
        <button class="btn btn-primary" id="lc-retry" type="button">Reinitialize Backend</button>
        <button class="btn" id="lc-refresh" type="button">Recheck Status</button>
      </div>
    </div>
  `;
  overlay.querySelector("#lc-retry")?.addEventListener("click", async () => {
    try {
      const next = await reinitializeBackend();
      if (next.ready) {
        hideLifecycleOverlay();
        await initAfterReady();
      } else {
        showLifecycleOverlay(next);
      }
    } catch (e) {
      showLifecycleOverlay({
        state: "FAILED",
        ready: false,
        initializing: false,
        error: { code: "BACKEND_INIT_FAILED", message: e instanceof Error ? e.message : String(e), at: new Date().toISOString() },
      });
    }
  });
  overlay.querySelector("#lc-refresh")?.addEventListener("click", async () => {
    const next = await getLifecycleStatus();
    if (next.ready) {
      hideLifecycleOverlay();
      await initAfterReady();
    } else {
      showLifecycleOverlay(next);
    }
  });
}

function hideLifecycleOverlay(): void {
  const overlay = document.getElementById("lifecycle-overlay");
  if (!overlay) return;
  overlay.classList.add("hidden");
  overlay.innerHTML = "";
}

function renderNav(pendingApprovals = 0, blockedGates = 0): void {
  const nav = document.getElementById("nav")!;
  nav.innerHTML = NAV_ITEMS.map((item) => {
    let pill = "";
    if (item.id === "approvals" && pendingApprovals > 0) pill = `<span class="badge badge-warn">${pendingApprovals}</span>`;
    if (item.id === "gates" && blockedGates > 0) pill = `<span class="badge badge-danger">${blockedGates}</span>`;
    return `<button class="nav-item ${item.id === currentView ? "active" : ""}" role="tab" aria-selected="${item.id === currentView}" data-view="${item.id}" type="button"><span class="nav-label"><span class="nav-icon" aria-hidden="true">${item.icon}</span>${esc(item.label)}</span>${pill}</button>`;
  }).join("");
  const buttons = [...nav.querySelectorAll("[data-view]")] as HTMLButtonElement[];
  buttons.forEach((btn, idx) => {
    btn.addEventListener("click", () => navigate(btn.getAttribute("data-view") as ViewId));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        buttons[(idx + 1) % buttons.length].focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        buttons[(idx - 1 + buttons.length) % buttons.length].focus();
      }
    });
  });
}

function setHeader(view: ViewId, actionsHtml = ""): void {
  const meta = NAV_ITEMS.find((n) => n.id === view)!;
  document.getElementById("view-title")!.textContent = meta.label;
  document.getElementById("view-subtitle")!.textContent = meta.subtitle;
  document.getElementById("topbar-actions")!.innerHTML = actionsHtml;
}

async function refreshAppBar(expectedSeq?: number): Promise<void> {
  try {
    const [gates, gw, ov, approvals] = await Promise.all([
      callBackend<GateOverviewData>("evaluateProtectionGates"),
      callBackend<GatewayData>("getGatewayStatus"),
      callBackend<OverviewData>("getOverview"),
      callBackend<ApprovalData[]>("listApprovals", { status: "pending" }),
    ]);
    if (expectedSeq !== undefined && expectedSeq !== renderViewSeq) return;
    lastKnownLockdown = gates.emergencyShutdown;
    const bv = document.getElementById("brand-version");
    if (bv) bv.textContent = `Control Center v${ov.version}`;
    const statusEl = document.getElementById("appbar-status");
    if (statusEl) {
      statusEl.innerHTML = [
        statusBadge(gates.globalState),
        statusBadge(gates.operationalMode),
        statusBadge(gw.healthy ? "HEALTHY" : "DEGRADED"),
        `<span class="appbar-meta">IDEs: ${ov.discoveredIdeCount} · Integrations: ${gates.integrations.length}</span>`,
      ].join(" ");
    }
    const apBtn = document.getElementById("appbar-approvals-btn");
    if (apBtn) apBtn.textContent = `Approvals: ${approvals.length}`;
    const ldBtn = document.getElementById("appbar-lockdown-btn");
    if (ldBtn) {
      ldBtn.textContent = gates.emergencyShutdown ? "Clear Lockdown" : "Emergency Shutdown";
      ldBtn.className = gates.emergencyShutdown ? "btn btn-primary btn-sm" : "btn btn-danger btn-sm";
    }
    renderNav(approvals.length, gates.summaryCounts.BLOCKED ?? 0);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/BACKEND_NOT_READY|BACKEND_INIT_FAILED|DISPATCHER_UNAVAILABLE|BACKEND_SHUTTING_DOWN/.test(msg)) {
      const st = await getLifecycleStatus();
      showLifecycleOverlay(st);
    }
  }
}

async function renderOverview(body: HTMLElement): Promise<void> {
  setHeader(
    "overview",
    `<button class="btn" id="ov-connect" type="button">Connect IDE or Agent</button><button class="btn" id="ov-add-mcp" type="button">Add MCP Server</button><button class="btn" id="ov-inspect" type="button">Run Security Inspection</button><button class="btn btn-primary" id="ov-verify" type="button">Review Protection Status</button>`,
  );
  const [ov, gates, threats, pinList] = await Promise.all([
    callBackend<OverviewData>("getOverview"),
    callBackend<GateOverviewData>("evaluateProtectionGates"),
    callBackend<ThreatSummaryData>("getThreatDetectionSummary"),
    callBackend<{ storeIntegrityOk: boolean; storeError?: string; pins: unknown[] }>("listToolPins", {}),
  ]);
  if (currentView !== "overview") return;
  body.innerHTML = `
    ${gates.emergencyShutdown ? `<div class="notice notice-danger"><strong>EMERGENCY LOCKDOWN ACTIVE:</strong> ${esc(gates.emergencyReason ?? "All authorizations are held fail-closed.")}</div>` : ""}
    ${!pinList.storeIntegrityOk ? `<div class="notice notice-danger"><strong>TOOL PIN STORE INTEGRITY FAILURE:</strong> ${esc(pinList.storeError ?? "tool-pins.json verification failed; failing closed.")}</div>` : ""}
    <div class="grid-4">
      <button class="card card-clickable" data-nav="gates" type="button"><span class="stat-label">Global Gate State</span><div class="stat-value" style="font-size:18px">${statusBadge(gates.globalState)}</div><div class="stat-foot">Engine v${esc(ov.version)} · ${esc(gates.operationalMode)}</div></button>
      <button class="card card-clickable" data-nav="environments" type="button"><span class="stat-label">Connected IDEs</span><div class="stat-value">${ov.discoveredIdeCount}</div><div class="stat-foot">${ov.connectedAgentCount} with configs · ${threats.configDriftCount} drifted</div></button>
      <button class="card card-clickable" data-nav="servers" type="button"><span class="stat-label">MCP Integrations</span><div class="stat-value">${ov.mcpServerCount}</div><div class="stat-foot">${gates.summaryCounts.PROTECTED} protected · ${gates.summaryCounts.PARTIALLY_PROTECTED} partial · ${gates.summaryCounts.UNPROTECTED} unprotected</div></button>
      <button class="card card-clickable" data-nav="events" type="button"><span class="stat-label">Security Events</span><div class="stat-value">${ov.securityEventCount}</div><div class="stat-foot">${ov.blockedRequestCount} blocked · ${threats.pendingApprovals} pending approvals</div></button>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-header"><h2 class="card-title">Audit, Pin Store & Gateway Readiness</h2>${statusBadge(ov.auditHealthy && ov.gatewayHealthy && pinList.storeIntegrityOk ? "HEALTHY" : "DEGRADED")}</div>
        <p class="stat-foot">Gateway: ${ov.gatewayHealthy ? "Healthy" : "Unhealthy"} · Audit: ${ov.auditHealthy ? "Verified" : "Attention required"} · SHA-256 Tool Pins: ${pinList.pins.length}</p>
        <p class="stat-foot">Last verification: ${esc(ov.lastVerificationAt ?? "Not yet verified")}</p>
        <p class="stat-foot">No verified protection = no authorized execution. Every metric comes from live backend state.</p>
      </div>
      <div class="card">
        <h2 class="card-title">Fail-Closed State Breakdown</h2>
        <div class="toolbar">
          ${statusBadge("PROTECTED")} ${gates.summaryCounts.PROTECTED}
          ${statusBadge("PARTIALLY_PROTECTED")} ${gates.summaryCounts.PARTIALLY_PROTECTED}
          ${statusBadge("UNPROTECTED")} ${gates.summaryCounts.UNPROTECTED}
          ${statusBadge("BLOCKED")} ${gates.summaryCounts.BLOCKED}
          ${statusBadge("DEGRADED")} ${gates.summaryCounts.DEGRADED}
          ${statusBadge("UNKNOWN")} ${gates.summaryCounts.UNKNOWN}
        </div>
        <p class="stat-foot">Click any metric card above to inspect its full details. Zero fabricated metrics.</p>
      </div>
    </div>
  `;
  body.querySelectorAll("[data-nav]").forEach((el) => el.addEventListener("click", () => navigate(el.getAttribute("data-nav") as ViewId)));
  document.getElementById("ov-connect")?.addEventListener("click", () => navigate("workspace"));
  document.getElementById("ov-add-mcp")?.addEventListener("click", () => openAddServerModal());
  document.getElementById("ov-inspect")?.addEventListener("click", () => navigate("servers"));
  document.getElementById("ov-verify")?.addEventListener("click", () => navigate("gates"));
}

async function renderWorkspace(body: HTMLElement): Promise<void> {
  setHeader("workspace", `<button class="btn" id="ws-discover" type="button">Rediscover</button><button class="btn btn-primary" id="ws-verify" type="button">Verify Connections</button>`);
  const [agents, servers, gates, events] = await Promise.all([
    callBackend<AgentData[]>("listAgents"),
    callBackend<ServerData[]>("listMcpServers"),
    callBackend<GateOverviewData>("evaluateProtectionGates"),
    callBackend<EventPage>("getSecurityEvents", { limit: 15, offset: 0 }),
  ]);
  if (currentView !== "workspace") return;
  if (!selectedWorkspaceAgentId && agents[0]) selectedWorkspaceAgentId = agents[0].id;
  const activeAgent = agents.find((a) => a.id === selectedWorkspaceAgentId) ?? agents[0];
  const agentServers = activeAgent ? servers.filter((s) => s.agentId === activeAgent.id) : [];

  body.innerHTML = `
    <div class="workspace-grid">
      <div class="card">
        <h2 class="card-title">AI Environments (${agents.length})</h2>
        ${agents.map((a) => `
          <button class="nav-item ${activeAgent?.id === a.id ? "active" : ""}" data-ws-agent="${esc(a.id)}" type="button">
            <span class="nav-label">${esc(a.displayName)}</span>
            ${statusBadge(a.protectedCount > 0 ? "PROTECTED" : a.installed ? "DETECTED" : "UNKNOWN")}
          </button>`).join("")}
      </div>
      <div class="details-panel">
        ${!activeAgent ? `<div class="empty-state">No IDE/agent adapters discovered yet.</div>` : `
          <div class="card-header">
            <div>
              <h2 class="card-title" style="font-size:17px">${esc(activeAgent.displayName)}</h2>
              <div class="stat-foot">${esc(activeAgent.installEvidence)} · Format: <code>${esc(activeAgent.configFormat)}</code></div>
            </div>
            ${statusBadge(activeAgent.protectedCount > 0 ? "PROTECTED" : activeAgent.installed ? "DETECTED" : "UNKNOWN")}
          </div>
          <div class="notice"><strong>Real Integration Note:</strong> Pincullis governs and verifies external AI agents; it does not embed a fake chat client pretending to be the IDE.</div>
          <h3 class="card-title">Connected MCP Servers (${agentServers.length})</h3>
          ${agentServers.length === 0 ? `<div class="empty-state">No MCP servers configured for ${esc(activeAgent.displayName)}. Add one from the MCP Server Registry.</div>` : `
            <div class="table-wrap"><table><thead><tr><th>Server</th><th>Transport</th><th>Tools</th><th>Gate</th><th>Action</th></tr></thead><tbody>
            ${agentServers.map((s) => {
              const g = gates.integrations.find((x) => x.serverId === s.id);
              return `<tr><td><strong>${esc(s.name)}</strong><div class="stat-foot">${esc(s.category)}</div></td><td>${esc(s.transport)}</td><td>${s.tools.length}</td><td>${statusBadge(g?.state ?? s.protectionStatus)}</td><td><button class="btn btn-sm" data-ws-srv="${esc(s.id)}" type="button">Inspect</button></td></tr>`;
            }).join("")}
            </tbody></table></div>`}
          <h3 class="card-title">Live Activity Stream (${events.events.length} recent)</h3>
          ${events.events.length === 0 ? `<div class="stat-foot">No real backend security events recorded yet.</div>` : `
            <div class="table-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>Decision</th><th>Rule</th></tr></thead><tbody>
            ${events.events.slice(0, 8).map((ev) => `<tr><td>${esc(ev.timestamp)}</td><td>${esc(ev.server)}${ev.tool ? `.${esc(ev.tool)}` : ""} — ${esc(ev.reason)}</td><td>${statusBadge(ev.decision)}</td><td><code>${esc(ev.rule)}</code></td></tr>`).join("")}
            </tbody></table></div>`}
        `}
      </div>
    </div>
  `;
  document.getElementById("ws-discover")?.addEventListener("click", async () => { await callBackend("discoverAgents", {}); toast("Rediscovery complete."); void renderView(); });
  document.getElementById("ws-verify")?.addEventListener("click", async () => { await callBackend("verifyProtection", { live: false }); toast("Connection verification updated."); void renderView(); });
  body.querySelectorAll("[data-ws-agent]").forEach((btn) => btn.addEventListener("click", () => { selectedWorkspaceAgentId = btn.getAttribute("data-ws-agent")!; void renderWorkspace(body); }));
  body.querySelectorAll("[data-ws-srv]").forEach((btn) => btn.addEventListener("click", () => { selectedServerDetailId = btn.getAttribute("data-ws-srv")!; navigate("servers"); }));
}

async function renderEnvironments(body: HTMLElement): Promise<void> {
  setHeader("environments", `<button class="btn" id="env-detect" type="button">Check Sync Conflicts</button><button class="btn btn-primary" id="env-custom" type="button">Add Custom IDE</button>`);
  const [agents, reg] = await Promise.all([callBackend<AgentData[]>("listAgents"), callBackend<RegistryData>("getRegistry")]);
  if (currentView !== "environments") return;
  body.innerHTML = `
    <div class="grid-2">
      ${agents.map((a) => `
        <div class="card">
          <div class="card-header"><h2 class="card-title">${esc(a.displayName)}</h2>${statusBadge(a.installed ? "DETECTED" : "UNKNOWN")}</div>
          <div class="stat-foot">${esc(a.installEvidence)}</div>
          <div class="toolbar"><span class="badge badge-unknown">${esc(a.configFormat)}</span>${statusBadge(a.protectedCount > 0 ? "PROTECTED" : "UNKNOWN")} ${a.protectedCount} ${statusBadge("UNPROTECTED")} ${a.unprotectedCount}</div>
          <div class="stat-foot">${a.knownLimitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
        </div>`).join("")}
    </div>
    <div class="card">
      <div class="card-header"><h2 class="card-title">Centralized IDE Sync Registry (v${reg.configVersion})</h2><button class="btn btn-sm btn-primary" id="reg-sync-all" type="button">Sync All</button></div>
      ${reg.integrations.length === 0 ? `<div class="stat-foot">No centralized integrations assigned yet. Assign servers in <strong>MCP Server Registry</strong>.</div>` : `
        <div class="table-wrap"><table><thead><tr><th>Server</th><th>Agent</th><th>Config Path</th><th>Sync Status</th><th>Actions</th></tr></thead><tbody>
        ${reg.integrations.map((i) => `<tr><td>${esc(i.serverName)}</td><td>${esc(i.agentId)}</td><td><code>${esc(i.configPath)}</code></td><td>${statusBadge(i.syncStatus)}<div class="stat-foot">${esc(i.lastError ?? i.lastSyncedAt ?? "")}</div></td>
          <td><div class="row-actions">${i.externalChangeDetected ? `<button class="btn btn-sm btn-danger" data-resolve="${esc(i.integrationId)}" type="button">Resolve Conflict</button>` : `<button class="btn btn-sm" data-sync="${esc(i.integrationId)}" type="button">Sync</button>`}<button class="btn btn-sm btn-danger" data-unassign="${esc(i.integrationId)}" type="button">Remove</button></div></td></tr>`).join("")}
        </tbody></table></div>`}
    </div>
  `;
  document.getElementById("env-detect")?.addEventListener("click", async () => { await callBackend("detectExternalChanges"); toast("External change check complete."); void renderView(); });
  document.getElementById("env-custom")?.addEventListener("click", openCustomAgentModal);
  document.getElementById("reg-sync-all")?.addEventListener("click", async () => {
    try { await callBackend("syncAllIntegrations", { confirm: true }); toast("Synced all non-conflicting integrations."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  body.querySelectorAll("[data-sync]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await callBackend("syncIntegration", { integrationId: btn.getAttribute("data-sync"), confirm: true }); toast("Integration synchronized."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
  body.querySelectorAll("[data-unassign]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await callBackend("unassignServerFromAgent", { integrationId: btn.getAttribute("data-unassign"), confirm: true }); toast("Integration removed safely (backup saved)."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
  body.querySelectorAll("[data-resolve]").forEach((btn) => btn.addEventListener("click", () => {
    const id = btn.getAttribute("data-resolve")!;
    const modal = openModal("Resolve External Configuration Conflict", `<p>An external edit was detected. Pincullis never overwrites user changes silently. Choose how to proceed:</p>`, `
      <button class="btn" id="res-keep" type="button">Keep External</button>
      <button class="btn" id="res-bak" type="button">Restore Backup</button>
      <button class="btn btn-primary" id="res-over" type="button">Apply Pincullis</button>`);
    const doRes = async (resolution: string) => { await callBackend("resolveSyncConflict", { integrationId: id, resolution, confirm: true }); closeModal(); toast(`Resolved conflict: ${resolution}`); void renderView(); };
    modal.querySelector("#res-keep")?.addEventListener("click", () => void doRes("keep-external"));
    modal.querySelector("#res-bak")?.addEventListener("click", () => void doRes("restore-backup"));
    modal.querySelector("#res-over")?.addEventListener("click", () => void doRes("overwrite-with-pincullis"));
  }));
}

function openCustomAgentModal(): void {
  const modal = openModal("Add Custom MCP Client", `
    <div class="field"><label for="ca-id">Client ID</label><input id="ca-id" class="input" placeholder="my-ide"></div>
    <div class="field"><label for="ca-name">Display Name</label><input id="ca-name" class="input" placeholder="My IDE"></div>
    <div class="field"><label for="ca-path">Config File Path</label><input id="ca-path" class="input" placeholder="/abs/path/mcp_config.json"></div>
    <div class="field"><label for="ca-fmt">Format</label><select id="ca-fmt" class="select"><option value="json-mcpServers">JSON (mcpServers)</option><option value="json-servers">JSON (servers)</option><option value="custom-json">Custom JSON</option></select></div>
    <div id="ca-err" class="inline-error" aria-live="polite"></div>`,
    `<button class="btn" id="ca-cancel" type="button">Cancel</button><button class="btn btn-primary" id="ca-save" type="button">Register</button>`);
  modal.querySelector("#ca-cancel")?.addEventListener("click", closeModal);
  modal.querySelector("#ca-save")?.addEventListener("click", async () => {
    const errEl = modal.querySelector("#ca-err") as HTMLElement;
    errEl.textContent = "";
    try {
      await callBackend("addCustomAgent", {
        id: (modal.querySelector("#ca-id") as HTMLInputElement).value.trim(),
        displayName: (modal.querySelector("#ca-name") as HTMLInputElement).value.trim(),
        configPath: (modal.querySelector("#ca-path") as HTMLInputElement).value.trim(),
        configFormat: (modal.querySelector("#ca-fmt") as HTMLSelectElement).value,
      });
      closeModal(); toast("Custom client registered."); void renderView();
    } catch (e) { errEl.textContent = e instanceof Error ? e.message : String(e); }
  });
}

function openAddServerModal(): void {
  const modal = openModal("Add MCP Server", `
    <div class="grid-2">
      <div class="field"><label for="as-name">Server Name</label><input id="as-name" class="input" placeholder="filesystem-workspace"></div>
      <div class="field"><label for="as-agent">Target Agent / IDE</label><select id="as-agent" class="select"><option value="custom">Custom</option><option value="antigravity">Antigravity</option><option value="cursor">Cursor</option><option value="claude-desktop">Claude Desktop</option><option value="vscode">VS Code</option></select></div>
    </div>
    <div class="grid-2">
      <div class="field"><label for="as-tr">Transport</label><select id="as-tr" class="select"><option value="stdio">stdio</option><option value="streamable-http">streamable-http</option><option value="sse">sse</option></select></div>
      <div class="field"><label for="as-preset">Initial Policy Preset</label><select id="as-preset" class="select">${PRESETS.map((p) => `<option value="${p}">${p}</option>`).join("")}</select></div>
    </div>
    <div class="field"><label for="as-cmd">Executable Command (stdio) or Endpoint URL (HTTP/SSE)</label><input id="as-cmd" class="input mono" placeholder="npx or https://mcp.example.com/mcp"></div>
    <div class="field"><label for="as-args">Arguments (space-separated, stdio only)</label><input id="as-args" class="input mono" placeholder="-y @modelcontextprotocol/server-filesystem@2.6.0 /path"></div>
    <div class="grid-2">
      <div class="field"><label for="as-cwd">Working Directory (optional)</label><input id="as-cwd" class="input mono" placeholder="/path/to/workspace"></div>
      <div class="field"><label for="as-env">Allowed Env Variable Names (comma-separated)</label><input id="as-env" class="input mono" placeholder="PATH,HOME"></div>
    </div>
    <div id="as-err" class="inline-error" aria-live="polite"></div>`,
    `<button class="btn" id="as-c" type="button">Cancel</button><button class="btn btn-primary" id="as-s" type="button">Add Server</button>`);
  modal.querySelector("#as-c")?.addEventListener("click", closeModal);
  modal.querySelector("#as-s")?.addEventListener("click", async () => {
    const errEl = modal.querySelector("#as-err") as HTMLElement;
    errEl.textContent = "";
    try {
      const displayName = (modal.querySelector("#as-name") as HTMLInputElement).value.trim();
      const agentId = (modal.querySelector("#as-agent") as HTMLSelectElement).value;
      const transport = (modal.querySelector("#as-tr") as HTMLSelectElement).value;
      const initialPreset = (modal.querySelector("#as-preset") as HTMLSelectElement).value;
      const cmdOrUrl = (modal.querySelector("#as-cmd") as HTMLInputElement).value.trim();
      const rawArgs = (modal.querySelector("#as-args") as HTMLInputElement).value.trim();
      const cwd = (modal.querySelector("#as-cwd") as HTMLInputElement).value.trim();
      const rawEnv = (modal.querySelector("#as-env") as HTMLInputElement).value.trim();
      if (!displayName) throw new Error("Server Name is required.");
      if (!cmdOrUrl) throw new Error(transport === "stdio" ? "Executable command is required for stdio." : "Endpoint URL is required for HTTP/SSE.");
      const args = rawArgs ? rawArgs.split(/\s+/).filter(Boolean) : [];
      const envKeys = rawEnv ? rawEnv.split(",").map((s) => s.trim()).filter(Boolean) : [];
      await callBackend("addMcpServer", {
        displayName,
        agentId,
        transport,
        command: transport === "stdio" ? cmdOrUrl : undefined,
        args: transport === "stdio" ? args : [],
        endpoint: transport !== "stdio" ? cmdOrUrl : undefined,
        cwd: cwd || undefined,
        envKeys,
        initialPreset,
      });
      closeModal();
      toast(`Added "${displayName}" to central registry.`);
      if (currentView === "servers") await refreshServersTableOnly();
      else navigate("servers");
    } catch (e) {
      // Preserve every entered field on error!
      errEl.textContent = e instanceof Error ? e.message : String(e);
    }
  });
}

async function renderServerDetailsPanel(container: HTMLElement, serverId: string): Promise<void> {
  if (!serverId) { container.innerHTML = ""; return; }
  const srv = cachedServers.find((x) => x.id === serverId);
  if (!srv) { container.innerHTML = ""; return; }
  container.innerHTML = `<div class="details-panel"><div class="stat-foot">Inspecting ${esc(srv.name)} (SHA-256 tool pins & security findings)...</div></div>`;
  try {
    const [inspection, pins] = await Promise.all([
      callBackend<ServerSecurityInspection>("inspectServerSecurity", { serverId }),
      callBackend<ToolComparisonReport>("compareToolDefinitions", { serverId }),
    ]);
    container.innerHTML = `
      <div class="details-panel">
        <div class="card-header">
          <div>
            <h2 class="card-title" style="font-size:16px">Server Details: ${esc(srv.name)}</h2>
            <div class="stat-foot">${esc(srv.category)} · ${esc(srv.transport)} · Identity Hash: <code>${esc(pins.serverIdentityHash.slice(0, 12))}</code></div>
          </div>
          <div class="row-actions">${statusBadge(inspection.overallRisk)}<button class="btn btn-sm" id="sd-close" type="button">Close Details</button></div>
        </div>
        ${!pins.storeIntegrityOk ? `<div class="notice notice-danger"><strong>PIN STORE INTEGRITY FAILED:</strong> ${esc(pins.storeError ?? "Failing closed.")}</div>` : ""}
        <h3 class="card-title">Tool-Definition SHA-256 Pins (${pins.summary.total}) — Approved: ${pins.summary.approved} · Modified: ${pins.summary.modified} · New: ${pins.summary.new}</h3>
        ${pins.tools.length === 0 ? `<div class="stat-foot">No tools discovered yet for this server.</div>` : `
          <div class="table-wrap"><table><thead><tr><th>Tool</th><th>Pin Status</th><th>Hash & Diff</th><th>Action</th></tr></thead><tbody>
          ${pins.tools.map((t) => `<tr>
            <td><strong>${esc(t.toolName)}</strong></td>
            <td>${statusBadge(t.status)}</td>
            <td><div class="stat-foot">Current: <code>${esc(t.currentHash?.slice(0, 12) ?? "—")}</code> · Approved: <code>${esc(t.approvedHash?.slice(0, 12) ?? "—")}</code></div>
              ${t.diffs.map((d) => `<div class="diff-box">${esc(d.field)} (${esc(d.kind)}): ${esc(JSON.stringify(d.before))} → ${esc(JSON.stringify(d.after))}</div>`).join("")}
              <div class="stat-foot">${esc(t.explanation)}</div></td>
            <td>${t.requiresReapproval ? `<button class="btn btn-sm btn-primary" data-pin-approve="${esc(t.toolName)}" type="button">${t.status === "MODIFIED" ? "Reapprove" : "Approve Pin"}</button>` : "—"}</td>
          </tr>`).join("")}
          </tbody></table></div>`}
        <h3 class="card-title">Security Inspection Findings (${inspection.counts.total})</h3>
        ${inspection.findings.length === 0 ? `<div class="notice notice-ok">No static security findings detected. Remember: absence of findings does not guarantee universal safety.</div>` : `
          <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Enforcement</th><th>Remediation</th></tr></thead><tbody>
          ${inspection.findings.map((f) => `<tr><td>${statusBadge(f.severity)}</td><td><strong>${esc(f.title)}</strong><div class="stat-foot">${esc(f.kind)} · ${esc(f.category)}</div></td><td><code>${esc(f.evidence)}</code></td><td>${statusBadge(f.enforcementAvailable)}</td><td>${esc(f.remediation)}</td></tr>`).join("")}
          </tbody></table></div>`}
        <div class="stat-foot">${inspection.limitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
      </div>`;
    container.querySelector("#sd-close")?.addEventListener("click", () => { selectedServerDetailId = ""; container.innerHTML = ""; });
    container.querySelectorAll("[data-pin-approve]").forEach((btn) => btn.addEventListener("click", async () => {
      const toolName = btn.getAttribute("data-pin-approve")!;
      try {
        await callBackend("approveToolDefinition", { serverId, toolName, policyVersion: "1", confirmed: true });
        toast(`Approved SHA-256 pin for ${toolName}.`);
        await renderServerDetailsPanel(container, serverId);
      } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
    }));
  } catch (e) {
    container.innerHTML = `<div class="notice notice-danger">${esc(e instanceof Error ? e.message : String(e))}</div>`;
  }
}

async function refreshServersTableOnly(): Promise<void> {
  const seq = ++serverQuerySeq;
  const tableWrap = document.getElementById("srv-table-container");
  if (!tableWrap) return;
  const list = await callBackend<ServerData[]>("listMcpServers");
  if (seq !== serverQuerySeq) return; // Discard stale async response!
  cachedServers = list;
  const q = serverSearch.toLowerCase();
  const filtered = cachedServers.filter(
    (s) =>
      (serverFilterCategory === "all" || s.category === serverFilterCategory) &&
      (!q || `${s.name} ${s.category} ${s.agentDisplayName} ${s.command ?? s.endpoint ?? ""}`.toLowerCase().includes(q)),
  );
  if (filtered.length === 0) {
    tableWrap.innerHTML = `<div class="empty-state">${cachedServers.length === 0 ? "No MCP servers found. Add or import one to get started." : "No MCP servers match your current filter."}</div>`;
    return;
  }
  tableWrap.innerHTML = `
    <div class="table-wrap"><table><thead><tr><th>Server</th><th>Category</th><th>IDE</th><th>Transport</th><th>Status</th><th>Actions</th></tr></thead><tbody>
    ${filtered.map((s) => `<tr><td><strong>${esc(s.name)}</strong><div class="stat-foot"><code>${esc(s.command ?? s.endpoint ?? "")}</code></div></td><td>${esc(s.category)}</td><td>${esc(s.agentDisplayName)}</td><td>${esc(s.transport)}</td><td>${statusBadge(s.protectionStatus)}<div class="stat-foot">${esc(s.statusReason)}</div></td>
      <td><div class="row-actions">
        <button class="btn btn-sm" data-act="details" data-id="${esc(s.id)}" type="button">Details</button>
        <button class="btn btn-sm" data-act="verify" data-id="${esc(s.id)}" type="button">Verify</button>
        <button class="btn btn-sm" data-act="assign" data-id="${esc(s.id)}" type="button">Assign IDE</button>
        ${s.configPath && s.transportSupportedForProtection && !s.behindPincullis ? `<button class="btn btn-sm btn-primary" data-act="protect" data-id="${esc(s.id)}" type="button">Protect</button>` : ""}
        ${s.configPath && s.behindPincullis ? `<button class="btn btn-sm btn-danger" data-act="restore" data-id="${esc(s.id)}" type="button">Restore</button>` : ""}
      </div></td></tr>`).join("")}
    </tbody></table></div>`;
  tableWrap.querySelectorAll("[data-act]").forEach((btn) => btn.addEventListener("click", async () => {
    const act = btn.getAttribute("data-act");
    const srv = cachedServers.find((x) => x.id === btn.getAttribute("data-id"));
    if (!srv) return;
    try {
      if (act === "details") {
        selectedServerDetailId = srv.id;
        const dc = document.getElementById("srv-details-container");
        if (dc) await renderServerDetailsPanel(dc, srv.id);
      } else if (act === "verify") {
        const res = await callBackend<Array<{ status: string }>>("verifyProtection", { serverId: srv.id, live: true });
        toast(`${srv.name}: ${res[0]?.status ?? "UNKNOWN"}`);
        await refreshServersTableOnly();
      } else if (act === "assign") {
        const modal = openModal(`Assign ${srv.name} to IDE`, `<div class="field"><label for="ag-id">Target Agent ID</label><input id="ag-id" class="input" value="cursor"></div><div class="field"><label for="ag-path">Target Config Path</label><input id="ag-path" class="input mono" placeholder="/abs/path/to/mcp.json"></div><div id="ag-err" class="inline-error"></div>`, `<button class="btn" id="ag-c" type="button">Cancel</button><button class="btn btn-primary" id="ag-go" type="button">Assign</button>`);
        modal.querySelector("#ag-c")?.addEventListener("click", closeModal);
        modal.querySelector("#ag-go")?.addEventListener("click", async () => {
          try {
            await callBackend("assignServerToAgent", { serverId: srv.id, agentId: (modal.querySelector("#ag-id") as HTMLInputElement).value.trim(), configPath: (modal.querySelector("#ag-path") as HTMLInputElement).value.trim(), manifestPath: srv.manifestPath });
            closeModal(); toast("Assigned in central registry. Review & sync under IDEs & Agents.");
          } catch (e) { (modal.querySelector("#ag-err") as HTMLElement).textContent = e instanceof Error ? e.message : String(e); }
        });
      } else if (act === "protect") {
        const prev = await callBackend<{ diff: string }>("previewConfiguration", { configPath: srv.configPath, serverName: srv.name, manifestPath: srv.manifestPath });
        const modal = openModal(`Activate Protection: ${srv.name}`, `<pre class="code-block">${esc(prev.diff)}</pre>`, `<button class="btn" id="p-c" type="button">Cancel</button><button class="btn btn-primary" id="p-ok" type="button">Confirm & Protect</button>`);
        modal.querySelector("#p-c")?.addEventListener("click", closeModal);
        modal.querySelector("#p-ok")?.addEventListener("click", async () => {
          await callBackend("activateProtection", { configPath: srv.configPath, serverName: srv.name, manifestPath: srv.manifestPath, lock: true, confirm: true });
          closeModal(); toast(`Protected ${srv.name}.`); await refreshServersTableOnly();
        });
      } else if (act === "restore") {
        await callBackend("deactivateProtection", { configPath: srv.configPath, serverName: srv.name, confirm: true });
        toast(`Restored ${srv.name}.`); await refreshServersTableOnly();
      }
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
}

async function renderServers(body: HTMLElement): Promise<void> {
  setHeader("servers", `<button class="btn" id="srv-import" type="button">Import Config</button><button class="btn btn-primary" id="srv-add" type="button">Add MCP Server</button>`);
  // Render filter controls ONCE so typing never destroys focused inputs!
  body.innerHTML = `
    <div class="toolbar">
      <input id="srv-search" class="input" aria-label="Search MCP servers" style="max-width:280px" placeholder="Search servers..." value="${esc(serverSearch)}">
      <select id="srv-cat" class="select" aria-label="Filter by category" style="max-width:190px">${CATEGORIES.map((c) => `<option value="${c}" ${c === serverFilterCategory ? "selected" : ""}>${c}</option>`).join("")}</select>
    </div>
    <div id="srv-table-container"><div class="stat-foot">Loading MCP servers...</div></div>
    <div id="srv-details-container"></div>
  `;
  document.getElementById("srv-search")?.addEventListener("input", (e) => {
    serverSearch = (e.target as HTMLInputElement).value;
    if (serverSearchTimer !== undefined) window.clearTimeout(serverSearchTimer);
    serverSearchTimer = window.setTimeout(() => void refreshServersTableOnly(), 200);
  });
  document.getElementById("srv-cat")?.addEventListener("change", (e) => {
    serverFilterCategory = (e.target as HTMLSelectElement).value;
    void refreshServersTableOnly();
  });
  document.getElementById("srv-import")?.addEventListener("click", () => {
    const modal = openModal("Import JSON/YAML Configuration", `<div class="field"><label for="imp-raw">Config Content</label><textarea id="imp-raw" class="textarea mono"></textarea></div><div id="imp-out"></div>`, `<button class="btn" id="imp-cancel" type="button">Cancel</button><button class="btn" id="imp-prev" type="button">Preview</button><button class="btn btn-primary" id="imp-go" type="button">Import</button>`);
    modal.querySelector("#imp-cancel")?.addEventListener("click", closeModal);
    const go = async (dryRun: boolean) => {
      try {
        const res = await callBackend<unknown>("importMcpConfiguration", { content: (modal.querySelector("#imp-raw") as HTMLTextAreaElement).value, dryRun });
        modal.querySelector("#imp-out")!.innerHTML = `<pre class="code-block">${esc(JSON.stringify(res, null, 2))}</pre>`;
        if (!dryRun) { toast("Imported configuration."); closeModal(); await refreshServersTableOnly(); }
      } catch (e) { modal.querySelector("#imp-out")!.innerHTML = `<div class="notice notice-danger">${esc(e instanceof Error ? e.message : String(e))}</div>`; }
    };
    modal.querySelector("#imp-prev")?.addEventListener("click", () => void go(true));
    modal.querySelector("#imp-go")?.addEventListener("click", () => void go(false));
  });
  document.getElementById("srv-add")?.addEventListener("click", openAddServerModal);
  await refreshServersTableOnly();
  if (selectedServerDetailId) {
    const dc = document.getElementById("srv-details-container");
    if (dc) await renderServerDetailsPanel(dc, selectedServerDetailId);
  }
}

async function renderPolicies(body: HTMLElement): Promise<void> {
  setHeader("policies", `<button class="btn btn-primary" id="pol-gen" type="button">Generate Preset</button>`);
  cachedServers = await callBackend<ServerData[]>("listMcpServers");
  if (!policyState.serverId && cachedServers[0]) { policyState.serverId = cachedServers[0].id; policyState.manifestPath = cachedServers[0].manifestPath ?? ""; }
  const history = policyState.manifestPath ? await callBackend<PolicyHistoryItem[]>("getPolicyHistory", { manifestPath: policyState.manifestPath }) : [];
  if (currentView !== "policies") return;
  body.innerHTML = `
    <div class="card">
      <div class="grid-2">
        <div class="field"><label for="pol-s">Server</label><select id="pol-s" class="select">${cachedServers.map((s) => `<option value="${esc(s.id)}" ${s.id === policyState.serverId ? "selected" : ""}>${esc(s.name)} (${esc(s.category)})</option>`).join("")}</select></div>
        <div class="field"><label for="pol-p">Preset</label><select id="pol-p" class="select">${PRESETS.map((p) => `<option value="${p}" ${p === policyState.preset ? "selected" : ""}>${p}</option>`).join("")}</select></div>
      </div>
      <div class="notice"><strong>Policy Presets & Semantic Controls:</strong> Strict/Read-only database presets emit lexical SQL tokenizer rules (<code>semantic.sql</code>). Terminal/Git/HTTP categories emit dedicated guard checks. Tools with <code>approval.required: true</code> hold calls in <strong>Approvals</strong> and fail closed if no broker is attached.</div>
      <div class="field"><label for="pol-m">Manifest Path</label><input id="pol-m" class="input mono" value="${esc(policyState.manifestPath)}"></div>
      <div class="field"><label for="pol-y">Advanced Manifest YAML</label><textarea id="pol-y" class="textarea mono" style="min-height:200px">${esc(policyState.yaml)}</textarea></div>
      <div class="row-actions"><button class="btn" id="pol-val" type="button">Validate</button><button class="btn btn-primary" id="pol-save" type="button">Save Policy</button></div>
      <div id="pol-res"></div>
    </div>
    <div class="card"><h2 class="card-title">Policy History & Rollback</h2>${history.length === 0 ? `<div class="stat-foot">No snapshots yet.</div>` : history.map((h) => `<div class="toolbar"><code>${esc(h.snapshotId)}</code> <span>${esc(h.reason)}</span> <button class="btn btn-sm" data-rb="${esc(h.snapshotId)}" type="button">Rollback</button></div>`).join("")}</div>
  `;
  document.getElementById("pol-gen")?.addEventListener("click", async () => {
    const srv = cachedServers.find((x) => x.id === (document.getElementById("pol-s") as HTMLSelectElement).value);
    if (!srv) return;
    policyState.preset = (document.getElementById("pol-p") as HTMLSelectElement).value;
    const gen = await callBackend<GeneratedPolicy>("generatePolicy", { serverName: srv.name, command: srv.upstreamCommand ?? srv.command ?? "npx", args: srv.upstreamArgs ?? srv.args ?? [], envAllow: srv.envKeys, category: srv.category, preset: policyState.preset, tools: srv.tools });
    policyState.generated = gen; policyState.yaml = gen.yaml; toast("Policy generated."); void renderView();
  });
  document.getElementById("pol-val")?.addEventListener("click", async () => {
    const yaml = (document.getElementById("pol-y") as HTMLTextAreaElement).value;
    const res = await callBackend<GeneratedPolicy["validation"]>("validatePolicy", { yaml });
    document.getElementById("pol-res")!.innerHTML = `<div class="notice ${res.valid ? "notice-ok" : "notice-danger"}">${statusBadge(res.valid ? "OK" : "FAIL")} ${res.schemaErrors.map(esc).join("; ")} ${res.conflicts.map((c) => `${esc(c.rule)}: ${esc(c.message)}`).join("; ")}</div>`;
  });
  document.getElementById("pol-save")?.addEventListener("click", async () => {
    try { await callBackend("savePolicy", { manifestPath: (document.getElementById("pol-m") as HTMLInputElement).value.trim(), yaml: (document.getElementById("pol-y") as HTMLTextAreaElement).value, preset: policyState.preset }); toast("Saved with snapshot backup."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  body.querySelectorAll("[data-rb]").forEach((btn) => btn.addEventListener("click", async () => {
    await callBackend("rollbackPolicy", { manifestPath: policyState.manifestPath, snapshotId: btn.getAttribute("data-rb") });
    toast("Rolled back policy."); void renderView();
  }));
}

async function renderGates(body: HTMLElement): Promise<void> {
  const gates = await callBackend<GateOverviewData>("evaluateProtectionGates");
  if (currentView !== "gates") return;
  setHeader("gates", `<button class="btn" id="gt-reval" type="button">Evaluate Gates</button><button class="btn btn-primary" id="gt-verify-all" type="button">Verify All</button>`);
  body.innerHTML = `
    <div class="card">
      <div class="card-header"><h2 class="card-title">Global Gate Evaluation (12 Authoritative Criteria)</h2>${statusBadge(gates.globalState)}</div>
      <div class="criteria-grid">
        ${gates.criteriaChecks.map((c) => `<div class="criteria-item"><div class="criteria-head"><strong>${esc(c.label)}</strong>${statusBadge(c.status)}</div><div class="stat-foot">${esc(c.detail)}</div></div>`).join("")}
      </div>
    </div>
    <div class="card">
      <h2 class="card-title">Per-Integration Protection Gates (${gates.integrations.length})</h2>
      ${gates.integrations.length === 0 ? `<div class="empty-state">No integrations discovered yet.</div>` : `
      <div class="table-wrap"><table><thead><tr><th>Integration</th><th>Transport</th><th>Gate State</th><th>Routing / Policy / Verify</th><th>Risk & Remediation</th><th>Actions</th></tr></thead><tbody>
      ${gates.integrations.map((g) => `<tr>
        <td><strong>${esc(g.serverName)}</strong><div class="stat-foot">${esc(g.agentDisplayName)} · ${esc(g.category)}</div></td>
        <td>${esc(g.transport)}</td>
        <td>${statusBadge(g.state)}<div class="stat-foot">${esc(g.lastFailure ?? "")}</div></td>
        <td><div class="row-actions">${statusBadge(g.gatewayRoutingStatus)} ${statusBadge(g.policyStatus)} ${statusBadge(g.verificationStatus)}</div></td>
        <td><div>${esc(g.riskExplanation)}</div><div class="stat-foot">${g.remediations.map(esc).join(" · ")}</div></td>
        <td><div class="row-actions">
          <button class="btn btn-sm" data-gact="verify" data-sid="${esc(g.serverId)}" type="button">Verify</button>
          <button class="btn btn-sm" data-gact="policy" data-sid="${esc(g.serverId)}" type="button">Policy</button>
          ${g.revoked
            ? `<button class="btn btn-sm btn-primary" data-gact="restore" data-sid="${esc(g.serverId)}" type="button">Restore Auth</button>`
            : `<button class="btn btn-sm btn-danger" data-gact="revoke" data-sid="${esc(g.serverId)}" type="button">Revoke Auth</button>`}
        </div></td>
      </tr>`).join("")}
      </tbody></table></div>`}
    </div>
  `;
  document.getElementById("gt-reval")?.addEventListener("click", () => void renderView());
  document.getElementById("gt-verify-all")?.addEventListener("click", async () => { await callBackend("verifyProtection", { live: false }); toast("Re-verified all integrations."); void renderView(); });
  body.querySelectorAll("[data-gact]").forEach((btn) => btn.addEventListener("click", async () => {
    const act = btn.getAttribute("data-gact");
    const sid = btn.getAttribute("data-sid")!;
    try {
      if (act === "verify") {
        const res = await callBackend<Array<{ status: string }>>("verifyProtection", { serverId: sid, live: true });
        toast(`Verified: ${res[0]?.status ?? "UNKNOWN"}`);
      } else if (act === "policy") {
        policyState.serverId = sid;
        currentView = "policies";
      } else if (act === "revoke") {
        await callBackend("revokeIntegrationAuthorization", { serverId: sid, confirm: true });
        toast("Integration authorization revoked (BLOCKED).");
      } else if (act === "restore") {
        await callBackend("restoreIntegrationAuthorization", { serverId: sid, confirm: true });
        toast("Authorization restored; run Verify to re-establish protection.");
      }
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
}

async function renderGateway(body: HTMLElement): Promise<void> {
  const [gw, bypass] = await Promise.all([callBackend<GatewayData>("getGatewayStatus"), callBackend<BypassData>("assessBypassPosture")]);
  if (currentView !== "gateway") return;
  setHeader("gateway", `<button class="btn" id="gw-tog" type="button">${gw.monitorActive ? "Stop Monitor" : "Start Monitor"}</button>`);
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Gateway</span><div class="stat-value">${statusBadge(gw.healthy ? "HEALTHY" : "ERROR")}</div></div>
      <div class="card"><span class="stat-label">OS Sandbox</span><div class="stat-value">${esc(gw.osSandboxBackend)}</div><div class="stat-foot">${gw.osSandboxAvailable ? "Available" : "Unavailable (fails closed on required)"}</div></div>
      <div class="card"><span class="stat-label">Bypass Posture</span><div class="stat-value">${statusBadge(bypass.scoreLabel)}</div><div class="stat-foot">${bypass.directUnroutedCount} direct · ${bypass.duplicateDirectCount} duplicates</div></div>
      <div class="card"><span class="stat-label">Transports</span><div class="stat-foot">stdio · Streamable HTTP (<code>proxy-http</code>) · Legacy SSE (<code>proxy-sse</code>)</div></div>
    </div>
    <div class="card"><h2 class="card-title">Bypass Findings & Residual Risks</h2>
      ${bypass.findings.map((f) => `<div class="notice notice-warn">${statusBadge(f.severity)} <strong>${esc(f.rule)}:</strong> ${esc(f.detail)} — ${esc(f.remediation)}</div>`).join("") || `<div class="notice notice-ok">No direct-upstream bypass issues detected in scanned configs.</div>`}
      <div class="stat-foot">${bypass.residualRisks.map((r) => `• ${esc(r)}`).join("<br>")}</div>
    </div>
  `;
  document.getElementById("gw-tog")?.addEventListener("click", async () => { await callBackend(gw.monitorActive ? "stopGatewayMonitor" : "startGatewayMonitor"); void renderView(); });
}

async function renderApprovals(body: HTMLElement): Promise<void> {
  setHeader("approvals", `<button class="btn" id="al-ref" type="button">Refresh</button>`);
  const approvals = await callBackend<ApprovalData[]>("listApprovals", {});
  if (currentView !== "approvals") return;
  body.innerHTML = approvals.length === 0
    ? `<div class="empty-state">No pending or recent approval requests. Tools configured with <code>approval.required: true</code> hold calls here awaiting your explicit decision (bound to request hash, default DENY on timeout).</div>`
    : approvals.map((a) => `
      <div class="card">
        <div class="card-header"><h2 class="card-title">${esc(a.serverName)}.${esc(a.toolName)}</h2>${statusBadge(a.status)}</div>
        <div class="stat-foot">Requesting agent: ${esc(a.agentId)} · Expires: ${esc(a.expiresAt)}</div>
        <p>${esc(a.sanitizedSummary)}</p>
        <div class="stat-foot">Reason: ${esc(a.reason)} · Bound hash: <code>${esc(a.requestHash.slice(0, 16))}…</code></div>
        ${a.status === "pending" ? `<div class="row-actions"><button class="btn btn-primary btn-sm" data-apr="approve" data-id="${esc(a.approvalId)}" data-hash="${esc(a.requestHash)}" type="button">Approve Once</button><button class="btn btn-danger btn-sm" data-apr="deny" data-id="${esc(a.approvalId)}" data-hash="${esc(a.requestHash)}" type="button">Deny</button></div>` : ""}
      </div>`).join("");
  document.getElementById("al-ref")?.addEventListener("click", () => void renderView());
  body.querySelectorAll("[data-apr]").forEach((btn) => btn.addEventListener("click", async () => {
    try {
      await callBackend("decideApproval", { approvalId: btn.getAttribute("data-id"), decision: btn.getAttribute("data-apr"), expectedRequestHash: btn.getAttribute("data-hash") });
      toast(`Approval ${btn.getAttribute("data-apr")}d.`); void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
}

async function refreshEventsTableOnly(): Promise<void> {
  const seq = ++eventQuerySeq;
  const tableWrap = document.getElementById("ev-table-container");
  if (!tableWrap) return;
  const query: Record<string, unknown> = { limit: eventFilter.limit, offset: eventFilter.offset };
  if (eventFilter.search.trim()) query.search = eventFilter.search.trim();
  if (eventFilter.severity) query.severity = eventFilter.severity;
  if (eventFilter.server.trim()) query.server = eventFilter.server.trim();
  const page = await callBackend<EventPage>("getSecurityEvents", query);
  if (seq !== eventQuerySeq) return; // Discard stale async response!
  tableWrap.innerHTML = page.events.length === 0
    ? `<div class="empty-state">No security events match your current query.</div>`
    : `<div class="table-wrap"><table><thead><tr><th>When</th><th>What Happened</th><th>Decision</th><th>Why (Rule)</th><th>Next Step</th></tr></thead><tbody>
      ${page.events.map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${esc(e.server)}${e.tool ? `.${esc(e.tool)}` : ""} — ${esc(e.reason)}</td><td>${statusBadge(e.decision)} ${statusBadge(e.severity)}</td><td><code>${esc(e.rule)}</code></td><td>${e.decision === "block" ? "Review policy rule if legitimate." : "No action needed."}</td></tr>`).join("")}
      </tbody></table></div>`;
}

async function renderEvents(body: HTMLElement): Promise<void> {
  setHeader("events", `<button class="btn" id="ev-ref" type="button">Refresh</button>`);
  // Render filter controls ONCE so typing never destroys focused inputs!
  body.innerHTML = `
    <div class="toolbar">
      <input id="ev-q" class="input" aria-label="Search security events" style="max-width:280px" placeholder="Search events..." value="${esc(eventFilter.search)}">
      <select id="ev-sev" class="select" aria-label="Filter by severity" style="max-width:170px">
        <option value="">All severities</option>
        ${["info", "low", "medium", "high", "critical"].map((s) => `<option value="${s}" ${eventFilter.severity === s ? "selected" : ""}>${s}</option>`).join("")}
      </select>
    </div>
    <div id="ev-table-container"><div class="stat-foot">Loading security events...</div></div>
  `;
  document.getElementById("ev-ref")?.addEventListener("click", () => void refreshEventsTableOnly());
  document.getElementById("ev-q")?.addEventListener("input", (e) => {
    eventFilter.search = (e.target as HTMLInputElement).value;
    if (eventSearchTimer !== undefined) window.clearTimeout(eventSearchTimer);
    eventSearchTimer = window.setTimeout(() => void refreshEventsTableOnly(), 200);
  });
  document.getElementById("ev-sev")?.addEventListener("change", (e) => {
    eventFilter.severity = (e.target as HTMLSelectElement).value;
    void refreshEventsTableOnly();
  });
  await refreshEventsTableOnly();
}

async function renderAudit(body: HTMLElement): Promise<void> {
  setHeader("audit", `<button class="btn btn-primary" id="ev-exp" type="button">Export Evidence</button>`);
  const audit = await callBackend<AuditData>("getAuditStatus");
  if (currentView !== "audit") return;
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Audit Health</span><div class="stat-value">${statusBadge(audit.healthy ? "HEALTHY" : "FAIL")}</div></div>
      <div class="card"><span class="stat-label">Chains Checked</span><div class="stat-value">${audit.checks.length}</div></div>
      <div class="card"><span class="stat-label">Policy Snapshots</span><div class="stat-value">${audit.policyHistoryCount}</div></div>
      <div class="card"><span class="stat-label">Backups</span><div class="stat-value">${audit.backupCount}</div></div>
    </div>
    <div class="card"><h2 class="card-title">Verified Audit Chains</h2>
      ${audit.checks.length === 0 ? `<div class="stat-foot">No audit log files discovered yet.</div>` : `
      <div class="table-wrap"><table><thead><tr><th>Source</th><th>Path</th><th>Records</th><th>Status</th></tr></thead><tbody>
      ${audit.checks.map((c) => `<tr><td>${esc(c.source)}</td><td><code>${esc(c.path)}</code></td><td>${c.records ?? "—"}</td><td>${statusBadge(c.ok ? "PASS" : "FAIL")} ${esc(c.problem ?? "")}</td></tr>`).join("")}
      </tbody></table></div>`}
    </div>
  `;
  document.getElementById("ev-exp")?.addEventListener("click", () => {
    const modal = openModal("Export Evidence Bundle", `<div class="field"><label for="ex-p">Output Path</label><input id="ex-p" class="input mono" placeholder="/abs/path/evidence.json"></div>`, `<button class="btn" id="ex-c" type="button">Cancel</button><button class="btn btn-primary" id="ex-g" type="button">Export</button>`);
    modal.querySelector("#ex-c")?.addEventListener("click", closeModal);
    modal.querySelector("#ex-g")?.addEventListener("click", async () => {
      await callBackend("exportEvidence", { outputPath: (modal.querySelector("#ex-p") as HTMLInputElement).value.trim(), format: "json", runSuite: false });
      closeModal(); toast("Exported sanitized evidence bundle.");
    });
  });
}

async function renderThreats(body: HTMLElement): Promise<void> {
  setHeader("threats", `<button class="btn" id="th-ref" type="button">Refresh</button>`);
  const th = await callBackend<ThreatSummaryData>("getThreatDetectionSummary");
  if (currentView !== "threats") return;
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Blocked Calls</span><div class="stat-value">${th.blockedCalls}</div><div class="stat-foot">${th.policyViolations} policy violations</div></div>
      <div class="card"><span class="stat-label">P7 Detections</span><div class="stat-value">${th.p7Detections}</div><div class="stat-foot">Runtime threat chains</div></div>
      <div class="card"><span class="stat-label">Config Drift</span><div class="stat-value">${th.configDriftCount}</div><div class="stat-foot">${th.bypassRiskCount} bypass risk(s)</div></div>
      <div class="card"><span class="stat-label">Revoked / Pending</span><div class="stat-value">${th.revokedCount} / ${th.pendingApprovals}</div><div class="stat-foot">Blocked / awaiting decision</div></div>
    </div>
    <div class="card"><h2 class="card-title">Recent High-Signal Threats & Denials</h2>
      ${th.recentThreats.length === 0 ? `<div class="empty-state">No high-signal threat events or blocked calls recorded.</div>` : `
      <div class="table-wrap"><table><thead><tr><th>When</th><th>Source</th><th>Server / Tool</th><th>Rule</th><th>Decision</th></tr></thead><tbody>
      ${th.recentThreats.map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${esc(e.source)}</td><td>${esc(e.server)}${e.tool ? `.${esc(e.tool)}` : ""}</td><td><code>${esc(e.rule)}</code></td><td>${statusBadge(e.decision)} ${statusBadge(e.severity)}</td></tr>`).join("")}
      </tbody></table></div>`}
      <div class="stat-foot">${th.notes.map((n) => `• ${esc(n)}`).join("<br>")}</div>
    </div>
  `;
  document.getElementById("th-ref")?.addEventListener("click", () => void renderView());
}

async function renderDiagnostics(body: HTMLElement): Promise<void> {
  setHeader("diagnostics", `<button class="btn" id="dg-reinit" type="button">Reinitialize Backend</button><button class="btn btn-primary" id="dg-ref" type="button">Run Checks</button>`);
  const [diag, ipc] = await Promise.all([callBackend<DiagnosticsData>("runDiagnostics"), getLifecycleStatus()]);
  if (currentView !== "diagnostics") return;
  body.innerHTML = `
    <div class="card">
      <div class="card-header"><h2 class="card-title">Overall Diagnostics Status (15 Subsystems)</h2>${statusBadge(diag.overallStatus)}</div>
      <p class="stat-foot">IPC Dispatcher: ${statusBadge(ipc.state)} · Requests: ${ipc.requestCount ?? 0} · Errors: ${ipc.errorCount ?? 0} · Restarts: ${ipc.restartCount ?? 0} · In-flight: ${ipc.inFlightCount ?? 0}</p>
      <div class="table-wrap"><table><thead><tr><th>Subsystem</th><th>Status</th><th>Details</th><th>Recovery</th></tr></thead><tbody>
      ${diag.subsystems.map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td>${statusBadge(s.status)}</td><td>${esc(s.detail)}${s.error ? `<div class="stat-foot">${esc(s.error)}</div>` : ""}</td>
        <td>${s.recoveryAction ? `<button class="btn btn-sm" data-rec="${esc(s.recoveryAction)}" type="button">${esc(s.recoveryAction === "clear-lockdown" ? "Clear Lockdown" : s.recoveryAction)}</button>` : "—"}</td></tr>`).join("")}
      </tbody></table></div>
    </div>
  `;
  document.getElementById("dg-ref")?.addEventListener("click", () => void renderView());
  document.getElementById("dg-reinit")?.addEventListener("click", async () => {
    const next = await reinitializeBackend();
    toast(`Backend reinitialized (${next.state}).`);
    void renderView();
  });
  body.querySelectorAll("[data-rec]").forEach((btn) => btn.addEventListener("click", async () => {
    const action = btn.getAttribute("data-rec")!;
    try {
      if (action === "clear-lockdown") {
        await callBackend("clearEmergencyShutdown", { confirm: true });
        toast("Emergency lockdown cleared; run Verify All.");
      } else {
        const res = await callBackend<{ detail: string }>("runRecoveryAction", { action });
        toast(res.detail);
      }
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
}

async function renderSkills(body: HTMLElement): Promise<void> {
  setHeader("skills", `<button class="btn btn-primary" id="sk-install-all" type="button">Install /pincullis for All IDEs</button>`);
  const st = await callBackend<SkillStatusData>("getSkillStatus");
  if (currentView !== "skills") return;
  body.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <div class="card-header"><h2 class="card-title">Pincullis Skill Edition (<code>${esc(st.command)}</code>)</h2>${statusBadge(st.compatibility.compatible ? "COMPATIBLE" : "DEGRADED")}</div>
        <div class="stat-foot">Skill v${esc(st.packageVersion)} · Engine v${esc(st.compatibility.engineVersion)} · Desktop v${esc(st.compatibility.desktopVersion)} · Installed hosts: ${st.installedCount}/${st.hosts.length}</div>
        <div class="notice notice-ok"><strong>Shared Security Engine:</strong> <code>${esc(st.authorizationModel)}</code>. The <code>/pincullis</code> skill is a conversational interface only and never independently authorizes tool execution.</div>
      </div>
      <div class="card">
        <h2 class="card-title">Try Conversational Command (Live Backend)</h2>
        <div class="toolbar">
          <input id="sk-cmd" class="input mono" aria-label="/pincullis command input" placeholder="status | discover ides | servers | inspect | drift | diagnostics" value="status">
          <button class="btn btn-primary" id="sk-run" type="button">Run</button>
        </div>
        <pre id="sk-out" class="code-block">Enter a /pincullis command above and click Run.</pre>
      </div>
    </div>
    <div class="card">
      <h2 class="card-title">Host IDE Installations</h2>
      <div class="table-wrap"><table><thead><tr><th>Host IDE</th><th>Status</th><th>Target Directory</th><th>Details</th><th>Action</th></tr></thead><tbody>
      ${st.hosts.map((h) => `<tr>
        <td><strong>${esc(h.displayName)}</strong></td>
        <td>${statusBadge(h.installed ? (h.compatible && h.sha256Match ? "VERIFIED" : "PARTIAL") : "UNKNOWN")}</td>
        <td><code>${esc(h.targetPath)}</code></td>
        <td>${esc(h.reason)}</td>
        <td><div class="row-actions">
          <button class="btn btn-sm btn-primary" data-sk-inst="${esc(h.hostId)}" type="button">${h.installed ? "Reinstall" : "Install"}</button>
          ${h.installed ? `<button class="btn btn-sm btn-danger" data-sk-rm="${esc(h.hostId)}" type="button">Remove</button>` : ""}
        </div></td>
      </tr>`).join("")}
      </tbody></table></div>
      <div class="stat-foot">${st.limitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
    </div>
  `;
  document.getElementById("sk-install-all")?.addEventListener("click", async () => {
    try { await callBackend("installSkill", { hostId: "all", confirm: true }); toast("Installed /pincullis skill across all supported hosts."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  body.querySelectorAll("[data-sk-inst]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await callBackend("installSkill", { hostId: btn.getAttribute("data-sk-inst"), confirm: true }); toast("Skill installed with backup."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
  body.querySelectorAll("[data-sk-rm]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await callBackend("removeSkill", { hostId: btn.getAttribute("data-sk-rm"), confirm: true }); toast("Skill removed."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
  document.getElementById("sk-run")?.addEventListener("click", async () => {
    const cmd = (document.getElementById("sk-cmd") as HTMLInputElement).value.trim() || "status";
    const out = document.getElementById("sk-out")!;
    try {
      const res = await callBackend<SkillCommandResult>("runSkillCommand", { command: cmd, confirm: false });
      out.textContent = `[${res.intent}] ${res.summary}\n${res.warnings.length ? "Warnings: " + res.warnings.join(" | ") : ""}`;
    } catch (e) { out.textContent = e instanceof Error ? e.message : String(e); }
  });
}

interface SettingExplain {
  what: string; why: string; impact: string; def: string; rec: string; when: string; lim: string; policy: string;
}
function explainHtml(ex: SettingExplain): string {
  return `<details class="setting-details"><summary>Explain this setting (8-point guide)</summary>
    <div class="setting-explain-grid">
      <div><strong>What it does:</strong> ${esc(ex.what)}</div>
      <div><strong>Why it matters:</strong> ${esc(ex.why)}</div>
      <div><strong>Security impact:</strong> ${esc(ex.impact)}</div>
      <div><strong>Default:</strong> ${esc(ex.def)}</div>
      <div><strong>Recommended:</strong> ${esc(ex.rec)}</div>
      <div><strong>When to change:</strong> ${esc(ex.when)}</div>
      <div><strong>Limitations:</strong> ${esc(ex.lim)}</div>
      <div><strong>Related policy:</strong> ${esc(ex.policy)}</div>
    </div></details>`;
}

async function renderSettings(body: HTMLElement): Promise<void> {
  setHeader("settings", `<span id="set-dirty-pill" class="badge badge-unknown">All changes saved</span><button class="btn btn-primary" id="set-save" type="button">Save Preferences</button>`);
  const [settings, siem] = await Promise.all([callBackend<SettingsData>("getSettings"), callBackend<SiemData>("getSiemStatus")]);
  if (currentView !== "settings") return;
  const markDirty = () => {
    const p = document.getElementById("set-dirty-pill");
    if (p) { p.className = "badge badge-warn"; p.textContent = "Unsaved changes"; }
  };

  body.innerHTML = `
    <div class="grid-2">
      <div class="setting-item">
        <h2 class="card-title">1. Appearance & Accessibility</h2>
        <div class="field"><label for="set-theme">Color Theme</label><select id="set-theme" class="select"><option value="dark" ${settings.theme === "dark" ? "selected" : ""}>Dark</option><option value="light" ${settings.theme === "light" ? "selected" : ""}>Light</option><option value="system" ${settings.theme === "system" ? "selected" : ""}>System</option></select></div>
        ${explainHtml({ what: "Switches between WCAG 2.2 AA high-contrast dark, light, or OS-matched palettes.", why: "Improves readability and reduces eye strain during security reviews.", impact: "None (presentation only).", def: "dark", rec: "system or dark", when: "When viewing in bright environments.", lim: "Does not alter OS accessibility flags.", policy: "UI preference only" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">2. Startup & System Tray</h2>
        <label><input id="set-tray" type="checkbox" ${settings.minimizeToTray ? "checked" : ""}> Minimize to tray when closing window</label>
        ${explainHtml({ what: "Keeps the desktop monitor running in the OS tray on close.", why: "Allows quick status checks and background monitoring.", impact: "Low — quit explicitly via Tray → Quit Pincullis.", def: "false", rec: "true for continuous workstations", when: "If you prefer closing exits the app immediately.", lim: "Headless Linux environments may omit tray.", policy: "Desktop lifecycle" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">3. Updates & Signature Verification</h2>
        <label><input id="set-upd" type="checkbox" ${settings.autoCheckUpdates ? "checked" : ""}> Check for signed release updates</label>
        ${explainHtml({ what: "Controls verification against Ed25519-signed release manifests.", why: "Prevents tampered or downgraded installers.", impact: "Unsigned or downgraded updates are always rejected.", def: "false", rec: "false until release key infrastructure is configured", when: "When your org publishes signed update feeds.", lim: "Unsigned builds remain manual download (LIM-10).", policy: "updates.verify" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">4. Security Defaults & Presets</h2>
        <div class="field"><label for="set-preset">Default Policy Preset</label><select id="set-preset" class="select">${PRESETS.map((p) => `<option value="${p}" ${settings.defaultPolicyPreset === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
        ${explainHtml({ what: "Sets the initial preset offered when creating new MCP server policies.", why: "Enforces least privilege from the start.", impact: "High — strict denies write/exec/network tools by default.", def: "strict", rec: "strict", when: "Only when explicitly building dev workspaces.", lim: "Existing manifests are not overwritten automatically.", policy: "default: deny" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">5. Gateway & Transports</h2>
        <div class="stat-foot">stdio (established) · Streamable HTTP (<code>proxy-http</code>) · Legacy SSE (<code>proxy-sse</code>)</div>
        ${explainHtml({ what: "Summarizes enforced MCP transports supported by this build.", why: "Unknown or unrouted transports fail closed.", impact: "Critical — never fall back directly to upstream.", def: "stdio-first", rec: "Route every server through Pincullis", when: "Review when adding remote HTTP/SSE endpoints.", lim: "Remote transports require explicit gateway routing & TLS.", policy: "transport.enforce" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">6. Tool-Definition SHA-256 Pinning</h2>
        <div class="stat-foot">Canonical SHA-256 pin store: <code>tool-pins.json</code> (tamper-verified)</div>
        ${explainHtml({ what: "Detects NEW, MODIFIED, and REMOVED MCP tool definitions and identity changes.", why: "Stops rug-pull and silent schema tampering attacks.", impact: "Critical — modified tools are blocked until explicit reapproval.", def: "Always enabled (fail-closed)", rec: "Keep enabled", when: "Reapprove only after reviewing exact field diffs.", lim: "Matching hash proves immutability, not inherent safety.", policy: "lock.definition-changed" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">7. Interactive Approvals</h2>
        <div class="stat-foot">Call-holding approvals bound to request hash · Timeout default: DENY</div>
        ${explainHtml({ what: "Holds sensitive tool calls awaiting human Approve Once / Deny.", why: "Prevents unauthorized destructive operations.", impact: "High — replay and cross-request reuse are blocked.", def: "Default DENY on timeout", rec: "Enable for write/exec/destructive tools", when: "Only on tools configured with approval.required: true.", lim: "Requires active Desktop/broker listener.", policy: "approval.required" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">8. Privacy & Telemetry</h2>
        <div class="notice notice-ok">Zero undisclosed telemetry. All discovery, policy evaluation, pins, and audit logs stay local.</div>
        ${explainHtml({ what: "Documents local-only data storage and network transmission.", why: "Protects source code paths, configs, and secrets.", impact: "Zero background exfiltration.", def: "Local only", rec: "Local only", when: "Only change via explicit SIEM opt-in below.", lim: "External IDE clients manage their own telemetry.", policy: "privacy.local-only" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">9. Audit & Evidence Retention</h2>
        <div class="field"><label for="set-audit-env">P10 Audit HMAC Key Env Name</label><input id="set-audit-env" class="input mono" value="${esc(settings.auditKeyEnvName ?? "PINCULLIS_P10_AUDIT_KEY")}"></div>
        ${explainHtml({ what: "Specifies the environment variable name holding the P10 audit HMAC key.", why: "Verifies tamper-evident audit hash chains without storing raw keys.", impact: "Medium — raw secrets are never written to settings.json.", def: "PINCULLIS_P10_AUDIT_KEY", rec: "Keep default env name", when: "If your deployment uses a custom secret name.", lim: "Does not create or rotate the key automatically.", policy: "audit.hmac" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">10. Opt-In SIEM Integration (${statusBadge(siem.lastDeliveryStatus)})</h2>
        <div class="field"><label for="siem-fmt">Format</label><select id="siem-fmt" class="select"><option value="webhook" ${siem.format === "webhook" ? "selected" : ""}>Webhook JSON</option><option value="otlp-http" ${siem.format === "otlp-http" ? "selected" : ""}>OTLP/HTTP JSON</option></select></div>
        <div class="field"><label for="siem-url">HTTPS Endpoint (optional)</label><input id="siem-url" class="input mono" placeholder="https://siem.example.com/ingest"></div>
        <div class="row-actions"><button class="btn btn-sm" id="siem-save" type="button">Enable SIEM</button><button class="btn btn-sm" id="siem-flush" type="button">Flush Now</button></div>
        ${explainHtml({ what: "Forwards sanitized security events to an explicit HTTPS SIEM endpoint.", why: "Supports enterprise SOC monitoring.", impact: "Only sends redacted metadata after opt-in.", def: "disabled", rec: "disabled for local-only users", when: "When integrating with a corporate SIEM.", lim: "External SIEM delivery requires valid credentials (LIM-11).", policy: "siem.export" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">11. Advanced Mode & Diagnostics</h2>
        <label><input id="set-adv" type="checkbox" ${settings.advancedMode ? "checked" : ""}> Enable Advanced Mode (exposes raw manifest & IPC diagnostics details)</label>
        ${explainHtml({ what: "Reveals low-level manifest paths, hashes, and IPC lifecycle counters.", why: "Helps security engineers debug integrations.", impact: "Low — never bypasses gateway enforcement.", def: "false", rec: "false for non-technical users", when: "During audits, troubleshooting, or incident response.", lim: "Does not unlock unsafe shell execution.", policy: "ui.advanced" })}
      </div>
    </div>
  `;
  ["set-theme", "set-tray", "set-upd", "set-preset", "set-audit-env", "set-adv"].forEach((id) => {
    document.getElementById(id)?.addEventListener("change", markDirty);
    document.getElementById(id)?.addEventListener("input", markDirty);
  });
  document.getElementById("set-save")?.addEventListener("click", async () => {
    try {
      const theme = (document.getElementById("set-theme") as HTMLSelectElement).value as SettingsData["theme"];
      const minimizeToTray = (document.getElementById("set-tray") as HTMLInputElement).checked;
      const autoCheckUpdates = (document.getElementById("set-upd") as HTMLInputElement).checked;
      const defaultPolicyPreset = (document.getElementById("set-preset") as HTMLSelectElement).value;
      const auditKeyEnvName = (document.getElementById("set-audit-env") as HTMLInputElement).value.trim() || undefined;
      const advancedMode = (document.getElementById("set-adv") as HTMLInputElement).checked;
      await callBackend("updateSettings", { theme, minimizeToTray, autoCheckUpdates, defaultPolicyPreset, auditKeyEnvName, advancedMode });
      applyTheme(theme);
      const p = document.getElementById("set-dirty-pill");
      if (p) { p.className = "badge badge-ok"; p.textContent = "✓ Saved"; }
      toast("Preferences saved.");
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("siem-save")?.addEventListener("click", async () => {
    try {
      await callBackend("configureSiem", { enabled: true, format: (document.getElementById("siem-fmt") as HTMLSelectElement).value, endpoint: (document.getElementById("siem-url") as HTMLInputElement).value.trim() });
      toast("SIEM exporter configured."); void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("siem-flush")?.addEventListener("click", async () => {
    const res = await callBackend<SiemData>("flushSiem");
    toast(`SIEM status: ${res.lastDeliveryStatus} (delivered=${res.deliveredCount})`); void renderView();
  });
}

async function openWizard(): Promise<void> {
  wizardStep = 0;
  const draw = () => {
    const pills = WIZARD_STEPS.map((l, i) => `<span class="step-pill ${i === wizardStep ? "current" : i < wizardStep ? "done" : ""}">${i + 1}. ${esc(l)}</span>`).join("");
    const modal = openModal(`Setup Wizard (${wizardStep + 1}/9): ${WIZARD_STEPS[wizardStep]}`, `<div class="stepper">${pills}</div><p class="stat-foot" style="margin-top:12px">Step ${wizardStep + 1} guides you safely without modifying any external configuration silently.</p>`, `<button class="btn" id="w-x" type="button">Close</button><button class="btn" id="w-b" ${wizardStep === 0 ? "disabled" : ""} type="button">Back</button><button class="btn btn-primary" id="w-n" type="button">${wizardStep === 8 ? "Finish" : "Next"}</button>`);
    modal.querySelector("#w-x")?.addEventListener("click", closeModal);
    modal.querySelector("#w-b")?.addEventListener("click", () => { wizardStep = Math.max(0, wizardStep - 1); draw(); });
    modal.querySelector("#w-n")?.addEventListener("click", async () => {
      if (wizardStep >= 8) { await callBackend("updateSettings", { firstRunCompleted: true, firstRunStep: 9 }); closeModal(); navigate("overview"); return; }
      wizardStep++; draw();
    });
  };
  draw();
}

async function renderView(): Promise<void> {
  const seq = ++renderViewSeq;
  renderNav();
  const body = document.getElementById("view-body")!;
  try {
    if (currentView === "overview") await renderOverview(body);
    else if (currentView === "workspace") await renderWorkspace(body);
    else if (currentView === "environments") await renderEnvironments(body);
    else if (currentView === "servers") await renderServers(body);
    else if (currentView === "policies") await renderPolicies(body);
    else if (currentView === "gates") await renderGates(body);
    else if (currentView === "gateway") await renderGateway(body);
    else if (currentView === "approvals") await renderApprovals(body);
    else if (currentView === "events") await renderEvents(body);
    else if (currentView === "audit") await renderAudit(body);
    else if (currentView === "threats") await renderThreats(body);
    else if (currentView === "diagnostics") await renderDiagnostics(body);
    else if (currentView === "skills") await renderSkills(body);
    else if (currentView === "settings") await renderSettings(body);
    if (seq !== renderViewSeq) return;
    await refreshAppBar(seq);
  } catch (e) {
    if (seq !== renderViewSeq) return;
    const msg = e instanceof Error ? e.message : String(e);
    body.innerHTML = `<div class="notice notice-danger">${esc(msg)}</div>`;
    if (/BACKEND_NOT_READY|BACKEND_INIT_FAILED|DISPATCHER_UNAVAILABLE|BACKEND_SHUTTING_DOWN/.test(msg)) {
      showLifecycleOverlay(await getLifecycleStatus());
    }
  }
}

let initializedAfterReady = false;
async function initAfterReady(): Promise<void> {
  if (!initializedAfterReady) {
    initializedAfterReady = true;
    try {
      const s = await callBackend<SettingsData>("getSettings");
      applyTheme(s.theme);
    } catch { applyTheme("dark"); }
  }
  await renderView();
}

async function init(): Promise<void> {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });
  document.getElementById("nav-collapse-btn")?.addEventListener("click", (e) => {
    const nav = document.getElementById("nav")!;
    const collapsed = nav.classList.toggle("collapsed");
    (e.currentTarget as HTMLButtonElement).setAttribute("aria-expanded", String(!collapsed));
  });
  document.getElementById("appbar-connect-btn")?.addEventListener("click", () => navigate("workspace"));
  document.getElementById("appbar-add-mcp-btn")?.addEventListener("click", () => openAddServerModal());
  document.getElementById("appbar-approvals-btn")?.addEventListener("click", () => navigate("approvals"));
  document.getElementById("appbar-settings-btn")?.addEventListener("click", () => navigate("settings"));
  document.getElementById("appbar-lockdown-btn")?.addEventListener("click", () => {
    if (lastKnownLockdown) {
      const m = openModal("Clear Emergency Lockdown", `<p>Clearing lockdown resets cached verifications. You must re-verify every integration before it can return to PROTECTED.</p>`, `<button class="btn" id="ld-c" type="button">Cancel</button><button class="btn btn-primary" id="ld-ok" type="button">Clear Lockdown</button>`);
      m.querySelector("#ld-c")?.addEventListener("click", closeModal);
      m.querySelector("#ld-ok")?.addEventListener("click", async () => {
        await callBackend("clearEmergencyShutdown", { confirm: true });
        closeModal(); toast("Emergency lockdown cleared."); void renderView();
      });
    } else {
      const m = openModal("Emergency Shutdown (Fail-Closed Lockdown)", `<p>This immediately denies all pending approvals, stops the gateway monitor, and sets all integrations to BLOCKED until explicitly cleared.</p>`, `<button class="btn" id="ld-c" type="button">Cancel</button><button class="btn btn-danger" id="ld-ok" type="button">Activate Lockdown</button>`);
      m.querySelector("#ld-c")?.addEventListener("click", closeModal);
      m.querySelector("#ld-ok")?.addEventListener("click", async () => {
        await callBackend("emergencyShutdown", { reason: "Manual emergency shutdown triggered from Control Center", confirm: true });
        closeModal(); toast("Emergency lockdown ACTIVE."); void renderView();
      });
    }
  });
  document.getElementById("wizard-launch-btn")?.addEventListener("click", () => void openWizard());
  document.getElementById("theme-toggle-btn")?.addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    applyTheme(next);
    try { await callBackend("updateSettings", { theme: next }); } catch { /* ignore */ }
  });
  window.matchMedia?.("(prefers-color-scheme: light)").addEventListener?.("change", async () => {
    try { const s = await callBackend<SettingsData>("getSettings"); if (s.theme === "system") applyTheme("system"); } catch { /* ignore */ }
  });

  renderNav();
  const st = await getLifecycleStatus();
  if (!st.ready) {
    showLifecycleOverlay(st);
    return;
  }
  hideLifecycleOverlay();
  await initAfterReady();
}

void init();
