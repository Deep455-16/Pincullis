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
  | "interception"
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
  driftDetails?: string[];
  baselineEstablishedAt?: string;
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

interface InterceptionCenterData {
  generatedAt: string;
  immediateBlocks: Array<{ eventId: string; timestamp: string; severity: string; agentId?: string; server: string; tool?: string; rule: string; reason: string; remediation: string }>;
  heldApprovals: ApprovalData[];
  toolIntegrityAlerts: Array<{ serverId: string; serverName: string; toolName: string; status: string; approvedHash?: string; currentHash?: string; explanation: string; requiresReapproval: boolean }>;
  storeIntegrityOk: boolean;
  storeError?: string;
  criticalThreats: Array<{ id: string; severity: string; title: string; detail: string; remediation: string; targetView: ViewId }>;
  notifications: Array<{ id: string; severity: string; title: string; detail: string; timestamp: string; targetView: ViewId }>;
  counts: {
    allowedCount: number;
    blockedCount: number;
    warningCount: number;
    pendingApprovalCount: number;
    modifiedToolCount: number;
    newToolCount: number;
    criticalCount: number;
    needsAttentionCount: number;
    unreadNotificationCount: number;
  };
  trendPoints: Array<{ label: string; allowed: number; blocked: number; warnings: number }>;
  notes: string[];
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

const svgIcon = (pathD: string, size = 16): string =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${pathD}</svg>`;

const ICONS = {
  home: svgIcon('<path d="M3 10.5 12 3l9 7.5"/><path d="M5 10v10h14V10"/>'),
  workspace: svgIcon('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/><path d="M3 10h6"/>'),
  ides: svgIcon('<rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 18v3"/>'),
  servers: svgIcon('<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01"/>'),
  shield: svgIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'),
  shieldCheck: svgIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>'),
  shieldAlert: svgIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/>'),
  lock: svgIcon('<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'),
  gateway: svgIcon('<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>'),
  checkSquare: svgIcon('<rect x="3" y="3" width="18" height="18" rx="3"/><path d="m9 12 2 2 4-4"/>'),
  events: svgIcon('<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>'),
  audit: svgIcon('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 15l2 2 4-4"/>'),
  alert: svgIcon('<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>'),
  diag: svgIcon('<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'),
  skill: svgIcon('<path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z"/>'),
  settings: svgIcon('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1 7 17M17 7l2.1-2.1"/>'),
  clock: svgIcon('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  cube: svgIcon('<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/>'),
  chart: svgIcon('<path d="M3 3v18h18"/><path d="m7 14 4-4 4 4 5-6"/>'),
};

const NAV_ITEMS: Array<{ id: ViewId; icon: string; label: string; subtitle: string }> = [
  { id: "overview", icon: ICONS.home, label: "Overview", subtitle: "Live fail-closed MCP security posture across connected AI environments." },
  { id: "workspace", icon: ICONS.workspace, label: "Workspace", subtitle: "Unified live IDE, MCP server, tool integrity, and activity workspace." },
  { id: "environments", icon: ICONS.ides, label: "IDEs & Agents", subtitle: "Discover environments, connect clients, and resolve config sync conflicts." },
  { id: "servers", icon: ICONS.servers, label: "MCP Server Registry", subtitle: "Centralized MCP registry: add, import, inspect, pin tools, protect, and verify." },
  { id: "policies", icon: ICONS.shield, label: "Security Policies", subtitle: "Visual policy presets, diff validation, YAML editor, and rollback history." },
  { id: "gates", icon: ICONS.lock, label: "Protection Gates", subtitle: "Authoritative fail-closed gate state for every IDE-to-MCP integration." },
  { id: "gateway", icon: ICONS.gateway, label: "Gateway Operations", subtitle: "stdio, Streamable HTTP, Legacy SSE gateways, bypass posture, and sandboxing." },
  { id: "approvals", icon: ICONS.checkSquare, label: "Approvals", subtitle: "Call-holding interactive approvals bound to request identity (default DENY)." },
  { id: "interception", icon: ICONS.shieldAlert, label: "Security Interception Center", subtitle: "Immediate blocks, held approvals, modified tools, and critical threat triage." },
  { id: "events", icon: ICONS.events, label: "Security Events", subtitle: "Searchable sanitized security event log with rule references and explanations." },
  { id: "audit", icon: ICONS.audit, label: "Audit & Evidence", subtitle: "HMAC hash-chain verification, checkpoints, backups, and evidence export." },
  { id: "threats", icon: ICONS.alert, label: "Threat Detection", subtitle: "Real P7 detections, policy violations, configuration drift, and bypass risks." },
  { id: "diagnostics", icon: ICONS.diag, label: "Diagnostics", subtitle: "15-subsystem health checks and controlled fail-closed recovery actions." },
  { id: "skills", icon: ICONS.skill, label: "Skills & Agent Commands", subtitle: "Install, verify compatibility, and run /pincullis via the shared gateway (not an MCP server)." },
  { id: "settings", icon: ICONS.settings, label: "Settings", subtitle: "11 explained configuration categories with Save, Cancel, and Reset Defaults." },
];

const CATEGORIES = ["all", "filesystem", "browser", "database", "github", "git", "cloud", "terminal", "api-http", "custom"];
const PRESETS = ["strict", "balanced", "development", "read-only", "custom"];
const WIZARD_STEPS = ["Welcome", "System Check", "IDE Discovery", "MCP Discovery", "Security Setup", "Preview", "Activation", "Verification", "Dashboard"];

let currentView: ViewId = "overview";
let renderViewSeq = 0;
let cachedServers: ServerData[] = [];
let cachedNotifications: InterceptionCenterData["notifications"] = [];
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
  if (["PROTECTED", "PASS", "HEALTHY", "OK", "ALLOW", "RUNNING", "IN-SYNC", "APPROVED", "HARDENED", "DELIVERED", "VERIFIED", "VALID", "READY", "ENFORCE", "INFO", "COMPATIBLE", "ENABLED"].includes(s)) {
    return `<span class="badge badge-ok"><span aria-hidden="true">✓</span> ${esc(s)}</span>`;
  }
  if (["PARTIALLY_PROTECTED", "WARN", "MEDIUM", "OBSERVE", "STALE", "PENDING", "DRIFTED", "MODERATE", "DEGRADED", "PARTIAL", "DRIFT", "UNVERIFIED", "INITIALIZING", "NEW", "LOW", "DETECTED", "ACTION"].includes(s)) {
    return `<span class="badge badge-warn"><span aria-hidden="true">▲</span> ${esc(s)}</span>`;
  }
  if (["UNPROTECTED", "FAIL", "HIGH", "CRITICAL", "BLOCK", "BLOCKED", "CRASHED", "ERROR", "CONFLICT", "DENIED", "EXPOSED", "FAILED", "TIMEOUT", "INVALID", "EMERGENCY-LOCKDOWN", "STOPPED", "MODIFIED", "REQUIRES_REAPPROVAL"].includes(s)) {
    return `<span class="badge badge-danger"><span aria-hidden="true">✕</span> ${esc(s)}</span>`;
  }
  if (["NOT-APPLICABLE", "UNSUPPORTED", "UNKNOWN"].includes(s)) {
    return `<span class="badge badge-unknown"><span aria-hidden="true">?</span> ${esc(s)}</span>`;
  }
  return `<span class="badge badge-unknown"><span aria-hidden="true">?</span> ${esc(s)}</span>`;
}

function announce(message: string, assertive = false): void {
  const el = document.getElementById(assertive ? "sr-alert-announcer" : "sr-announcer");
  if (!el) return;
  el.textContent = "";
  window.setTimeout(() => {
    el.textContent = message;
  }, 15);
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return [...container.querySelectorAll<HTMLElement>(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
  )].filter((el) => el.offsetParent !== null || el === document.activeElement);
}

function attachFocusTrap(container: HTMLElement): (e: KeyboardEvent) => void {
  const handler = (e: KeyboardEvent) => {
    if (e.key !== "Tab") return;
    const focusables = getFocusableElements(container);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement as HTMLElement | null;
    if (e.shiftKey) {
      if (!active || active === first || !container.contains(active)) {
        e.preventDefault();
        last.focus();
      }
    } else if (!active || active === last || !container.contains(active)) {
      e.preventDefault();
      first.focus();
    }
  };
  container.addEventListener("keydown", handler);
  return handler;
}

let activeModalTrap: ((e: KeyboardEvent) => void) | null = null;
let activeLifecycleTrap: ((e: KeyboardEvent) => void) | null = null;

function setBackgroundInert(inert: boolean): void {
  const appEl = document.getElementById("app") as (HTMLElement & { inert?: boolean }) | null;
  if (!appEl) return;
  appEl.inert = inert;
  if (inert) appEl.setAttribute("aria-hidden", "true");
  else appEl.removeAttribute("aria-hidden");
}

function toast(message: string, kind: "ok" | "err" = "ok"): void {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast ${kind === "ok" ? "toast-ok" : "toast-err"}`;
  el.setAttribute("role", kind === "err" ? "alert" : "status");
  el.textContent = message;
  root.appendChild(el);
  announce(message, kind === "err");
  window.setTimeout(() => el.remove(), 4500);
}

function closeModal(): void {
  const root = document.getElementById("modal-root");
  if (!root) return;
  if (activeModalTrap) {
    root.removeEventListener("keydown", activeModalTrap);
    activeModalTrap = null;
  }
  root.classList.add("hidden");
  root.innerHTML = "";
  setBackgroundInert(false);
  lastFocusedBeforeModal?.focus();
  lastFocusedBeforeModal = null;
}

function openModal(title: string, bodyHtml: string, footerHtml: string): HTMLElement {
  lastFocusedBeforeModal = document.activeElement as HTMLElement | null;
  const root = document.getElementById("modal-root")!;
  if (activeModalTrap) {
    root.removeEventListener("keydown", activeModalTrap);
    activeModalTrap = null;
  }
  root.classList.remove("hidden");
  setBackgroundInert(true);
  root.innerHTML = `
    <div class="modal" role="document">
      <div class="card-header">
        <h2 id="modal-title" class="card-title title-md">${esc(title)}</h2>
        <button class="btn btn-ghost btn-sm" id="modal-close-x" type="button" aria-label="Close dialog">Close</button>
      </div>
      <div>${bodyHtml}</div>
      <div class="modal-footer">${footerHtml}</div>
    </div>
  `;
  activeModalTrap = attachFocusTrap(root);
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

function formatClock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 8);
  return d.toISOString().slice(11, 16);
}

function buildSparklineSvg(points: InterceptionCenterData["trendPoints"]): string {
  const w = 260;
  const h = 68;
  const pad = 6;
  const totals = points.map((p) => p.allowed + p.blocked + p.warnings);
  const maxVal = Math.max(1, ...totals);
  const stepX = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
  const coords = points.map((p, i) => {
    const val = p.allowed + p.blocked + p.warnings;
    const x = pad + i * stepX;
    const y = h - pad - ((val / maxVal) * (h - pad * 2));
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const line = coords.join(" ");
  const area = `${pad},${h - pad} ${line} ${(w - pad).toFixed(1)},${h - pad}`;
  return `<svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="Real security event activity sparkline">
    <defs><linearGradient id="pk-area" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#4ade80" stop-opacity="0.32"/><stop offset="100%" stop-color="#4ade80" stop-opacity="0.02"/></linearGradient></defs>
    <polygon points="${area}" fill="url(#pk-area)"/>
    <polyline points="${line}" fill="none" stroke="#4ade80" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`;
}

function showLifecycleOverlay(st: IpcLifecycleStatus): void {
  const overlay = document.getElementById("lifecycle-overlay")!;
  if (activeLifecycleTrap) {
    overlay.removeEventListener("keydown", activeLifecycleTrap);
    activeLifecycleTrap = null;
  }
  overlay.classList.remove("hidden");
  setBackgroundInert(true);
  const isInit = st.state === "INITIALIZING" || st.state === "UNINITIALIZED";
  overlay.innerHTML = `
    <div class="lifecycle-card">
      <div class="card-header">
        <h2 id="lifecycle-title" class="card-title title-lg">${isInit ? "Initializing Pincullis Security Backend" : "Security Backend Unavailable (Fail-Closed)"}</h2>
        ${statusBadge(st.state)}
      </div>
      <p>${isInit
        ? "Pincullis is starting the authoritative security engine and IPC dispatcher. Dashboard controls remain locked until verification completes."
        : "The management backend or IPC dispatcher is not ready. In accordance with fail-closed policy, the control center will not display unverified status or authorize operations while unavailable."}</p>
      ${st.error ? `<div class="notice notice-danger" role="alert"><strong>${esc(st.error.code)}:</strong> ${esc(st.error.message)}</div>` : ""}
      <div class="row-actions">
        <button class="btn btn-primary" id="lc-retry" type="button">Reinitialize Backend</button>
        <button class="btn" id="lc-refresh" type="button">Recheck Status</button>
      </div>
    </div>
  `;
  activeLifecycleTrap = attachFocusTrap(overlay);
  (overlay.querySelector("#lc-retry") as HTMLElement | null)?.focus();
  announce(isInit ? "Initializing Pincullis security backend" : "Security backend unavailable", !isInit);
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
  if (activeLifecycleTrap) {
    overlay.removeEventListener("keydown", activeLifecycleTrap);
    activeLifecycleTrap = null;
  }
  overlay.classList.add("hidden");
  overlay.innerHTML = "";
  setBackgroundInert(false);
}

function renderNav(pendingApprovals = 0, blockedGates = 0, interceptionCount = 0): void {
  const nav = document.getElementById("nav")!;
  nav.innerHTML = NAV_ITEMS.map((item) => {
    let pill = "";
    if (item.id === "approvals" && pendingApprovals > 0) pill = `<span class="nav-pill-count nav-pill-warn">${pendingApprovals}</span>`;
    if (item.id === "gates" && blockedGates > 0) pill = `<span class="nav-pill-count">${blockedGates}</span>`;
    if (item.id === "interception" && interceptionCount > 0) pill = `<span class="nav-pill-count">${interceptionCount}</span>`;
    const active = item.id === currentView;
    return `<button class="nav-item ${active ? "active" : ""}" id="tab-${item.id}" role="tab" tabindex="${active ? "0" : "-1"}" aria-selected="${active}" aria-controls="view-body" data-view="${item.id}" type="button"><span class="nav-label"><span class="nav-icon">${item.icon}</span><span class="nav-text">${esc(item.label)}</span></span>${pill}</button>`;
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
      } else if (e.key === "Home") {
        e.preventDefault();
        buttons[0].focus();
      } else if (e.key === "End") {
        e.preventDefault();
        buttons[buttons.length - 1].focus();
      }
    });
  });
}

function setHeader(view: ViewId, actionsHtml = "", hideTopbar = false): void {
  const topbar = document.getElementById("topbar")!;
  topbar.classList.toggle("compact-hidden", hideTopbar);
  const meta = NAV_ITEMS.find((n) => n.id === view)!;
  document.getElementById("view-title")!.textContent = meta.label;
  document.getElementById("view-subtitle")!.textContent = meta.subtitle;
  document.getElementById("topbar-actions")!.innerHTML = actionsHtml;
  document.getElementById("view-body")?.setAttribute("aria-labelledby", `tab-${view}`);
  announce(`Navigated to ${meta.label}`);
}

function openNotificationsModal(): void {
  const bodyHtml = cachedNotifications.length === 0
    ? `<div class="empty-state">No active security notifications. Live alerts appear here whenever an operation is blocked, modified, or awaits approval.</div>`
    : `<div class="timeline">${cachedNotifications.map((n) => `
      <div class="timeline-row">
        <span class="timeline-dot ${n.severity === "critical" || n.severity === "high" ? "dot-danger" : n.severity === "warn" ? "dot-warn" : "dot-ok"}" aria-hidden="true"></span>
        <span class="timeline-time">${esc(formatClock(n.timestamp))}</span>
        <div><strong>${esc(n.title)}</strong><div class="stat-foot">${esc(n.detail)}</div></div>
        <button class="btn btn-sm" data-notif-go="${esc(n.targetView)}" type="button">View</button>
      </div>`).join("")}</div>`;
  const m = openModal(`Security Notifications (${cachedNotifications.length})`, bodyHtml, `<button class="btn" id="nt-close" type="button">Close</button>`);
  m.querySelector("#nt-close")?.addEventListener("click", closeModal);
  m.querySelectorAll("[data-notif-go]").forEach((btn) => btn.addEventListener("click", () => {
    const view = btn.getAttribute("data-notif-go") as ViewId;
    closeModal();
    navigate(view);
  }));
}

async function refreshAppBar(expectedSeq?: number): Promise<void> {
  try {
    const [gates, gw, ov, ic] = await Promise.all([
      callBackend<GateOverviewData>("evaluateProtectionGates"),
      callBackend<GatewayData>("getGatewayStatus"),
      callBackend<OverviewData>("getOverview"),
      callBackend<InterceptionCenterData>("getInterceptionCenter"),
    ]);
    if (expectedSeq !== undefined && expectedSeq !== renderViewSeq) return;
    lastKnownLockdown = gates.emergencyShutdown;
    cachedNotifications = ic.notifications;

    const gwRow = document.getElementById("sidebar-gw-row");
    const gwDot = gwRow?.querySelector(".status-dot");
    if (gwDot) gwDot.className = `status-dot ${gw.healthy ? "dot-ok" : "dot-danger"}`;
    const gwLbl = document.getElementById("sidebar-gw-label");
    if (gwLbl) gwLbl.textContent = gw.healthy ? "Gateway Online" : "Gateway Degraded";
    const sv = document.getElementById("sidebar-version");
    if (sv) sv.textContent = `v${ov.version}`;

    const idePill = document.getElementById("appbar-ide-pill");
    if (idePill) {
      idePill.innerHTML = `<span class="status-dot ${ov.discoveredIdeCount > 0 ? "dot-ok" : "dot-unknown"}" aria-hidden="true"></span> ${ov.discoveredIdeCount} IDE(s) · ${ov.mcpServerCount} MCP`;
    }
    const protPill = document.getElementById("appbar-protection-pill");
    if (protPill) {
      const st = gates.globalState;
      protPill.className = `badge ${st === "PROTECTED" ? "badge-ok" : st === "PARTIALLY_PROTECTED" || st === "DEGRADED" || st === "INITIALIZING" ? "badge-warn" : st === "BLOCKED" || st === "UNPROTECTED" ? "badge-danger" : "badge-unknown"}`;
      protPill.innerHTML = `<span aria-hidden="true">${st === "PROTECTED" ? "✓" : st === "BLOCKED" || st === "UNPROTECTED" ? "✕" : st === "UNKNOWN" ? "?" : "▲"}</span> ${esc(st)}`;
    }
    const nc = document.getElementById("appbar-notif-count");
    if (nc) {
      nc.textContent = String(ic.counts.unreadNotificationCount);
      nc.classList.toggle("hidden", ic.counts.unreadNotificationCount === 0);
    }
    const ldBtn = document.getElementById("appbar-lockdown-btn");
    if (ldBtn) {
      ldBtn.textContent = gates.emergencyShutdown ? "Clear Lockdown" : "Emergency Shutdown";
      ldBtn.className = gates.emergencyShutdown ? "btn btn-primary btn-sm" : "btn btn-danger btn-sm";
    }
    renderNav(ic.counts.pendingApprovalCount, gates.summaryCounts.BLOCKED ?? 0, ic.counts.modifiedToolCount + ic.counts.criticalCount);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/BACKEND_NOT_READY|BACKEND_INIT_FAILED|DISPATCHER_UNAVAILABLE|BACKEND_SHUTTING_DOWN/.test(msg)) {
      showLifecycleOverlay(await getLifecycleStatus());
    }
  }
}

async function renderOverview(body: HTMLElement): Promise<void> {
  setHeader("overview", "", true);
  const [ov, gates, ic, events] = await Promise.all([
    callBackend<OverviewData>("getOverview"),
    callBackend<GateOverviewData>("evaluateProtectionGates"),
    callBackend<InterceptionCenterData>("getInterceptionCenter"),
    callBackend<EventPage>("getSecurityEvents", { limit: 6, offset: 0 }),
  ]);
  if (currentView !== "overview") return;

  const ringClass = gates.globalState === "PROTECTED" ? "" : gates.globalState === "BLOCKED" || gates.globalState === "UNPROTECTED" ? "ring-danger" : gates.globalState === "UNKNOWN" ? "ring-unknown" : "ring-warn";
  const protHeading = gates.globalState === "PROTECTED"
    ? "Fully Protected"
    : gates.globalState === "PARTIALLY_PROTECTED"
      ? "Partially Protected"
      : gates.globalState === "BLOCKED"
        ? "Blocked (Fail-Closed)"
        : gates.globalState === "UNPROTECTED"
          ? "Protection Required"
          : gates.globalState;

  body.innerHTML = `
    ${gates.emergencyShutdown ? `<div class="notice notice-danger"><strong>EMERGENCY LOCKDOWN ACTIVE:</strong> ${esc(gates.emergencyReason ?? "All authorizations are held fail-closed.")}</div>` : ""}
    ${!ic.storeIntegrityOk ? `<div class="notice notice-danger"><strong>TOOL PIN STORE INTEGRITY FAILURE:</strong> ${esc(ic.storeError ?? "tool-pins.json verification failed; failing closed.")}</div>` : ""}

    <section class="hero-banner" aria-label="Pincullis overview hero">
      <svg class="hero-wave-bg" viewBox="0 0 900 220" preserveAspectRatio="none" aria-hidden="true">
        <path d="M0,170 C180,100 320,210 520,120 C680,50 780,140 900,80" fill="none" stroke="rgba(56,189,248,0.45)" stroke-width="2"/>
        <path d="M0,190 C220,130 360,230 560,150 C710,90 800,170 900,115" fill="none" stroke="rgba(139,92,246,0.38)" stroke-width="2"/>
      </svg>
      <div class="hero-content">
        <div class="hero-brand-row">
          <div class="hero-shield-sm">${ICONS.shieldCheck}</div>
          <h1 class="hero-title">Pincullis</h1>
        </div>
        <p class="hero-tagline">Your AI Development Security Gateway</p>
        <p class="hero-sub">Inspect, protect, and control external MCP integrations with deterministic, fail-closed policy enforcement, SHA-256 tool pinning, and verifiable audit trails.</p>
        <div class="hero-actions">
          <button class="btn btn-primary" id="ov-inspect-now" type="button">Run Security Inspection ▶</button>
          <button class="btn" id="ov-view-gates" type="button">View Details</button>
        </div>
      </div>
      <div class="hero-visual" aria-hidden="true">
        <div class="hero-big-shield">${svgIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>', 68)}</div>
      </div>
    </section>

    <div class="kpi-grid-5">
      <button class="kpi-card" data-nav="environments" type="button">
        <span class="kpi-icon-well kpi-well-purple">${ICONS.ides}</span>
        <span class="kpi-meta"><span class="kpi-label">Connected IDEs</span><span class="kpi-bottom"><span class="kpi-value">${ov.discoveredIdeCount}</span><span class="kpi-link">View →</span></span></span>
      </button>
      <button class="kpi-card" data-nav="servers" type="button">
        <span class="kpi-icon-well kpi-well-cyan">${ICONS.servers}</span>
        <span class="kpi-meta"><span class="kpi-label">MCP Servers</span><span class="kpi-bottom"><span class="kpi-value">${ov.mcpServerCount}</span><span class="kpi-link">View →</span></span></span>
      </button>
      <button class="kpi-card" data-nav="gates" type="button">
        <span class="kpi-icon-well kpi-well-green">${ICONS.shieldCheck}</span>
        <span class="kpi-meta"><span class="kpi-label">Protected</span><span class="kpi-bottom"><span class="kpi-value">${ov.protectedServers}</span><span class="kpi-link">View →</span></span></span>
      </button>
      <button class="kpi-card" data-nav="interception" type="button">
        <span class="kpi-icon-well kpi-well-amber">${ICONS.alert}</span>
        <span class="kpi-meta"><span class="kpi-label">Needs Attention</span><span class="kpi-bottom"><span class="kpi-value">${ic.counts.needsAttentionCount}</span><span class="kpi-link">View →</span></span></span>
      </button>
      <button class="kpi-card" data-nav="approvals" type="button">
        <span class="kpi-icon-well kpi-well-blue">${ICONS.clock}</span>
        <span class="kpi-meta"><span class="kpi-label">Pending Approvals</span><span class="kpi-bottom"><span class="kpi-value">${ic.counts.pendingApprovalCount}</span><span class="kpi-link">View →</span></span></span>
      </button>
    </div>

    <div class="ops-grid-3">
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Recent Activity ${statusBadge(ov.gatewayHealthy ? "LIVE" : "DEGRADED")}</h2>
          <button class="btn btn-ghost btn-sm" data-nav="events" type="button">View All →</button>
        </div>
        ${events.events.length === 0 ? `<div class="empty-state pad-20">No live security events recorded yet. Connect an IDE or run a verification to populate real gateway events.</div>` : `
          <div class="timeline">${events.events.slice(0, 4).map((e) => `
            <div class="timeline-row">
              <span class="timeline-dot ${e.decision === "block" ? "dot-danger" : e.severity === "medium" || e.severity === "low" ? "dot-warn" : "dot-ok"}" aria-hidden="true"></span>
              <span class="timeline-time">${esc(formatClock(e.timestamp))}</span>
              <span class="timeline-text">${esc(e.server)}${e.tool ? `.${esc(e.tool)}` : ""}: ${esc(e.reason)}</span>
              ${statusBadge(e.decision === "block" ? e.severity : "INFO")}
            </div>`).join("")}</div>`}
      </div>

      <div class="card">
        <h2 class="card-title">Protection Status</h2>
        <div class="protection-center">
          <div class="shield-ring ${ringClass}">${svgIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>', 30)}</div>
          <div class="prot-heading">${esc(protHeading)}</div>
          <div class="stat-foot">${ov.protectedServers} of ${ov.mcpServerCount} integration(s) verified through Pincullis Gateway v${esc(ov.version)}.</div>
          <button class="btn btn-sm" data-nav="gates" type="button">View Protection Details →</button>
        </div>
      </div>

      <div class="card">
        <h2 class="card-title">Security Overview</h2>
        ${buildSparklineSvg(ic.trendPoints)}
        <div class="legend-list">
          <div class="legend-row"><span class="legend-left"><span class="status-dot dot-ok" aria-hidden="true"></span> Allowed</span><strong>${ic.counts.allowedCount}</strong></div>
          <div class="legend-row"><span class="legend-left"><span class="status-dot dot-danger" aria-hidden="true"></span> Blocked</span><strong>${ic.counts.blockedCount}</strong></div>
          <div class="legend-row"><span class="legend-left"><span class="status-dot dot-warn" aria-hidden="true"></span> Warnings</span><strong>${ic.counts.warningCount}</strong></div>
        </div>
        <div class="stat-foot">Real backend counts only — zero fabricated metrics.</div>
      </div>
    </div>

    <div class="pillars-grid-4">
      <div class="pillar-card">
        <div class="pillar-head"><span class="kpi-well-green inline-flex">${ICONS.shieldCheck}</span> Real-Time Protection</div>
        <p class="pillar-desc">Intercept and block policy violations immediately before upstream execution.</p>
      </div>
      <div class="pillar-card">
        <div class="pillar-head"><span class="kpi-well-purple inline-flex">${ICONS.cube}</span> Tool-Definition Pinning</div>
        <p class="pillar-desc">Detect and block modified MCP tools via SHA-256 hashes until reapproved.</p>
        <div>${statusBadge(ic.counts.modifiedToolCount > 0 ? "MODIFIED" : "ENABLED")}</div>
      </div>
      <div class="pillar-card">
        <div class="pillar-head"><span class="kpi-well-cyan inline-flex">${ICONS.lock}</span> Deny-by-Default</div>
        <p class="pillar-desc">Explicit allowlists for paths, hosts, arguments, responses, and env vars.</p>
        <div>${statusBadge("ENFORCED")}</div>
      </div>
      <div class="pillar-card">
        <div class="pillar-head"><span class="kpi-well-amber inline-flex">${ICONS.chart}</span> Complete Visibility</div>
        <p class="pillar-desc">Monitor, audit (HMAC hash chain), and investigate every MCP decision.</p>
        <div>${statusBadge(ov.auditHealthy ? "HEALTHY" : "DEGRADED")}</div>
      </div>
    </div>
  `;

  body.querySelectorAll("[data-nav]").forEach((el) => el.addEventListener("click", () => navigate(el.getAttribute("data-nav") as ViewId)));
  document.getElementById("ov-view-gates")?.addEventListener("click", () => navigate("gates"));
  document.getElementById("ov-inspect-now")?.addEventListener("click", async () => {
    try {
      await callBackend("verifyProtection", { live: false });
      toast("Security inspection completed across configured integrations.");
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
}

async function renderInterception(body: HTMLElement): Promise<void> {
  setHeader("interception", `<button class="btn" id="ic-ref" type="button">Refresh</button><button class="btn btn-danger" id="ic-lock" type="button">${lastKnownLockdown ? "Clear Lockdown" : "Emergency Lockdown"}</button>`);
  const ic = await callBackend<InterceptionCenterData>("getInterceptionCenter");
  if (currentView !== "interception") return;

  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Immediate Blocks</span><div class="stat-value">${ic.counts.blockedCount}</div><div class="stat-foot">Denied before upstream execution</div></div>
      <div class="card"><span class="stat-label">Held Approvals</span><div class="stat-value">${ic.counts.pendingApprovalCount}</div><div class="stat-foot">Awaiting human decision (default DENY)</div></div>
      <div class="card"><span class="stat-label">Modified / New Tools</span><div class="stat-value">${ic.counts.modifiedToolCount} / ${ic.counts.newToolCount}</div><div class="stat-foot">Pin store: ${ic.storeIntegrityOk ? "verified" : "TAMPERED"}</div></div>
      <div class="card"><span class="stat-label">Critical Threats</span><div class="stat-value">${ic.counts.criticalCount}</div><div class="stat-foot">${ic.criticalThreats.length} total threat alert(s)</div></div>
    </div>

    <div class="card">
      <h2 class="card-title">Critical & High-Priority Threats (${ic.criticalThreats.length})</h2>
      ${ic.criticalThreats.length === 0 ? `<div class="empty-state">No critical threats, lockdown conditions, or config drift detected.</div>` : `
        <div class="table-wrap"><table><thead><tr><th scope="col">Severity</th><th scope="col">Threat</th><th scope="col">Details</th><th scope="col">Remediation</th><th scope="col">Action</th></tr></thead><tbody>
        ${ic.criticalThreats.map((t) => `<tr><td>${statusBadge(t.severity)}</td><td><strong>${esc(t.title)}</strong></td><td>${esc(t.detail)}</td><td>${esc(t.remediation)}</td><td><button class="btn btn-sm" data-ic-go="${esc(t.targetView)}" type="button">Inspect</button></td></tr>`).join("")}
        </tbody></table></div>`}
    </div>

    <div class="card">
      <h2 class="card-title">Held Approvals (${ic.heldApprovals.length})</h2>
      ${ic.heldApprovals.length === 0 ? `<div class="stat-foot">No operations are currently held awaiting approval.</div>` : `
        <div class="table-wrap"><table><thead><tr><th scope="col">Server / Tool</th><th scope="col">Agent</th><th scope="col">Summary</th><th scope="col">Expires</th><th scope="col">Decision</th></tr></thead><tbody>
        ${ic.heldApprovals.map((a) => `<tr><td><strong>${esc(a.serverName)}.${esc(a.toolName)}</strong></td><td>${esc(a.agentId)}</td><td>${esc(a.sanitizedSummary)}</td><td>${esc(a.expiresAt)}</td>
          <td><div class="row-actions"><button class="btn btn-sm btn-primary" data-ic-apr="approve" data-id="${esc(a.approvalId)}" data-hash="${esc(a.requestHash)}" type="button">Approve Once</button><button class="btn btn-sm btn-danger" data-ic-apr="deny" data-id="${esc(a.approvalId)}" data-hash="${esc(a.requestHash)}" type="button">Deny</button></div></td></tr>`).join("")}
        </tbody></table></div>`}
    </div>

    <div class="card">
      <h2 class="card-title">Modified & Unpinned Tool Definitions (${ic.toolIntegrityAlerts.length})</h2>
      ${ic.toolIntegrityAlerts.length === 0 ? `<div class="stat-foot">All discovered tool definitions match approved pins (or no tools discovered yet).</div>` : `
        <div class="table-wrap"><table><thead><tr><th scope="col">Server / Tool</th><th scope="col">Status</th><th scope="col">Hashes</th><th scope="col">Action</th></tr></thead><tbody>
        ${ic.toolIntegrityAlerts.map((t) => `<tr><td><strong>${esc(t.serverName)}.${esc(t.toolName)}</strong><div class="stat-foot">${esc(t.explanation)}</div></td><td>${statusBadge(t.status)}</td><td><code>${esc(t.approvedHash?.slice(0, 12) ?? "—")}</code> → <code>${esc(t.currentHash?.slice(0, 12) ?? "—")}</code></td>
          <td><div class="row-actions"><button class="btn btn-sm" data-ic-srv="${esc(t.serverId)}" type="button">Review Diff</button><button class="btn btn-sm btn-primary" data-ic-repin="${esc(t.serverId)}" data-tool="${esc(t.toolName)}" type="button">Approve Update</button></div></td></tr>`).join("")}
        </tbody></table></div>`}
    </div>

    <div class="card">
      <h2 class="card-title">Immediate Blocks (${ic.immediateBlocks.length})</h2>
      ${ic.immediateBlocks.length === 0 ? `<div class="stat-foot">No blocked tool calls recorded yet. Explicit deny rules always block immediately without waiting for confirmation.</div>` : `
        <div class="table-wrap"><table><thead><tr><th scope="col">When</th><th scope="col">Server / Tool</th><th scope="col">Severity</th><th scope="col">Rule</th><th scope="col">Remediation</th></tr></thead><tbody>
        ${ic.immediateBlocks.map((b) => `<tr><td>${esc(b.timestamp)}</td><td>${esc(b.server)}${b.tool ? `.${esc(b.tool)}` : ""}<div class="stat-foot">${esc(b.reason)}</div></td><td>${statusBadge(b.severity)}</td><td><code>${esc(b.rule)}</code></td><td>${esc(b.remediation)}</td></tr>`).join("")}
        </tbody></table></div>`}
      <div class="stat-foot">${ic.notes.map((n) => `• ${esc(n)}`).join("<br>")}</div>
    </div>
  `;

  document.getElementById("ic-ref")?.addEventListener("click", () => void renderView());
  document.getElementById("ic-lock")?.addEventListener("click", () => document.getElementById("appbar-lockdown-btn")?.click());
  body.querySelectorAll("[data-ic-go]").forEach((btn) => btn.addEventListener("click", () => navigate(btn.getAttribute("data-ic-go") as ViewId)));
  body.querySelectorAll("[data-ic-srv]").forEach((btn) => btn.addEventListener("click", () => { selectedServerDetailId = btn.getAttribute("data-ic-srv")!; navigate("servers"); }));
  body.querySelectorAll("[data-ic-apr]").forEach((btn) => btn.addEventListener("click", async () => {
    try {
      await callBackend("decideApproval", { approvalId: btn.getAttribute("data-id"), decision: btn.getAttribute("data-ic-apr"), expectedRequestHash: btn.getAttribute("data-hash") });
      toast(`Approval ${btn.getAttribute("data-ic-apr")}d.`);
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
  body.querySelectorAll("[data-ic-repin]").forEach((btn) => btn.addEventListener("click", async () => {
    try {
      await callBackend("approveToolDefinition", { serverId: btn.getAttribute("data-ic-repin"), toolName: btn.getAttribute("data-tool"), policyVersion: "1", confirmed: true });
      toast(`Approved SHA-256 pin for ${btn.getAttribute("data-tool")}.`);
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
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
            <span class="nav-label"><span class="nav-text">${esc(a.displayName)}</span></span>
            ${statusBadge(a.protectedCount > 0 ? "PROTECTED" : a.installed ? "DETECTED" : "UNKNOWN")}
          </button>`).join("")}
      </div>
      <div class="details-panel">
        ${!activeAgent ? `<div class="empty-state">No IDE/agent adapters discovered yet.</div>` : `
          <div class="card-header">
            <div>
              <h2 class="card-title title-md">${esc(activeAgent.displayName)}</h2>
              <div class="stat-foot">${esc(activeAgent.installEvidence)} · Format: <code>${esc(activeAgent.configFormat)}</code></div>
            </div>
            ${statusBadge(activeAgent.protectedCount > 0 ? "PROTECTED" : activeAgent.installed ? "DETECTED" : "UNKNOWN")}
          </div>
          <div class="notice"><strong>Gateway Architecture:</strong> Pincullis is a security gateway positioned between ${esc(activeAgent.displayName)} and external MCP servers — it is <strong>not</strong> an MCP server and does not embed a fake chat client.</div>
          <h3 class="card-title">Connected MCP Servers (${agentServers.length})</h3>
          ${agentServers.length === 0 ? `<div class="empty-state">No MCP servers configured for ${esc(activeAgent.displayName)}. Add one from the MCP Server Registry.</div>` : `
            <div class="table-wrap"><table><thead><tr><th scope="col">Server</th><th scope="col">Transport</th><th scope="col">Tools</th><th scope="col">Gate</th><th scope="col">Action</th></tr></thead><tbody>
            ${agentServers.map((s) => {
              const g = gates.integrations.find((x) => x.serverId === s.id);
              return `<tr><td><strong>${esc(s.name)}</strong><div class="stat-foot">${esc(s.category)}</div></td><td>${esc(s.transport)}</td><td>${s.tools.length}</td><td>${statusBadge(g?.state ?? s.protectionStatus)}</td><td><button class="btn btn-sm" data-ws-srv="${esc(s.id)}" type="button">Inspect</button></td></tr>`;
            }).join("")}
            </tbody></table></div>`}
          <h3 class="card-title">Live Activity Stream (${events.events.length} recent)</h3>
          ${events.events.length === 0 ? `<div class="stat-foot">No real backend security events recorded yet.</div>` : `
            <div class="table-wrap"><table><thead><tr><th scope="col">Time</th><th scope="col">Event</th><th scope="col">Decision</th><th scope="col">Rule</th></tr></thead><tbody>
            ${events.events.slice(0, 8).map((ev) => `<tr><td>${esc(ev.timestamp)}</td><td>${esc(ev.server)}${ev.tool ? `.${esc(ev.tool)}` : ""} — ${esc(ev.reason)}</td><td>${statusBadge(ev.decision)}</td><td><code>${esc(ev.rule)}</code></td></tr>`).join("")}
            </tbody></table></div>`}
        `}
      </div>
    </div>
  `;
  document.getElementById("ws-discover")?.addEventListener("click", async () => {
    try { await callBackend("discoverAgents", {}); toast("Rediscovery complete."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("ws-verify")?.addEventListener("click", async () => {
    try { await callBackend("verifyProtection", { live: false }); toast("Connection verification updated."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  body.querySelectorAll("[data-ws-agent]").forEach((btn) => btn.addEventListener("click", () => { selectedWorkspaceAgentId = btn.getAttribute("data-ws-agent")!; void renderWorkspace(body); }));
  body.querySelectorAll("[data-ws-srv]").forEach((btn) => btn.addEventListener("click", () => { selectedServerDetailId = btn.getAttribute("data-ws-srv")!; navigate("servers"); }));
}

async function renderEnvironments(body: HTMLElement): Promise<void> {
  setHeader("environments", `<button class="btn" id="env-reconcile" type="button">Reconcile Registry</button><button class="btn" id="env-detect" type="button">Check Sync Conflicts</button><button class="btn btn-primary" id="env-custom" type="button">Add Custom IDE</button>`);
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
        <div class="table-wrap"><table><thead><tr><th scope="col">Server</th><th scope="col">Agent</th><th scope="col">Config Path</th><th scope="col">Sync Status</th><th scope="col">Actions</th></tr></thead><tbody>
        ${reg.integrations.map((i) => `<tr><td>${esc(i.serverName)}</td><td>${esc(i.agentId)}</td><td><code>${esc(i.configPath)}</code></td><td>${statusBadge(i.syncStatus)}<div class="stat-foot">${esc(i.lastError ?? i.lastSyncedAt ?? i.baselineEstablishedAt ?? "")}${i.driftDetails && i.driftDetails.length ? ` · [${esc(i.driftDetails.join(", "))}]` : ""}</div></td>
          <td><div class="row-actions">${i.externalChangeDetected ? `<button class="btn btn-sm btn-danger" data-resolve="${esc(i.integrationId)}" type="button">Resolve Conflict</button>` : `<button class="btn btn-sm" data-sync="${esc(i.integrationId)}" type="button">Sync</button>`}<button class="btn btn-sm btn-danger" data-unassign="${esc(i.integrationId)}" type="button">Remove</button></div></td></tr>`).join("")}
        </tbody></table></div>`}
    </div>
  `;
  document.getElementById("env-reconcile")?.addEventListener("click", async () => {
    try {
      const res = await callBackend<{ importedServers: number; importedIntegrations: number }>("reconcileRegistry");
      toast(`Registry reconciled: +${res.importedServers} server(s), +${res.importedIntegrations} baseline(s).`);
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("env-detect")?.addEventListener("click", async () => {
    try { await callBackend("detectExternalChanges"); toast("External change check complete."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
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
    const doRes = async (resolution: string) => {
      try { await callBackend("resolveSyncConflict", { integrationId: id, resolution, confirm: true }); closeModal(); toast(`Resolved conflict: ${resolution}`); void renderView(); }
      catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
    };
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
            <h2 class="card-title title-sm">Server Details: ${esc(srv.name)}</h2>
            <div class="stat-foot">${esc(srv.category)} · ${esc(srv.transport)} · Identity Hash: <code>${esc(pins.serverIdentityHash.slice(0, 12))}</code></div>
          </div>
          <div class="row-actions">${statusBadge(inspection.overallRisk)}<button class="btn btn-sm" id="sd-close" type="button">Close Details</button></div>
        </div>
        ${!pins.storeIntegrityOk ? `<div class="notice notice-danger"><strong>PIN STORE INTEGRITY FAILED:</strong> ${esc(pins.storeError ?? "Failing closed.")}</div>` : ""}
        <h3 class="card-title">Tool-Definition SHA-256 Pins (${pins.summary.total}) — Approved: ${pins.summary.approved} · Modified: ${pins.summary.modified} · New: ${pins.summary.new}</h3>
        ${pins.tools.length === 0 ? `<div class="stat-foot">No tools discovered yet for this server.</div>` : `
          <div class="table-wrap"><table><thead><tr><th scope="col">Tool</th><th scope="col">Pin Status</th><th scope="col">Hash & Diff</th><th scope="col">Action</th></tr></thead><tbody>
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
        ${inspection.findings.length === 0 ? `<div class="notice notice-ok">No static security findings detected. Absence of findings does not guarantee universal safety.</div>` : `
          <div class="table-wrap"><table><thead><tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col">Evidence</th><th scope="col">Enforcement</th><th scope="col">Remediation</th></tr></thead><tbody>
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
  if (seq !== serverQuerySeq) return;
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
    <div class="table-wrap"><table><thead><tr><th scope="col">Server</th><th scope="col">Category</th><th scope="col">IDE</th><th scope="col">Transport</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead><tbody>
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
          try {
            await callBackend("activateProtection", { configPath: srv.configPath, serverName: srv.name, manifestPath: srv.manifestPath, lock: true, confirm: true });
            closeModal(); toast(`Protected ${srv.name}.`); await refreshServersTableOnly();
          } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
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
  body.innerHTML = `
    <div class="toolbar">
      <input id="srv-search" class="input w-280" aria-label="Search MCP servers" placeholder="Search servers..." value="${esc(serverSearch)}">
      <select id="srv-cat" class="select w-190" aria-label="Filter by category">${CATEGORIES.map((c) => `<option value="${c}" ${c === serverFilterCategory ? "selected" : ""}>${c}</option>`).join("")}</select>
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
      <div class="notice"><strong>Policy Presets & Response Inspection:</strong> Strict, Balanced, and Read-only presets automatically enable <code>response_inspection: { mode: "redact" }</code> to scrub secrets and BiDi overrides from upstream responses, plus lexical SQL / semantic checks where supported.</div>
      <div class="field"><label for="pol-m">Manifest Path</label><input id="pol-m" class="input mono" value="${esc(policyState.manifestPath)}"></div>
      <div class="field"><label for="pol-y">Advanced Manifest YAML</label><textarea id="pol-y" class="textarea mono ta-tall">${esc(policyState.yaml)}</textarea></div>
      <div class="row-actions"><button class="btn" id="pol-val" type="button">Validate</button><button class="btn btn-primary" id="pol-save" type="button">Save Policy</button></div>
      <div id="pol-res"></div>
    </div>
    <div class="card"><h2 class="card-title">Policy History & Rollback</h2>${history.length === 0 ? `<div class="stat-foot">No snapshots yet.</div>` : history.map((h) => `<div class="toolbar"><code>${esc(h.snapshotId)}</code> <span>${esc(h.reason)}</span> <button class="btn btn-sm" data-rb="${esc(h.snapshotId)}" type="button">Rollback</button></div>`).join("")}</div>
  `;
  document.getElementById("pol-gen")?.addEventListener("click", async () => {
    try {
      const srv = cachedServers.find((x) => x.id === (document.getElementById("pol-s") as HTMLSelectElement).value);
      if (!srv) return;
      policyState.preset = (document.getElementById("pol-p") as HTMLSelectElement).value;
      const gen = await callBackend<GeneratedPolicy>("generatePolicy", { serverName: srv.name, command: srv.upstreamCommand ?? srv.command ?? "npx", args: srv.upstreamArgs ?? srv.args ?? [], envAllow: srv.envKeys, category: srv.category, preset: policyState.preset, tools: srv.tools });
      policyState.generated = gen; policyState.yaml = gen.yaml; toast("Policy generated."); void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("pol-val")?.addEventListener("click", async () => {
    try {
      const yaml = (document.getElementById("pol-y") as HTMLTextAreaElement).value;
      const res = await callBackend<GeneratedPolicy["validation"]>("validatePolicy", { yaml });
      document.getElementById("pol-res")!.innerHTML = `<div class="notice ${res.valid ? "notice-ok" : "notice-danger"}">${statusBadge(res.valid ? "OK" : "FAIL")} ${res.schemaErrors.map(esc).join("; ")} ${res.conflicts.map((c) => `${esc(c.rule)}: ${esc(c.message)}`).join("; ")}</div>`;
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  document.getElementById("pol-save")?.addEventListener("click", async () => {
    try { await callBackend("savePolicy", { manifestPath: (document.getElementById("pol-m") as HTMLInputElement).value.trim(), yaml: (document.getElementById("pol-y") as HTMLTextAreaElement).value, preset: policyState.preset }); toast("Saved with snapshot backup."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
  body.querySelectorAll("[data-rb]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await callBackend("rollbackPolicy", { manifestPath: policyState.manifestPath, snapshotId: btn.getAttribute("data-rb") }); toast("Rolled back policy."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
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
      <div class="table-wrap"><table><thead><tr><th scope="col">Integration</th><th scope="col">Transport</th><th scope="col">Gate State</th><th scope="col">Routing / Policy / Verify</th><th scope="col">Risk & Remediation</th><th scope="col">Actions</th></tr></thead><tbody>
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
  document.getElementById("gt-verify-all")?.addEventListener("click", async () => {
    try { await callBackend("verifyProtection", { live: false }); toast("Re-verified all integrations."); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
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
  document.getElementById("gw-tog")?.addEventListener("click", async () => {
    try { await callBackend(gw.monitorActive ? "stopGatewayMonitor" : "startGatewayMonitor"); void renderView(); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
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
  if (seq !== eventQuerySeq) return;
  tableWrap.innerHTML = page.events.length === 0
    ? `<div class="empty-state">No security events match your current query.</div>`
    : `<div class="table-wrap"><table><thead><tr><th scope="col">When</th><th scope="col">What Happened</th><th scope="col">Decision</th><th scope="col">Why (Rule)</th><th scope="col">Next Step</th></tr></thead><tbody>
      ${page.events.map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${esc(e.server)}${e.tool ? `.${esc(e.tool)}` : ""} — ${esc(e.reason)}</td><td>${statusBadge(e.decision)} ${statusBadge(e.severity)}</td><td><code>${esc(e.rule)}</code></td><td>${e.decision === "block" ? "Review policy rule if legitimate." : "No action needed."}</td></tr>`).join("")}
      </tbody></table></div>`;
}

async function renderEvents(body: HTMLElement): Promise<void> {
  setHeader("events", `<button class="btn" id="ev-ref" type="button">Refresh</button>`);
  body.innerHTML = `
    <div class="toolbar">
      <input id="ev-q" class="input w-280" aria-label="Search security events" placeholder="Search events..." value="${esc(eventFilter.search)}">
      <select id="ev-sev" class="select w-170" aria-label="Filter by severity">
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
      <div class="table-wrap"><table><thead><tr><th scope="col">Source</th><th scope="col">Path</th><th scope="col">Records</th><th scope="col">Status</th></tr></thead><tbody>
      ${audit.checks.map((c) => `<tr><td>${esc(c.source)}</td><td><code>${esc(c.path)}</code></td><td>${c.records ?? "—"}</td><td>${statusBadge(c.ok ? "PASS" : "FAIL")} ${esc(c.problem ?? "")}</td></tr>`).join("")}
      </tbody></table></div>`}
    </div>
  `;
  document.getElementById("ev-exp")?.addEventListener("click", () => {
    const modal = openModal("Export Evidence Bundle", `<div class="field"><label for="ex-p">Output Path</label><input id="ex-p" class="input mono" placeholder="/abs/path/evidence.json"></div>`, `<button class="btn" id="ex-c" type="button">Cancel</button><button class="btn btn-primary" id="ex-g" type="button">Export</button>`);
    modal.querySelector("#ex-c")?.addEventListener("click", closeModal);
    modal.querySelector("#ex-g")?.addEventListener("click", async () => {
      try {
        await callBackend("exportEvidence", { outputPath: (modal.querySelector("#ex-p") as HTMLInputElement).value.trim(), format: "json", runSuite: false });
        closeModal(); toast("Exported sanitized evidence bundle.");
      } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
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
      <div class="table-wrap"><table><thead><tr><th scope="col">When</th><th scope="col">Source</th><th scope="col">Server / Tool</th><th scope="col">Rule</th><th scope="col">Decision</th></tr></thead><tbody>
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
      <div class="table-wrap"><table><thead><tr><th scope="col">Subsystem</th><th scope="col">Status</th><th scope="col">Details</th><th scope="col">Recovery</th></tr></thead><tbody>
      ${diag.subsystems.map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td>${statusBadge(s.status)}</td><td>${esc(s.detail)}${s.error ? `<div class="stat-foot">${esc(s.error)}</div>` : ""}</td>
        <td>${s.recoveryAction ? `<button class="btn btn-sm" data-rec="${esc(s.recoveryAction)}" type="button">${esc(s.recoveryAction === "clear-lockdown" ? "Clear Lockdown" : s.recoveryAction)}</button>` : "—"}</td></tr>`).join("")}
      </tbody></table></div>
    </div>
  `;
  document.getElementById("dg-ref")?.addEventListener("click", () => void renderView());
  document.getElementById("dg-reinit")?.addEventListener("click", async () => {
    try {
      const next = await reinitializeBackend();
      toast(`Backend reinitialized (${next.state}).`);
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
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
  const [st, ov, ic] = await Promise.all([
    callBackend<SkillStatusData>("getSkillStatus"),
    callBackend<OverviewData>("getOverview"),
    callBackend<InterceptionCenterData>("getInterceptionCenter"),
  ]);
  if (currentView !== "skills") return;

  const firstModified = ic.toolIntegrityAlerts.find((a) => a.status === "MODIFIED" || a.status === "REQUIRES_REAPPROVAL") ?? ic.toolIntegrityAlerts[0];

  body.innerHTML = `
    <div class="skill-chat-shell">
      <div class="skill-chat-header">
        <div class="row-actions">
          <span class="hero-shield-sm icon-32">${ICONS.shieldCheck}</span>
          <div>
            <strong>Pincullis Skill</strong> <span class="badge badge-ok">✓ Shared Gateway Only</span>
            <div class="stat-foot">v${esc(st.packageVersion)} · Engine v${esc(st.compatibility.engineVersion)} · Not an MCP server · Installed: ${st.installedCount}/${st.hosts.length}</div>
          </div>
        </div>
        ${statusBadge(st.compatibility.compatible ? "COMPATIBLE" : "DEGRADED")}
      </div>
      <div class="skill-user-bubble">/pincullis Inspect all connected MCP servers, check for security risks and ensure proper tool definitions.</div>
      <div class="skill-reply-card">
        <div><strong>Live Analysis Summary</strong> ${statusBadge(ic.storeIntegrityOk ? "VERIFIED" : "FAIL")}</div>
        <div class="stat-foot">
          ${ov.mcpServerCount} MCP server(s) discovered · ${ov.protectedServers} protected · ${ic.counts.criticalCount} critical threat(s) · ${ic.counts.modifiedToolCount} modified tool(s) · ${ic.counts.newToolCount} new unpinned tool(s)
        </div>
        ${firstModified ? `
          <div class="skill-change-callout">
            <strong>${esc(firstModified.status === "MODIFIED" ? "Tool changed since approval" : "Tool awaiting approval")}:</strong>
            <code>${esc(firstModified.serverName)}.${esc(firstModified.toolName)}</code> — ${esc(firstModified.explanation)}
            <div class="row-actions mt-8">
              <button class="btn btn-sm" id="sk-review" type="button">Review Changes</button>
              <button class="btn btn-sm" id="sk-details" type="button">View Details</button>
              <button class="btn btn-sm btn-primary" id="sk-approve" type="button">Approve Update</button>
            </div>
          </div>` : `<div class="notice notice-ok">No modified or unpinned tool alerts currently reported by the shared backend.</div>`}
      </div>
      <div class="skill-composer">
        <input id="sk-cmd" class="input mono" aria-label="/pincullis command input" placeholder="Ask Pincullis anything... (status, discover ides, servers, inspect, drift, diagnostics, pins)" value="">
        <button class="btn btn-primary" id="sk-run" type="button">Run</button>
      </div>
      <pre id="sk-out" class="code-block">Enter a /pincullis command above and click Run. Output comes directly from the shared Pincullis backend.</pre>
    </div>

    <div class="card">
      <h2 class="card-title">Host IDE Skill Installations</h2>
      <div class="table-wrap"><table><thead><tr><th scope="col">Host IDE</th><th scope="col">Status</th><th scope="col">Target Directory</th><th scope="col">Details</th><th scope="col">Action</th></tr></thead><tbody>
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

  document.getElementById("sk-review")?.addEventListener("click", () => navigate("interception"));
  document.getElementById("sk-details")?.addEventListener("click", () => {
    if (firstModified) selectedServerDetailId = firstModified.serverId;
    navigate("servers");
  });
  document.getElementById("sk-approve")?.addEventListener("click", async () => {
    if (!firstModified) return;
    try {
      await callBackend("approveToolDefinition", { serverId: firstModified.serverId, toolName: firstModified.toolName, policyVersion: "1", confirmed: true });
      toast(`Approved SHA-256 pin for ${firstModified.toolName}.`);
      void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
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
      <div><strong>Why it exists:</strong> ${esc(ex.why)}</div>
      <div><strong>Security impact:</strong> ${esc(ex.impact)}</div>
      <div><strong>Default value:</strong> ${esc(ex.def)}</div>
      <div><strong>Recommended:</strong> ${esc(ex.rec)}</div>
      <div><strong>Restart needed:</strong> ${esc(ex.when)}</div>
      <div><strong>Platform limits:</strong> ${esc(ex.lim)}</div>
      <div><strong>Related feature:</strong> ${esc(ex.policy)}</div>
    </div></details>`;
}

async function renderSettings(body: HTMLElement): Promise<void> {
  setHeader(
    "settings",
    `<span id="set-dirty-pill" class="badge badge-unknown">All changes saved</span><button class="btn" id="set-cancel" type="button">Cancel</button><button class="btn btn-danger" id="set-reset" type="button">Reset Defaults</button><button class="btn btn-primary" id="set-save" type="button">Save Preferences</button>`,
  );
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
        ${explainHtml({ what: "Switches between WCAG 2.2 AA obsidian dark, light, or OS-matched palettes.", why: "Improves readability during security reviews.", impact: "None (presentation only).", def: "dark", rec: "dark or system", when: "No restart required.", lim: "Does not alter OS accessibility flags.", policy: "UI presentation" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">2. Startup & System Tray</h2>
        <label><input id="set-tray" type="checkbox" ${settings.minimizeToTray ? "checked" : ""}> Minimize to tray when closing window</label>
        ${explainHtml({ what: "Keeps the desktop monitor running in the OS tray on close.", why: "Allows quick status checks and background monitoring.", impact: "Low — quit explicitly via Tray → Quit Pincullis.", def: "false", rec: "true for continuous workstations", when: "Applies immediately.", lim: "Headless Linux environments may omit tray.", policy: "Desktop lifecycle" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">3. Updates & Signature Verification</h2>
        <label><input id="set-upd" type="checkbox" ${settings.autoCheckUpdates ? "checked" : ""}> Check for signed release updates</label>
        ${explainHtml({ what: "Controls verification against Ed25519-signed release manifests.", why: "Prevents tampered or downgraded installers.", impact: "Unsigned or downgraded updates are always rejected.", def: "false", rec: "false until release key infrastructure is configured", when: "Applies immediately.", lim: "Unsigned builds remain manual download (LIM-10).", policy: "updates.verify" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">4. Security Defaults & Presets</h2>
        <div class="field"><label for="set-preset">Default Policy Preset</label><select id="set-preset" class="select">${PRESETS.map((p) => `<option value="${p}" ${settings.defaultPolicyPreset === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
        ${explainHtml({ what: "Sets the initial preset offered when creating new MCP server policies.", why: "Enforces least privilege and response inspection from the start.", impact: "High — strict denies write/exec/network tools by default.", def: "strict", rec: "strict", when: "Applies to new policies.", lim: "Existing manifests are not overwritten automatically.", policy: "default: deny" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">5. Gateway & Transports</h2>
        <div class="stat-foot">stdio (established) · Streamable HTTP (<code>proxy-http</code>) · Legacy SSE (<code>proxy-sse</code>)</div>
        ${explainHtml({ what: "Summarizes enforced MCP transports supported by this build.", why: "Unknown or unrouted transports fail closed.", impact: "Critical — never falls back directly to upstream.", def: "stdio-first", rec: "Route every server through Pincullis", when: "N/A (informational).", lim: "Remote transports require explicit gateway routing & TLS.", policy: "transport.enforce" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">6. Tool-Definition SHA-256 Pinning</h2>
        <div class="stat-foot">Canonical SHA-256 pin store: <code>tool-pins.json</code> (tamper-verified)</div>
        ${explainHtml({ what: "Detects NEW, MODIFIED, and REMOVED MCP tool definitions and identity changes.", why: "Stops rug-pull and silent schema tampering attacks.", impact: "Critical — modified tools are blocked and pending approvals invalidated.", def: "Always enabled (fail-closed)", rec: "Keep enabled", when: "N/A (always active).", lim: "Matching hash proves immutability, not inherent safety.", policy: "lock.definition-changed" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">7. Interactive Approvals</h2>
        <div class="stat-foot">Call-holding approvals bound to request hash · Timeout default: DENY</div>
        ${explainHtml({ what: "Holds sensitive tool calls awaiting human Approve Once / Deny.", why: "Prevents unauthorized destructive operations.", impact: "High — replay and modified-tool approvals are blocked.", def: "Default DENY on timeout", rec: "Enable for write/exec/destructive tools", when: "Applies per tool policy.", lim: "Requires active Desktop/broker listener.", policy: "approval.required" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">8. Privacy & Telemetry</h2>
        <div class="notice notice-ok">Zero undisclosed telemetry. All discovery, policy evaluation, pins, and audit logs stay local.</div>
        ${explainHtml({ what: "Documents local-only data storage and network transmission.", why: "Protects source code paths, configs, and secrets.", impact: "Zero background exfiltration.", def: "Local only", rec: "Local only", when: "N/A.", lim: "External IDE clients manage their own telemetry.", policy: "privacy.local-only" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">9. Audit & Evidence Retention</h2>
        <div class="field"><label for="set-audit-env">P10 Audit HMAC Key Env Name</label><input id="set-audit-env" class="input mono" value="${esc(settings.auditKeyEnvName ?? "PINCULLIS_P10_AUDIT_KEY")}"></div>
        ${explainHtml({ what: "Specifies the environment variable name holding the P10 audit HMAC key.", why: "Verifies tamper-evident audit hash chains without storing raw keys.", impact: "Medium — raw secrets are never written to settings.json.", def: "PINCULLIS_P10_AUDIT_KEY", rec: "Keep default env name", when: "Applies on next audit check.", lim: "Does not create or rotate the key automatically.", policy: "audit.hmac" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">10. Opt-In SIEM Integration (${statusBadge(siem.lastDeliveryStatus)})</h2>
        <div class="field"><label for="siem-fmt">Format</label><select id="siem-fmt" class="select"><option value="webhook" ${siem.format === "webhook" ? "selected" : ""}>Webhook JSON</option><option value="otlp-http" ${siem.format === "otlp-http" ? "selected" : ""}>OTLP/HTTP JSON</option></select></div>
        <div class="field"><label for="siem-url">HTTPS Endpoint (optional)</label><input id="siem-url" class="input mono" placeholder="https://siem.example.com/ingest"></div>
        <div class="row-actions"><button class="btn btn-sm" id="siem-save" type="button">Enable SIEM</button><button class="btn btn-sm" id="siem-flush" type="button">Flush Now</button></div>
        ${explainHtml({ what: "Forwards sanitized security events to an explicit HTTPS SIEM endpoint.", why: "Supports enterprise SOC monitoring.", impact: "Only sends redacted metadata after opt-in.", def: "disabled", rec: "disabled for local-only users", when: "Applies immediately.", lim: "External SIEM delivery requires valid credentials (LIM-11).", policy: "siem.export" })}
      </div>
      <div class="setting-item">
        <h2 class="card-title">11. Advanced Mode & Diagnostics</h2>
        <label><input id="set-adv" type="checkbox" ${settings.advancedMode ? "checked" : ""}> Enable Advanced Mode (exposes raw manifest & IPC diagnostics details)</label>
        ${explainHtml({ what: "Reveals low-level manifest paths, hashes, and IPC lifecycle counters.", why: "Helps security engineers debug integrations.", impact: "Low — never bypasses gateway enforcement.", def: "false", rec: "false for non-technical users", when: "Applies immediately.", lim: "Does not unlock unsafe shell execution.", policy: "ui.advanced" })}
      </div>
    </div>
  `;

  ["set-theme", "set-tray", "set-upd", "set-preset", "set-audit-env", "set-adv"].forEach((id) => {
    document.getElementById(id)?.addEventListener("change", markDirty);
    document.getElementById(id)?.addEventListener("input", markDirty);
  });
  document.getElementById("set-cancel")?.addEventListener("click", () => {
    toast("Discarded unsaved changes.");
    void renderView();
  });
  document.getElementById("set-reset")?.addEventListener("click", () => {
    const m = openModal("Reset Settings to Safe Defaults", `<p>This resets theme, tray, update checks, default preset (<code>strict</code>), audit env name, and Advanced Mode back to their safe defaults. Security policies, tool pins, and audit logs are preserved.</p>`, `<button class="btn" id="rs-c" type="button">Cancel</button><button class="btn btn-danger" id="rs-ok" type="button">Reset Defaults</button>`);
    m.querySelector("#rs-c")?.addEventListener("click", closeModal);
    m.querySelector("#rs-ok")?.addEventListener("click", async () => {
      try {
        const next = await callBackend<SettingsData>("resetSettingsToDefaults", { confirm: true });
        applyTheme(next.theme);
        closeModal();
        toast("Settings reset to safe defaults.");
        void renderView();
      } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
    });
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
    const modal = openModal(`Setup Wizard (${wizardStep + 1}/9): ${WIZARD_STEPS[wizardStep]}`, `<div class="stepper">${pills}</div><p class="stat-foot mt-12">Step ${wizardStep + 1} guides you safely without modifying any external configuration silently.</p>`, `<button class="btn" id="w-x" type="button">Close</button><button class="btn" id="w-b" ${wizardStep === 0 ? "disabled" : ""} type="button">Back</button><button class="btn btn-primary" id="w-n" type="button">${wizardStep === 8 ? "Finish" : "Next"}</button>`);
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
    else if (currentView === "interception") await renderInterception(body);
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
  document.getElementById("appbar-notif-btn")?.addEventListener("click", openNotificationsModal);
  document.getElementById("appbar-connect-btn")?.addEventListener("click", () => navigate("workspace"));
  document.getElementById("appbar-add-mcp-btn")?.addEventListener("click", () => openAddServerModal());
  document.getElementById("appbar-settings-btn")?.addEventListener("click", () => navigate("settings"));
  document.getElementById("appbar-lockdown-btn")?.addEventListener("click", () => {
    if (lastKnownLockdown) {
      const m = openModal("Clear Emergency Lockdown", `<p>Clearing lockdown resets cached verifications. You must re-verify every integration before it can return to PROTECTED.</p>`, `<button class="btn" id="ld-c" type="button">Cancel</button><button class="btn btn-primary" id="ld-ok" type="button">Clear Lockdown</button>`);
      m.querySelector("#ld-c")?.addEventListener("click", closeModal);
      m.querySelector("#ld-ok")?.addEventListener("click", async () => {
        try {
          await callBackend("clearEmergencyShutdown", { confirm: true });
          closeModal(); toast("Emergency lockdown cleared."); void renderView();
        } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
      });
    } else {
      const m = openModal("Emergency Shutdown (Fail-Closed Lockdown)", `<p>This immediately denies all pending approvals, stops the gateway monitor, and sets all integrations to BLOCKED until explicitly cleared.</p>`, `<button class="btn" id="ld-c" type="button">Cancel</button><button class="btn btn-danger" id="ld-ok" type="button">Activate Lockdown</button>`);
      m.querySelector("#ld-c")?.addEventListener("click", closeModal);
      m.querySelector("#ld-ok")?.addEventListener("click", async () => {
        try {
          await callBackend("emergencyShutdown", { reason: "Manual emergency shutdown triggered from Control Center", confirm: true });
          closeModal(); toast("Emergency lockdown ACTIVE."); void renderView();
        } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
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
