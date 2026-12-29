import { callBackend } from "./api.js";

type ViewId =
  | "overview"
  | "environments"
  | "servers"
  | "policies"
  | "gateway"
  | "activity"
  | "alerts"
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
  defaultPolicyPreset: string;
  firstRunCompleted: boolean;
  firstRunStep: number;
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; subtitle: string }> = [
  { id: "overview", label: "Overview", subtitle: "Live MCP protection posture across all connected IDEs." },
  { id: "environments", label: "IDEs & Agents", subtitle: "Discover environments, connect clients, and resolve config sync conflicts." },
  { id: "servers", label: "MCP Servers", subtitle: "Centralized MCP management: add, import, assign, protect, and verify." },
  { id: "policies", label: "Security Policies", subtitle: "Visual policy editor with semantic presets and YAML inspection." },
  { id: "gateway", label: "Gateway", subtitle: "stdio, Streamable HTTP, Legacy SSE gateways, bypass posture, and OS sandboxing." },
  { id: "activity", label: "Activity & Audit", subtitle: "Sanitized security events, hash-chain verification, and evidence export." },
  { id: "alerts", label: "Alerts", subtitle: "Pending call-holding interactive approvals and security notifications." },
  { id: "settings", label: "Settings", subtitle: "Themes, privacy controls, opt-in SIEM export, and update verification." },
];

const CATEGORIES = ["all", "filesystem", "browser", "database", "github", "git", "cloud", "terminal", "api-http", "custom"];
const PRESETS = ["strict", "balanced", "development", "read-only", "custom"];
const WIZARD_STEPS = ["Welcome", "System Check", "IDE Discovery", "MCP Discovery", "Security Setup", "Preview", "Activation", "Verification", "Dashboard"];

let currentView: ViewId = "overview";
let cachedServers: ServerData[] = [];
let serverFilterCategory = "all";
let serverSearch = "";
let eventFilter = { search: "", severity: "", server: "", offset: 0, limit: 25 };
let policyState: { serverId: string; preset: string; yaml: string; manifestPath: string; generated?: GeneratedPolicy } = {
  serverId: "",
  preset: "strict",
  yaml: "",
  manifestPath: "",
};
let lastFocusedBeforeModal: HTMLElement | null = null;
let wizardStep = 0;

function esc(value: unknown): string {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/** Accessible badge: ALWAYS pairs text + non-color symbol so color is never the sole indicator. */
function statusBadge(status: string): string {
  const s = status.toUpperCase();
  if (["PROTECTED", "PASS", "HEALTHY", "OK", "ALLOW", "RUNNING", "IN-SYNC", "APPROVED", "HARDENED", "DELIVERED"].includes(s)) {
    return `<span class="badge badge-ok"><span aria-hidden="true">✓</span> ${esc(s)}</span>`;
  }
  if (["PARTIALLY_PROTECTED", "WARN", "MEDIUM", "OBSERVE", "STALE", "PENDING", "DRIFTED", "MODERATE"].includes(s)) {
    return `<span class="badge badge-warn"><span aria-hidden="true">▲</span> ${esc(s)}</span>`;
  }
  if (["UNPROTECTED", "FAIL", "HIGH", "CRITICAL", "BLOCK", "CRASHED", "ERROR", "CONFLICT", "DENIED", "EXPOSED", "FAILED", "TIMEOUT"].includes(s)) {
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

function renderNav(pendingApprovals = 0): void {
  const nav = document.getElementById("nav")!;
  nav.innerHTML = NAV_ITEMS.map((item) => {
    const pill = item.id === "alerts" && pendingApprovals > 0 ? `<span class="badge badge-warn">${pendingApprovals}</span>` : "";
    return `<button class="nav-item ${item.id === currentView ? "active" : ""}" role="tab" aria-selected="${item.id === currentView}" data-view="${item.id}" type="button"><span>${esc(item.label)}</span>${pill}</button>`;
  }).join("");
  const buttons = [...nav.querySelectorAll("[data-view]")] as HTMLButtonElement[];
  buttons.forEach((btn, idx) => {
    btn.addEventListener("click", () => {
      currentView = btn.getAttribute("data-view") as ViewId;
      void renderView();
    });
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

async function renderOverview(body: HTMLElement): Promise<void> {
  setHeader("overview", `<button class="btn" id="ov-discover" type="button">Discover IDEs</button><button class="btn btn-primary" id="ov-verify" type="button">Verify All</button>`);
  const ov = await callBackend<OverviewData>("getOverview");
  const approvals = await callBackend<ApprovalData[]>("listApprovals", { status: "pending" });
  renderNav(approvals.length);
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Gateway Health</span><div class="stat-value">${ov.gatewayHealthy ? "Healthy" : "Attention"}</div><div class="stat-foot">Engine v${esc(ov.version)}</div></div>
      <div class="card"><span class="stat-label">Connected IDEs</span><div class="stat-value">${ov.discoveredIdeCount}</div><div class="stat-foot">${ov.connectedAgentCount} with configs</div></div>
      <div class="card"><span class="stat-label">MCP Servers</span><div class="stat-value">${ov.mcpServerCount}</div><div class="stat-foot">${ov.protectedServers} protected · ${ov.partiallyProtectedServers} partial · ${ov.unprotectedServers} unprotected</div></div>
      <div class="card"><span class="stat-label">Security Events</span><div class="stat-value">${ov.securityEventCount}</div><div class="stat-foot">${ov.blockedRequestCount} blocked · ${ov.policyViolationCount} policy violations</div></div>
    </div>
    ${approvals.length > 0 ? `<div class="notice notice-warn"><strong>${approvals.length} pending approval(s)</strong> waiting for your decision in <strong>Alerts</strong> (default deny on timeout).</div>` : ""}
    <div class="grid-2">
      <div class="card"><div class="card-header"><h2 class="card-title">Audit Integrity</h2>${statusBadge(ov.auditHealthy ? "HEALTHY" : "FAIL")}</div>
        <p class="stat-foot">Last verification: ${esc(ov.lastVerificationAt ?? "Not yet verified")}</p>
        <p class="stat-foot">All metrics above reflect live local state only. No telemetry or fabricated scores are used.</p>
      </div>
      <div class="card"><h2 class="card-title">What Is Protected vs Not Protected</h2>
        <div class="toolbar">${statusBadge("PROTECTED")} ${ov.protectedServers} ${statusBadge("PARTIALLY_PROTECTED")} ${ov.partiallyProtectedServers} ${statusBadge("UNPROTECTED")} ${ov.unprotectedServers} ${statusBadge("UNKNOWN")} ${ov.unknownServers}</div>
        <p class="stat-foot">Only verified stdio or loopback-gateway-routed MCP servers are marked PROTECTED. Direct external endpoints remain UNPROTECTED.</p>
      </div>
    </div>
  `;
  document.getElementById("ov-discover")?.addEventListener("click", async () => { await callBackend("discoverAgents", {}); toast("Discovery complete."); void renderView(); });
  document.getElementById("ov-verify")?.addEventListener("click", async () => { await callBackend("verifyProtection", { live: false }); toast("Verification updated."); void renderView(); });
}

async function renderEnvironments(body: HTMLElement): Promise<void> {
  setHeader("environments", `<button class="btn" id="env-detect" type="button">Check Sync Conflicts</button><button class="btn btn-primary" id="env-custom" type="button">Add Custom IDE</button>`);
  const [agents, reg] = await Promise.all([callBackend<AgentData[]>("listAgents"), callBackend<RegistryData>("getRegistry")]);
  body.innerHTML = `
    <div class="grid-2">
      ${agents.map((a) => `
        <div class="card">
          <div class="card-header"><h2 class="card-title">${esc(a.displayName)}</h2>${statusBadge(a.installed ? "OK" : "UNKNOWN")}</div>
          <div class="stat-foot">${esc(a.installEvidence)}</div>
          <div class="toolbar"><span class="badge badge-unknown">${esc(a.configFormat)}</span>${statusBadge(`${a.protectedCount} protected`.includes("0 ") ? "UNKNOWN" : "PROTECTED")} ${statusBadge("UNPROTECTED")} ${a.unprotectedCount}</div>
          <div class="stat-foot">${a.knownLimitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
        </div>`).join("")}
    </div>
    <div class="card">
      <div class="card-header"><h2 class="card-title">Centralized IDE Sync Registry (v${reg.configVersion})</h2><button class="btn btn-sm btn-primary" id="reg-sync-all" type="button">Sync All</button></div>
      ${reg.integrations.length === 0 ? `<div class="stat-foot">No centralized integrations assigned yet. Assign servers in <strong>MCP Servers</strong>.</div>` : `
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
    <div class="field"><label for="ca-fmt">Format</label><select id="ca-fmt" class="select"><option value="json-mcpServers">JSON (mcpServers)</option><option value="json-servers">JSON (servers)</option><option value="custom-json">Custom JSON</option></select></div>`,
    `<button class="btn" id="ca-cancel" type="button">Cancel</button><button class="btn btn-primary" id="ca-save" type="button">Register</button>`);
  modal.querySelector("#ca-cancel")?.addEventListener("click", closeModal);
  modal.querySelector("#ca-save")?.addEventListener("click", async () => {
    try {
      await callBackend("addCustomAgent", {
        id: (modal.querySelector("#ca-id") as HTMLInputElement).value.trim(),
        displayName: (modal.querySelector("#ca-name") as HTMLInputElement).value.trim(),
        configPath: (modal.querySelector("#ca-path") as HTMLInputElement).value.trim(),
        configFormat: (modal.querySelector("#ca-fmt") as HTMLSelectElement).value,
      });
      closeModal(); toast("Custom client registered."); void renderView();
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  });
}

async function renderServers(body: HTMLElement): Promise<void> {
  setHeader("servers", `<button class="btn" id="srv-import" type="button">Import Config</button><button class="btn btn-primary" id="srv-add" type="button">Add MCP Server</button>`);
  cachedServers = await callBackend<ServerData[]>("listMcpServers");
  const filtered = cachedServers.filter((s) => (serverFilterCategory === "all" || s.category === serverFilterCategory) && (!serverSearch || `${s.name} ${s.category} ${s.agentDisplayName}`.toLowerCase().includes(serverSearch.toLowerCase())));
  body.innerHTML = `
    <div class="toolbar">
      <input id="srv-search" class="input" aria-label="Search MCP servers" style="max-width:260px" placeholder="Search servers..." value="${esc(serverSearch)}">
      <select id="srv-cat" class="select" aria-label="Filter by category" style="max-width:190px">${CATEGORIES.map((c) => `<option value="${c}" ${c === serverFilterCategory ? "selected" : ""}>${c}</option>`).join("")}</select>
    </div>
    ${filtered.length === 0 ? `<div class="empty-state">No MCP servers found. Add or import one to get started.</div>` : `
      <div class="table-wrap"><table><thead><tr><th>Server</th><th>Category</th><th>IDE</th><th>Transport</th><th>Status</th><th>Actions</th></tr></thead><tbody>
      ${filtered.map((s) => `<tr><td><strong>${esc(s.name)}</strong><div class="stat-foot"><code>${esc(s.command ?? s.endpoint ?? "")}</code></div></td><td>${esc(s.category)}</td><td>${esc(s.agentDisplayName)}</td><td>${esc(s.transport)}</td><td>${statusBadge(s.protectionStatus)}<div class="stat-foot">${esc(s.statusReason)}</div></td>
        <td><div class="row-actions">
          <button class="btn btn-sm" data-act="verify" data-id="${esc(s.id)}" type="button">Verify</button>
          <button class="btn btn-sm" data-act="assign" data-id="${esc(s.id)}" type="button">Assign IDE</button>
          ${s.configPath && s.transportSupportedForProtection && !s.behindPincullis ? `<button class="btn btn-sm btn-primary" data-act="protect" data-id="${esc(s.id)}" type="button">Protect</button>` : ""}
          ${s.configPath && s.behindPincullis ? `<button class="btn btn-sm btn-danger" data-act="restore" data-id="${esc(s.id)}" type="button">Restore</button>` : ""}
        </div></td></tr>`).join("")}
      </tbody></table></div>`}
  `;
  document.getElementById("srv-search")?.addEventListener("input", (e) => { serverSearch = (e.target as HTMLInputElement).value; void renderView(); });
  document.getElementById("srv-cat")?.addEventListener("change", (e) => { serverFilterCategory = (e.target as HTMLSelectElement).value; void renderView(); });
  document.getElementById("srv-import")?.addEventListener("click", () => {
    const modal = openModal("Import JSON/YAML Configuration", `<div class="field"><label for="imp-raw">Config Content</label><textarea id="imp-raw" class="textarea mono"></textarea></div><div id="imp-out"></div>`, `<button class="btn" id="imp-cancel" type="button">Cancel</button><button class="btn" id="imp-prev" type="button">Preview</button><button class="btn btn-primary" id="imp-go" type="button">Import</button>`);
    modal.querySelector("#imp-cancel")?.addEventListener("click", closeModal);
    const go = async (dryRun: boolean) => {
      const res = await callBackend<unknown>("importMcpConfiguration", { content: (modal.querySelector("#imp-raw") as HTMLTextAreaElement).value, dryRun });
      modal.querySelector("#imp-out")!.innerHTML = `<pre class="code-block">${esc(JSON.stringify(res, null, 2))}</pre>`;
      if (!dryRun) { toast("Imported configuration."); closeModal(); void renderView(); }
    };
    modal.querySelector("#imp-prev")?.addEventListener("click", () => void go(true));
    modal.querySelector("#imp-go")?.addEventListener("click", () => void go(false));
  });
  document.getElementById("srv-add")?.addEventListener("click", () => {
    const modal = openModal("Add MCP Server", `<div class="field"><label for="as-name">Name</label><input id="as-name" class="input"></div><div class="field"><label for="as-tr">Transport</label><select id="as-tr" class="select"><option value="stdio">stdio</option><option value="streamable-http">streamable-http</option><option value="sse">sse</option></select></div><div class="field"><label for="as-cmd">Command / Endpoint</label><input id="as-cmd" class="input"></div>`, `<button class="btn" id="as-c" type="button">Cancel</button><button class="btn btn-primary" id="as-s" type="button">Add</button>`);
    modal.querySelector("#as-c")?.addEventListener("click", closeModal);
    modal.querySelector("#as-s")?.addEventListener("click", async () => {
      try {
        const transport = (modal.querySelector("#as-tr") as HTMLSelectElement).value;
        const val = (modal.querySelector("#as-cmd") as HTMLInputElement).value.trim();
        await callBackend("addMcpServer", { displayName: (modal.querySelector("#as-name") as HTMLInputElement).value.trim(), agentId: "custom", transport, command: transport === "stdio" ? val : undefined, endpoint: transport !== "stdio" ? val : undefined });
        closeModal(); toast("Server added to registry."); void renderView();
      } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
    });
  });
  body.querySelectorAll("[data-act]").forEach((btn) => btn.addEventListener("click", async () => {
    const act = btn.getAttribute("data-act");
    const srv = cachedServers.find((x) => x.id === btn.getAttribute("data-id"));
    if (!srv) return;
    try {
      if (act === "verify") {
        const res = await callBackend<Array<{ status: string; reason: string }>>("verifyProtection", { serverId: srv.id, live: true });
        toast(`${srv.name}: ${res[0]?.status ?? "UNKNOWN"}`); void renderView();
      } else if (act === "assign") {
        const modal = openModal(`Assign ${srv.name} to IDE`, `<div class="field"><label for="ag-id">Target Agent ID</label><input id="ag-id" class="input" value="cursor"></div><div class="field"><label for="ag-path">Target Config Path</label><input id="ag-path" class="input" placeholder="/abs/path/to/mcp.json"></div>`, `<button class="btn" id="ag-c" type="button">Cancel</button><button class="btn btn-primary" id="ag-go" type="button">Assign</button>`);
        modal.querySelector("#ag-c")?.addEventListener("click", closeModal);
        modal.querySelector("#ag-go")?.addEventListener("click", async () => {
          await callBackend("assignServerToAgent", { serverId: srv.id, agentId: (modal.querySelector("#ag-id") as HTMLInputElement).value.trim(), configPath: (modal.querySelector("#ag-path") as HTMLInputElement).value.trim(), manifestPath: srv.manifestPath });
          closeModal(); toast("Assigned in central registry. Review & sync under IDEs & Agents.");
        });
      } else if (act === "protect") {
        const prev = await callBackend<{ diff: string }>("previewConfiguration", { configPath: srv.configPath, serverName: srv.name, manifestPath: srv.manifestPath });
        const modal = openModal(`Activate Protection: ${srv.name}`, `<pre class="code-block">${esc(prev.diff)}</pre>`, `<button class="btn" id="p-c" type="button">Cancel</button><button class="btn btn-primary" id="p-ok" type="button">Confirm & Protect</button>`);
        modal.querySelector("#p-c")?.addEventListener("click", closeModal);
        modal.querySelector("#p-ok")?.addEventListener("click", async () => {
          await callBackend("activateProtection", { configPath: srv.configPath, serverName: srv.name, manifestPath: srv.manifestPath, lock: true, confirm: true });
          closeModal(); toast(`Protected ${srv.name}.`); void renderView();
        });
      } else if (act === "restore") {
        await callBackend("deactivateProtection", { configPath: srv.configPath, serverName: srv.name, confirm: true });
        toast(`Restored ${srv.name}.`); void renderView();
      }
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "err"); }
  }));
}

async function renderPolicies(body: HTMLElement): Promise<void> {
  setHeader("policies", `<button class="btn btn-primary" id="pol-gen" type="button">Generate Preset</button>`);
  cachedServers = await callBackend<ServerData[]>("listMcpServers");
  if (!policyState.serverId && cachedServers[0]) { policyState.serverId = cachedServers[0].id; policyState.manifestPath = cachedServers[0].manifestPath ?? ""; }
  const history = policyState.manifestPath ? await callBackend<PolicyHistoryItem[]>("getPolicyHistory", { manifestPath: policyState.manifestPath }) : [];
  body.innerHTML = `
    <div class="card">
      <div class="grid-2">
        <div class="field"><label for="pol-s">Server</label><select id="pol-s" class="select">${cachedServers.map((s) => `<option value="${esc(s.id)}" ${s.id === policyState.serverId ? "selected" : ""}>${esc(s.name)} (${esc(s.category)})</option>`).join("")}</select></div>
        <div class="field"><label for="pol-p">Preset</label><select id="pol-p" class="select">${PRESETS.map((p) => `<option value="${p}" ${p === policyState.preset ? "selected" : ""}>${p}</option>`).join("")}</select></div>
      </div>
      <div class="notice"><strong>Interactive Approvals & Semantic Rules:</strong> Strict/Read-only database presets emit lexical SQL tokenizer rules (<code>semantic.sql</code>). Tools with <code>approval.required: true</code> hold calls in <strong>Alerts</strong> and fail closed if no broker is attached.</div>
      <div class="field"><label for="pol-m">Manifest Path</label><input id="pol-m" class="input mono" value="${esc(policyState.manifestPath)}"></div>
      <div class="field"><label for="pol-y">Advanced Manifest YAML</label><textarea id="pol-y" class="textarea mono" style="min-height:200px">${esc(policyState.yaml)}</textarea></div>
      <div class="row-actions"><button class="btn" id="pol-val" type="button">Validate</button><button class="btn btn-primary" id="pol-save" type="button">Save Policy</button></div>
      <div id="pol-res"></div>
    </div>
    <div class="card"><h2 class="card-title">Policy History</h2>${history.length === 0 ? `<div class="stat-foot">No snapshots yet.</div>` : history.map((h) => `<div class="toolbar"><code>${esc(h.snapshotId)}</code> <span>${esc(h.reason)}</span> <button class="btn btn-sm" data-rb="${esc(h.snapshotId)}" type="button">Rollback</button></div>`).join("")}</div>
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
    document.getElementById("pol-res")!.innerHTML = `<div class="notice ${res.valid ? "notice-ok" : "notice-danger"}">${statusBadge(res.valid ? "OK" : "FAIL")} ${res.schemaErrors.map(esc).join("; ")}</div>`;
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

async function renderGateway(body: HTMLElement): Promise<void> {
  const [gw, bypass] = await Promise.all([callBackend<GatewayData>("getGatewayStatus"), callBackend<BypassData>("assessBypassPosture")]);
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

async function renderActivity(body: HTMLElement): Promise<void> {
  setHeader("activity", `<button class="btn btn-primary" id="ev-exp" type="button">Export Evidence</button>`);
  const [page, audit] = await Promise.all([callBackend<EventPage>("getSecurityEvents", eventFilter), callBackend<AuditData>("getAuditStatus")]);
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Audit Health</span><div class="stat-value">${statusBadge(audit.healthy ? "HEALTHY" : "FAIL")}</div></div>
      <div class="card"><span class="stat-label">Chains Checked</span><div class="stat-value">${audit.checks.length}</div></div>
      <div class="card"><span class="stat-label">Policy Snapshots</span><div class="stat-value">${audit.policyHistoryCount}</div></div>
      <div class="card"><span class="stat-label">Backups</span><div class="stat-value">${audit.backupCount}</div></div>
    </div>
    ${page.events.length === 0 ? `<div class="empty-state">No security events recorded yet.</div>` : `
      <div class="table-wrap"><table><thead><tr><th>When</th><th>What Happened</th><th>Decision</th><th>Why (Rule)</th><th>Next Step</th></tr></thead><tbody>
      ${page.events.map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${esc(e.server)}${e.tool ? `.${esc(e.tool)}` : ""} — ${esc(e.reason)}</td><td>${statusBadge(e.decision)} ${statusBadge(e.severity)}</td><td><code>${esc(e.rule)}</code></td><td>${e.decision === "block" ? "Review policy rule if legitimate." : "No action needed."}</td></tr>`).join("")}
      </tbody></table></div>`}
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

async function renderAlerts(body: HTMLElement): Promise<void> {
  setHeader("alerts", `<button class="btn" id="al-ref" type="button">Refresh</button>`);
  const approvals = await callBackend<ApprovalData[]>("listApprovals", {});
  const pendingCount = approvals.filter((a) => a.status === "pending").length;
  renderNav(pendingCount);
  body.innerHTML = approvals.length === 0
    ? `<div class="empty-state">No pending or recent approval requests. Tools configured with <code>approval.required: true</code> will pause here awaiting your explicit decision (default DENY on timeout).</div>`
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

async function renderSettings(body: HTMLElement): Promise<void> {
  setHeader("settings", "");
  const [settings, siem] = await Promise.all([callBackend<SettingsData>("getSettings"), callBackend<SiemData>("getSiemStatus")]);
  body.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <h2 class="card-title">Appearance & Privacy</h2>
        <div class="field"><label for="set-theme">Theme</label><select id="set-theme" class="select"><option value="dark" ${settings.theme === "dark" ? "selected" : ""}>Dark</option><option value="light" ${settings.theme === "light" ? "selected" : ""}>Light</option><option value="system" ${settings.theme === "system" ? "selected" : ""}>System</option></select></div>
        <div class="notice notice-ok"><strong>Privacy Disclosure:</strong> Pincullis sends zero undisclosed telemetry. All discovery, policy evaluation, vault secrets, and audit logs remain local unless you explicitly enable SIEM export below.</div>
        <button class="btn btn-primary" id="set-save" type="button">Save Preferences</button>
      </div>
      <div class="card">
        <h2 class="card-title">Opt-In SIEM Export (${statusBadge(siem.lastDeliveryStatus)})</h2>
        <div class="field"><label for="siem-fmt">Format</label><select id="siem-fmt" class="select"><option value="webhook" ${siem.format === "webhook" ? "selected" : ""}>Webhook JSON</option><option value="otlp-http" ${siem.format === "otlp-http" ? "selected" : ""}>OTLP/HTTP JSON</option></select></div>
        <div class="field"><label for="siem-url">HTTPS Endpoint (optional)</label><input id="siem-url" class="input mono" placeholder="https://siem.example.com/ingest"></div>
        <div class="stat-foot">Delivered: ${siem.deliveredCount} · Failed: ${siem.failedCount} · Dropped: ${siem.droppedCount}</div>
        <div class="row-actions"><button class="btn" id="siem-save" type="button">Enable SIEM</button><button class="btn" id="siem-flush" type="button">Flush Now</button></div>
      </div>
    </div>
  `;
  document.getElementById("set-save")?.addEventListener("click", async () => {
    const theme = (document.getElementById("set-theme") as HTMLSelectElement).value as SettingsData["theme"];
    await callBackend("updateSettings", { theme });
    applyTheme(theme); toast("Preferences saved.");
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
      if (wizardStep >= 8) { await callBackend("updateSettings", { firstRunCompleted: true, firstRunStep: 9 }); closeModal(); currentView = "overview"; void renderView(); return; }
      wizardStep++; draw();
    });
  };
  draw();
}

async function renderView(): Promise<void> {
  renderNav();
  const body = document.getElementById("view-body")!;
  try {
    if (currentView === "overview") await renderOverview(body);
    else if (currentView === "environments") await renderEnvironments(body);
    else if (currentView === "servers") await renderServers(body);
    else if (currentView === "policies") await renderPolicies(body);
    else if (currentView === "gateway") await renderGateway(body);
    else if (currentView === "activity") await renderActivity(body);
    else if (currentView === "alerts") await renderAlerts(body);
    else if (currentView === "settings") await renderSettings(body);
  } catch (e) {
    body.innerHTML = `<div class="notice notice-danger">${esc(e instanceof Error ? e.message : String(e))}</div>`;
  }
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
  try {
    const s = await callBackend<SettingsData>("getSettings");
    applyTheme(s.theme);
  } catch { applyTheme("dark"); }
  window.matchMedia?.("(prefers-color-scheme: light)").addEventListener?.("change", async () => {
    try { const s = await callBackend<SettingsData>("getSettings"); if (s.theme === "system") applyTheme("system"); } catch { /* ignore */ }
  });
  document.getElementById("wizard-launch-btn")?.addEventListener("click", () => void openWizard());
  document.getElementById("theme-toggle-btn")?.addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    applyTheme(next);
    try { await callBackend("updateSettings", { theme: next }); } catch { /* ignore */ }
  });
  await renderView();
}

void init();
