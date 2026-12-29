import { callBackend } from "./api.js";

type ViewId =
  | "overview"
  | "environments"
  | "servers"
  | "policies"
  | "gateway"
  | "events"
  | "audit"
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
  firstRunCompleted: boolean;
}

interface AgentData {
  id: string;
  displayName: string;
  supportedPlatforms: string[];
  supportedTransports: string[];
  configFormat: string;
  installed: boolean;
  installEvidence: string;
  configFiles: Array<{ path: string; exists: boolean; readable: boolean; parseError?: string; serverCount: number }>;
  serverCount: number;
  protectedCount: number;
  partialCount: number;
  unprotectedCount: number;
  unknownCount: number;
  knownLimitations: string[];
  custom: boolean;
}

interface ToolData {
  name: string;
  description: string;
  inputSchemaKeys: string[];
  requiredArgs: string[];
  riskHint: string;
}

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
  pinned: boolean;
  locked: boolean;
  liveVerified: boolean;
  manifestPath?: string;
  protectionStatus: "PROTECTED" | "PARTIALLY_PROTECTED" | "UNPROTECTED" | "UNKNOWN";
  statusReason: string;
  policyStatus: string;
  lastVerifiedAt?: string;
  warnings: string[];
  knownLimitations: string[];
}

interface VisualTool {
  name: string;
  description?: string;
  enabled: boolean;
  accessLevel: string;
  pathArgs: string[];
  urlArgs: string[];
  args: string[];
  allowPaths: string[];
  denyPaths: string[];
  allowHosts: string[];
  denyHosts: string[];
}

interface GeneratedPolicy {
  visual: {
    serverName: string;
    command: string;
    args: string[];
    envAllow: string[];
    category: string;
    preset: string;
    sandboxMode?: string;
    sandboxNetwork?: string;
    tools: VisualTool[];
    interactiveApprovalsSupported: false;
    interactiveApprovalsNote: string;
    categoryLimitations: string[];
  };
  yaml: string;
  validation: {
    valid: boolean;
    schemaErrors: string[];
    conflicts: Array<{ severity: string; rule: string; tool?: string; message: string; remediation: string }>;
    warnings: string[];
  };
}

interface PolicyHistoryItem {
  snapshotId: string;
  createdAt: string;
  manifestPath: string;
  sha256: string;
  preset?: string;
  serverNames: string[];
  reason: string;
}

interface GatewayData {
  healthy: boolean;
  monitorActive: boolean;
  engineVersion: string;
  nodeVersion: string;
  nodeCompatible: boolean;
  platform: string;
  arch: string;
  osSandboxAvailable: boolean;
  osSandboxBackend: string;
  osSandboxReason: string;
  processObserverAvailable: boolean;
  processObserverId: string;
  processes: Array<{ id: string; serverName: string; pid?: number; status: string; restartCount: number; error?: string }>;
  staleProcessCount: number;
  warnings: string[];
  checkedAt: string;
}

interface EventPage {
  events: Array<{
    eventId: string;
    timestamp: string;
    source: string;
    agentId?: string;
    server: string;
    tool?: string;
    action: string;
    decision: string;
    severity: string;
    rule: string;
    reason: string;
  }>;
  total: number;
  limit: number;
  offset: number;
  sourcesChecked: string[];
  warnings: string[];
}

interface AuditData {
  healthy: boolean;
  checkedAt: string;
  checks: Array<{ source: string; path: string; ok: boolean; records?: number; lastHash?: string; problem?: string }>;
  policyHistoryCount: number;
  backupCount: number;
  warnings: string[];
}

interface SettingsData {
  theme: "system" | "light" | "dark";
  minimizeToTray: boolean;
  autoCheckUpdates: boolean;
  firstRunCompleted: boolean;
  firstRunStep: number;
  selectedAgentIds: string[];
  extraScanPaths: string[];
  defaultPolicyPreset: string;
  auditKeyEnvName?: string;
}

interface SystemCheckData {
  ok: boolean;
  checkedAt: string;
  checks: Array<{ id: string; label: string; status: string; detail: string }>;
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; subtitle: string }> = [
  { id: "overview", label: "Overview", subtitle: "Live MCP security posture across all connected AI environments." },
  { id: "environments", label: "AI Environments", subtitle: "Discover, connect, and manage IDEs and custom MCP clients." },
  { id: "servers", label: "MCP Servers", subtitle: "Inspect, import, add, protect, and verify MCP servers." },
  { id: "policies", label: "Security Policies", subtitle: "Visual policy editor backed by the Pincullis enforcement engine." },
  { id: "gateway", label: "Gateway", subtitle: "Engine health, platform sandboxing, and gateway supervision." },
  { id: "events", label: "Security Events", subtitle: "Search and filter sanitized audit and detection events." },
  { id: "audit", label: "Audit & Evidence", subtitle: "Verify hash-chain integrity and export evidence bundles." },
  { id: "settings", label: "Settings", subtitle: "Appearance, tray behavior, updates, and engine diagnostics." },
];

const CATEGORIES = ["all", "filesystem", "browser", "database", "github", "git", "cloud", "terminal", "api-http", "custom"];
const PRESETS = ["strict", "balanced", "development", "read-only", "custom"];
const WIZARD_STEPS = [
  "Welcome",
  "System Check",
  "IDE Discovery",
  "MCP Discovery",
  "Security Setup",
  "Integration Preview",
  "Activation",
  "Verification",
  "Dashboard",
];

let currentView: ViewId = "overview";
let cachedAgents: AgentData[] = [];
let cachedServers: ServerData[] = [];
let serverFilterCategory = "all";
let serverSearch = "";
let eventFilter = { search: "", severity: "", agent: "", server: "", offset: 0, limit: 25 };
let policyState: { serverId: string; preset: string; yaml: string; manifestPath: string; generated?: GeneratedPolicy } = {
  serverId: "",
  preset: "strict",
  yaml: "",
  manifestPath: "",
};
let wizardStep = 0;

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function statusBadge(status: string): string {
  const s = status.toUpperCase();
  if (s === "PROTECTED" || s === "PASS" || s === "HEALTHY" || s === "OK" || s === "ALLOW" || s === "RUNNING") {
    return `<span class="badge badge-ok">${esc(s)}</span>`;
  }
  if (s === "PARTIALLY_PROTECTED" || s === "WARN" || s === "MEDIUM" || s === "OBSERVE" || s === "STALE") {
    return `<span class="badge badge-warn">${esc(s)}</span>`;
  }
  if (s === "UNPROTECTED" || s === "FAIL" || s === "HIGH" || s === "CRITICAL" || s === "BLOCK" || s === "CRASHED" || s === "ERROR") {
    return `<span class="badge badge-danger">${esc(s)}</span>`;
  }
  return `<span class="badge badge-unknown">${esc(s)}</span>`;
}

function toast(message: string, kind: "ok" | "err" = "ok"): void {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast ${kind === "ok" ? "toast-ok" : "toast-err"}`;
  el.textContent = message;
  root.appendChild(el);
  window.setTimeout(() => el.remove(), 4500);
}

function closeModal(): void {
  const root = document.getElementById("modal-root");
  if (!root) return;
  root.classList.add("hidden");
  root.innerHTML = "";
}

function openModal(title: string, bodyHtml: string, footerHtml: string): HTMLElement {
  const root = document.getElementById("modal-root")!;
  root.classList.remove("hidden");
  root.innerHTML = `
    <div class="modal" role="document">
      <div class="card-header">
        <h2 class="card-title" style="font-size:17px">${esc(title)}</h2>
        <button class="btn btn-ghost btn-sm" id="modal-close-x" type="button" aria-label="Close">Close</button>
      </div>
      <div id="modal-body">${bodyHtml}</div>
      <div class="modal-footer">${footerHtml}</div>
    </div>
  `;
  root.querySelector("#modal-close-x")?.addEventListener("click", closeModal);
  return root;
}

function setTheme(theme: "dark" | "light"): void {
  document.documentElement.setAttribute("data-theme", theme);
}

function renderNav(): void {
  const nav = document.getElementById("nav")!;
  nav.innerHTML = NAV_ITEMS.map(
    (item) => `
      <button class="nav-item ${item.id === currentView ? "active" : ""}" role="tab" aria-selected="${item.id === currentView}" data-view="${item.id}" type="button">
        <span>${esc(item.label)}</span>
      </button>
    `,
  ).join("");
  nav.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentView = btn.getAttribute("data-view") as ViewId;
      void renderView();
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
  setHeader(
    "overview",
    `<button class="btn" id="ov-discover" type="button">Discover Environments</button>
     <button class="btn btn-primary" id="ov-verify" type="button">Verify All</button>`,
  );
  const ov = await callBackend<OverviewData>("getOverview");
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Gateway Health</span><div class="stat-value">${ov.gatewayHealthy ? "Healthy" : "Attention"}</div><div class="stat-foot">Engine v${esc(ov.version)}</div></div>
      <div class="card"><span class="stat-label">Discovered IDEs</span><div class="stat-value">${ov.discoveredIdeCount}</div><div class="stat-foot">${ov.connectedAgentCount} with MCP configs</div></div>
      <div class="card"><span class="stat-label">MCP Servers</span><div class="stat-value">${ov.mcpServerCount}</div><div class="stat-foot">${ov.protectedServers} protected · ${ov.partiallyProtectedServers} partial · ${ov.unprotectedServers} unprotected · ${ov.unknownServers} unknown</div></div>
      <div class="card"><span class="stat-label">Security Events</span><div class="stat-value">${ov.securityEventCount}</div><div class="stat-foot">${ov.blockedRequestCount} blocked · ${ov.policyViolationCount} policy violations</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-header"><h3 class="card-title">Verification & Audit Health</h3>${statusBadge(ov.auditHealthy ? "HEALTHY" : "FAIL")}</div>
        <p class="stat-foot">Last verification: ${ov.lastVerificationAt ? esc(ov.lastVerificationAt) : "Not yet verified"}</p>
        <div class="notice ${ov.auditHealthy ? "notice-ok" : "notice-danger"}">
          ${ov.auditHealthy ? "All discovered audit chains verified cleanly (no tampering detected)." : "One or more audit checks failed or require a verification key. Review Audit & Evidence."}
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Protection Status Breakdown</h3></div>
        <div class="toolbar">
          ${statusBadge("PROTECTED")} <span>${ov.protectedServers}</span>
          ${statusBadge("PARTIALLY_PROTECTED")} <span>${ov.partiallyProtectedServers}</span>
          ${statusBadge("UNPROTECTED")} <span>${ov.unprotectedServers}</span>
          ${statusBadge("UNKNOWN")} <span>${ov.unknownServers}</span>
        </div>
        <p class="stat-foot">Only stdio MCP servers with valid manifests, matching lockfiles, passing enforcement probes, and live verification are marked PROTECTED. Remote HTTP/SSE remain UNSUPPORTED / UNPROTECTED.</p>
      </div>
    </div>
    ${ov.mcpServerCount === 0 ? `<div class="empty-state">No MCP servers discovered yet. Launch the <strong>Setup Wizard</strong> or open <strong>MCP Servers</strong> to import or add one.</div>` : ""}
  `;
  document.getElementById("ov-discover")?.addEventListener("click", async () => {
    await callBackend("discoverAgents", {});
    toast("Environment discovery complete.");
    void renderView();
  });
  document.getElementById("ov-verify")?.addEventListener("click", async () => {
    toast("Running live verification...");
    await callBackend("verifyProtection", { live: false });
    toast("Verification checks updated.");
    void renderView();
  });
}

async function renderEnvironments(body: HTMLElement): Promise<void> {
  setHeader(
    "environments",
    `<button class="btn" id="env-refresh" type="button">Rescan</button>
     <button class="btn btn-primary" id="env-custom" type="button">Add Custom IDE</button>`,
  );
  cachedAgents = await callBackend<AgentData[]>("listAgents");
  body.innerHTML = `
    <div class="grid-2">
      ${cachedAgents
        .map(
          (a) => `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">${esc(a.displayName)}</h3>
            ${a.installed ? statusBadge("OK") : `<span class="badge badge-unknown">NOT DETECTED</span>`}
          </div>
          <div class="stat-foot">${esc(a.installEvidence)}</div>
          <div class="toolbar">
            <span class="badge badge-unknown">${esc(a.configFormat)}</span>
            <span class="badge badge-unknown">${esc(a.supportedTransports.join(", "))}</span>
            <span class="badge badge-ok">${a.protectedCount} protected</span>
            <span class="badge badge-warn">${a.partialCount} partial</span>
            <span class="badge badge-danger">${a.unprotectedCount} unprotected</span>
          </div>
          ${
            a.configFiles.length > 0
              ? `<div class="code-block">${a.configFiles.map((f) => `${esc(f.path)} (${f.serverCount} server(s)${f.parseError ? ` — ERROR: ${esc(f.parseError)}` : ""})`).join("\n")}</div>`
              : `<div class="stat-foot">No configuration files discovered yet.</div>`
          }
          <div class="stat-foot">${a.knownLimitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
        </div>`,
        )
        .join("")}
    </div>
  `;
  document.getElementById("env-refresh")?.addEventListener("click", async () => {
    await callBackend("discoverAgents", {});
    toast("Rescanned IDE environments.");
    void renderView();
  });
  document.getElementById("env-custom")?.addEventListener("click", openCustomAgentModal);
}

function openCustomAgentModal(): void {
  const modal = openModal(
    "Add Custom MCP Client",
    `
      <div class="field"><label for="ca-id">Client ID (lowercase)</label><input id="ca-id" class="input" placeholder="my-ide"></div>
      <div class="field"><label for="ca-name">Display Name</label><input id="ca-name" class="input" placeholder="My MCP IDE"></div>
      <div class="field"><label for="ca-path">Configuration File Path</label><input id="ca-path" class="input" placeholder="/abs/path/to/mcp_config.json"></div>
      <div class="field"><label for="ca-fmt">Config Format</label><select id="ca-fmt" class="select"><option value="json-mcpServers">JSON (mcpServers)</option><option value="json-servers">JSON (servers)</option><option value="custom-json">Custom JSON</option></select></div>
    `,
    `<button class="btn" id="ca-cancel" type="button">Cancel</button><button class="btn btn-primary" id="ca-save" type="button">Register Client</button>`,
  );
  modal.querySelector("#ca-cancel")?.addEventListener("click", closeModal);
  modal.querySelector("#ca-save")?.addEventListener("click", async () => {
    try {
      await callBackend("addCustomAgent", {
        id: (modal.querySelector("#ca-id") as HTMLInputElement).value.trim(),
        displayName: (modal.querySelector("#ca-name") as HTMLInputElement).value.trim(),
        configPath: (modal.querySelector("#ca-path") as HTMLInputElement).value.trim(),
        configFormat: (modal.querySelector("#ca-fmt") as HTMLSelectElement).value,
      });
      closeModal();
      toast("Custom client registered.");
      void renderView();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  });
}

async function renderServers(body: HTMLElement): Promise<void> {
  setHeader(
    "servers",
    `<button class="btn" id="srv-import" type="button">Import Config</button>
     <button class="btn btn-primary" id="srv-add" type="button">Add MCP Server</button>`,
  );
  cachedServers = await callBackend<ServerData[]>("listMcpServers");
  const filtered = cachedServers.filter((s) => {
    if (serverFilterCategory !== "all" && s.category !== serverFilterCategory) return false;
    if (serverSearch) {
      const hay = `${s.name} ${s.category} ${s.agentDisplayName} ${s.command ?? ""} ${s.endpoint ?? ""}`.toLowerCase();
      if (!hay.includes(serverSearch.toLowerCase())) return false;
    }
    return true;
  });

  body.innerHTML = `
    <div class="toolbar">
      <input id="srv-search" class="input" style="max-width:280px" placeholder="Search servers..." value="${esc(serverSearch)}">
      <select id="srv-cat" class="select" style="max-width:190px">
        ${CATEGORIES.map((c) => `<option value="${esc(c)}" ${c === serverFilterCategory ? "selected" : ""}>${esc(c)}</option>`).join("")}
      </select>
    </div>
    ${
      filtered.length === 0
        ? `<div class="empty-state">No matching MCP servers. Add a new server or import a JSON/YAML configuration.</div>`
        : `<div class="table-wrap"><table>
          <thead><tr><th>Server</th><th>Category</th><th>Environment</th><th>Transport</th><th>Status</th><th>Env Keys</th><th>Actions</th></tr></thead>
          <tbody>
            ${filtered
              .map(
                (s) => `
              <tr>
                <td><strong>${esc(s.name)}</strong><div class="stat-foot"><code>${esc(s.command ?? s.endpoint ?? "")}</code></div></td>
                <td>${esc(s.category)}</td>
                <td>${esc(s.agentDisplayName)}</td>
                <td>${esc(s.transport)}${s.transportSupportedForProtection ? "" : ` <span class="badge badge-danger">UNSUPPORTED</span>`}</td>
                <td>${statusBadge(s.protectionStatus)}<div class="stat-foot">${esc(s.statusReason)}</div></td>
                <td>${s.envKeys.length ? esc(s.envKeys.join(", ")) : "—"}</td>
                <td>
                  <div class="row-actions">
                    <button class="btn btn-sm" data-action="inspect" data-id="${esc(s.id)}" type="button">Inspect</button>
                    <button class="btn btn-sm" data-action="verify" data-id="${esc(s.id)}" type="button">Verify</button>
                    ${s.configPath && s.transportSupportedForProtection && !s.behindPincullis ? `<button class="btn btn-sm btn-primary" data-action="protect" data-id="${esc(s.id)}" type="button">Protect</button>` : ""}
                    ${s.configPath && s.behindPincullis ? `<button class="btn btn-sm btn-danger" data-action="restore" data-id="${esc(s.id)}" type="button">Restore</button>` : ""}
                  </div>
                </td>
              </tr>`,
              )
              .join("")}
          </tbody>
        </table></div>`
    }
  `;

  document.getElementById("srv-search")?.addEventListener("input", (e) => {
    serverSearch = (e.target as HTMLInputElement).value;
    void renderView();
  });
  document.getElementById("srv-cat")?.addEventListener("change", (e) => {
    serverFilterCategory = (e.target as HTMLSelectElement).value;
    void renderView();
  });
  document.getElementById("srv-import")?.addEventListener("click", openImportModal);
  document.getElementById("srv-add")?.addEventListener("click", openAddServerModal);

  body.querySelectorAll("[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.getAttribute("data-action");
      const id = btn.getAttribute("data-id")!;
      const srv = cachedServers.find((x) => x.id === id);
      if (!srv) return;
      try {
        if (action === "inspect") {
          const detail = await callBackend<ServerData & { probeError?: string }>("inspectMcpServer", { serverId: id, probeLive: srv.transportSupportedForProtection });
          openModal(
            `Inspect: ${detail.name}`,
            `
              <p>${statusBadge(detail.protectionStatus)} ${esc(detail.statusReason)}</p>
              ${detail.probeError ? `<div class="notice notice-warn">Tool probe note: ${esc(detail.probeError)}</div>` : ""}
              <div class="stat-foot">Config: <code>${esc(detail.configPath || "manual")}</code></div>
              <div class="stat-foot">Env variable names only (values never exposed): ${esc(detail.envKeys.join(", ") || "none")}</div>
              <div class="code-block">${detail.tools.length ? detail.tools.map((t) => `${esc(t.name)} [${esc(t.riskHint)}] — ${esc(t.description)}`).join("\n") : "No discovered tools cached yet."}</div>
              <div class="stat-foot">${detail.knownLimitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
            `,
            `<button class="btn" id="insp-policy" type="button">Edit Policy</button><button class="btn btn-primary" id="insp-ok" type="button">Close</button>`,
          );
          document.getElementById("insp-ok")?.addEventListener("click", closeModal);
          document.getElementById("insp-policy")?.addEventListener("click", () => {
            policyState.serverId = srv.id;
            policyState.manifestPath = srv.manifestPath ?? "";
            closeModal();
            currentView = "policies";
            void renderView();
          });
        } else if (action === "verify") {
          const res = await callBackend<Array<{ status: string; reason: string }>>("verifyProtection", { serverId: id, live: true });
          const r = res[0];
          toast(r ? `${srv.name}: ${r.status} — ${r.reason}` : "Verification complete.", r?.status === "PROTECTED" ? "ok" : "err");
          void renderView();
        } else if (action === "protect") {
          const preview = await callBackend<{ diff: string; warnings: string[] }>("previewConfiguration", {
            configPath: srv.configPath,
            serverName: srv.name,
            manifestPath: srv.manifestPath,
          });
          const modal = openModal(
            `Activate Protection: ${srv.name}`,
            `
              <div class="notice notice-warn">Review the proposed configuration change. A backup will be saved in <code>.pincullis-backups/</code> before updating.</div>
              <pre class="code-block">${esc(preview.diff || "(no diff)")}</pre>
            `,
            `<button class="btn" id="pr-cancel" type="button">Cancel</button><button class="btn btn-primary" id="pr-confirm" type="button">Confirm & Protect</button>`,
          );
          modal.querySelector("#pr-cancel")?.addEventListener("click", closeModal);
          modal.querySelector("#pr-confirm")?.addEventListener("click", async () => {
            try {
              const activated = await callBackend<{ status: string; reason: string }>("activateProtection", {
                configPath: srv.configPath,
                serverName: srv.name,
                manifestPath: srv.manifestPath,
                lock: true,
                confirm: true,
              });
              closeModal();
              toast(`${srv.name}: ${activated.status} — ${activated.reason}`);
              void renderView();
            } catch (e) {
              toast(e instanceof Error ? e.message : String(e), "err");
            }
          });
        } else if (action === "restore") {
          const preview = await callBackend<{ diff: string }>("deactivateProtection", {
            configPath: srv.configPath,
            serverName: srv.name,
            dryRun: true,
          });
          const modal = openModal(
            `Restore Original Config: ${srv.name}`,
            `<div class="notice notice-danger">This will restore the original server entry from the integrity-verified backup.</div><pre class="code-block">${esc(preview.diff)}</pre>`,
            `<button class="btn" id="rs-cancel" type="button">Cancel</button><button class="btn btn-danger" id="rs-confirm" type="button">Confirm Restore</button>`,
          );
          modal.querySelector("#rs-cancel")?.addEventListener("click", closeModal);
          modal.querySelector("#rs-confirm")?.addEventListener("click", async () => {
            try {
              await callBackend("deactivateProtection", { configPath: srv.configPath, serverName: srv.name, confirm: true });
              closeModal();
              toast(`Restored ${srv.name} to original configuration.`);
              void renderView();
            } catch (e) {
              toast(e instanceof Error ? e.message : String(e), "err");
            }
          });
        }
      } catch (e) {
        toast(e instanceof Error ? e.message : String(e), "err");
      }
    });
  });
}

function openAddServerModal(): void {
  const modal = openModal(
    "Add MCP Server",
    `
      <div class="grid-2">
        <div class="field"><label for="as-name">Display Name</label><input id="as-name" class="input" placeholder="filesystem"></div>
        <div class="field"><label for="as-agent">Agent</label><input id="as-agent" class="input" value="custom"></div>
        <div class="field"><label for="as-transport">Transport</label><select id="as-transport" class="select"><option value="stdio">stdio (supported)</option><option value="streamable-http">streamable-http (unsupported)</option><option value="sse">sse (unsupported)</option></select></div>
        <div class="field"><label for="as-preset">Initial Preset</label><select id="as-preset" class="select">${PRESETS.map((p) => `<option value="${p}">${p}</option>`).join("")}</select></div>
      </div>
      <div class="field"><label for="as-cmd">Command (for stdio)</label><input id="as-cmd" class="input" placeholder="npx or /abs/path/to/binary"></div>
      <div class="field"><label for="as-args">Arguments (one per line)</label><textarea id="as-args" class="textarea mono" placeholder="-y\n@modelcontextprotocol/server-filesystem@2.6.0\n/path/to/workspace"></textarea></div>
      <div class="field"><label for="as-url">Endpoint URL (for remote transports)</label><input id="as-url" class="input" placeholder="https://mcp.example.com/v1"></div>
      <div class="field"><label for="as-env">Env Variable Names (comma-separated, never values)</label><input id="as-env" class="input" placeholder="PATH, HOME"></div>
      <label><input id="as-probe" type="checkbox"> Attempt live stdio tool discovery</label>
    `,
    `<button class="btn" id="as-cancel" type="button">Cancel</button><button class="btn btn-primary" id="as-save" type="button">Validate & Add</button>`,
  );
  modal.querySelector("#as-cancel")?.addEventListener("click", closeModal);
  modal.querySelector("#as-save")?.addEventListener("click", async () => {
    try {
      const transport = (modal.querySelector("#as-transport") as HTMLSelectElement).value;
      const argsRaw = (modal.querySelector("#as-args") as HTMLTextAreaElement).value;
      const envRaw = (modal.querySelector("#as-env") as HTMLInputElement).value;
      const res = await callBackend<{ server: ServerData; probeError?: string }>("addMcpServer", {
        displayName: (modal.querySelector("#as-name") as HTMLInputElement).value.trim(),
        agentId: (modal.querySelector("#as-agent") as HTMLInputElement).value.trim() || "custom",
        transport,
        command: transport === "stdio" ? (modal.querySelector("#as-cmd") as HTMLInputElement).value.trim() : undefined,
        args: transport === "stdio" ? argsRaw.split("\n").map((s) => s.trim()).filter(Boolean) : [],
        endpoint: transport !== "stdio" ? (modal.querySelector("#as-url") as HTMLInputElement).value.trim() : undefined,
        envKeys: envRaw.split(",").map((s) => s.trim()).filter(Boolean),
        initialPreset: (modal.querySelector("#as-preset") as HTMLSelectElement).value,
        probeLive: (modal.querySelector("#as-probe") as HTMLInputElement).checked,
      });
      closeModal();
      toast(`Added ${res.server.name}${res.probeError ? ` (probe warning: ${res.probeError})` : ""}`);
      void renderView();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  });
}

function openImportModal(): void {
  const modal = openModal(
    "Import MCP Configuration (JSON or YAML)",
    `
      <div class="field"><label for="imp-fmt">Format</label><select id="imp-fmt" class="select"><option value="auto">Auto-detect</option><option value="json">JSON</option><option value="yaml">YAML (Pincullis manifest)</option></select></div>
      <div class="field"><label for="imp-raw">Configuration Content</label><textarea id="imp-raw" class="textarea mono" placeholder='{"mcpServers": {...}}'></textarea></div>
      <div id="imp-preview"></div>
    `,
    `<button class="btn" id="imp-cancel" type="button">Cancel</button><button class="btn" id="imp-prev-btn" type="button">Preview</button><button class="btn btn-primary" id="imp-apply" type="button">Import</button>`,
  );
  modal.querySelector("#imp-cancel")?.addEventListener("click", closeModal);
  const runImport = async (dryRun: boolean) => {
    try {
      const content = (modal.querySelector("#imp-raw") as HTMLTextAreaElement).value;
      const format = (modal.querySelector("#imp-fmt") as HTMLSelectElement).value;
      const res = await callBackend<{ servers: Array<{ name: string; category: string; transport: string; duplicate: boolean; errors: string[] }>; errors: string[] }>("importMcpConfiguration", { content, format, dryRun });
      modal.querySelector("#imp-preview")!.innerHTML = `<pre class="code-block">${esc(JSON.stringify(res, null, 2))}</pre>`;
      if (!dryRun && res.errors.length === 0) {
        toast(`Imported ${res.servers.length} server(s).`);
        closeModal();
        void renderView();
      }
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  };
  modal.querySelector("#imp-prev-btn")?.addEventListener("click", () => void runImport(true));
  modal.querySelector("#imp-apply")?.addEventListener("click", () => void runImport(false));
}

async function renderPolicies(body: HTMLElement): Promise<void> {
  setHeader("policies", `<button class="btn btn-primary" id="pol-generate" type="button">Generate Preset</button>`);
  cachedServers = await callBackend<ServerData[]>("listMcpServers");
  if (!policyState.serverId && cachedServers[0]) {
    policyState.serverId = cachedServers[0].id;
    policyState.manifestPath = cachedServers[0].manifestPath ?? "";
  }
  const selected = cachedServers.find((s) => s.id === policyState.serverId);
  const history = policyState.manifestPath
    ? await callBackend<PolicyHistoryItem[]>("getPolicyHistory", { manifestPath: policyState.manifestPath })
    : [];

  body.innerHTML = `
    <div class="card">
      <div class="grid-2">
        <div class="field">
          <label for="pol-server">Target MCP Server</label>
          <select id="pol-server" class="select">
            ${cachedServers.map((s) => `<option value="${esc(s.id)}" ${s.id === policyState.serverId ? "selected" : ""}>${esc(s.name)} (${esc(s.category)} / ${esc(s.transport)})</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="pol-preset">Security Preset</label>
          <select id="pol-preset" class="select">
            ${PRESETS.map((p) => `<option value="${p}" ${p === policyState.preset ? "selected" : ""}>${esc(p)}</option>`).join("")}
          </select>
        </div>
        <div class="field"><label for="pol-ws">Allowed Workspace Paths (one per line)</label><textarea id="pol-ws" class="textarea mono" placeholder="/path/to/workspace"></textarea></div>
        <div class="field"><label for="pol-hosts">Allowed Hosts (one per line)</label><textarea id="pol-hosts" class="textarea mono" placeholder="api.example.com"></textarea></div>
      </div>
      <div class="notice notice-warn">
        <strong>Interactive Approvals Notice:</strong> Interactive call-holding approvals are NOT enforced by the current stdio gateway. Use explicit allow/deny tool rules and presets below.
      </div>
      <div class="field"><label for="pol-manifest">Manifest Save Path</label><input id="pol-manifest" class="input mono" value="${esc(policyState.manifestPath)}" placeholder="/abs/path/to/pincullis.yaml"></div>
      <div class="field"><label for="pol-yaml">Generated / Edited Manifest YAML</label><textarea id="pol-yaml" class="textarea mono" style="min-height:220px">${esc(policyState.yaml)}</textarea></div>
      <div class="row-actions">
        <button class="btn" id="pol-validate" type="button">Validate Policy</button>
        <button class="btn btn-primary" id="pol-save" type="button">Save Manifest</button>
      </div>
      <div id="pol-validation"></div>
    </div>
    ${
      selected && policyState.generated
        ? `<div class="card"><h3 class="card-title">Category Guidance & Limitations (${esc(selected.category)})</h3>
           <div class="stat-foot">${policyState.generated.visual.categoryLimitations.map((l) => `• ${esc(l)}`).join("<br>")}</div></div>`
        : ""
    }
    <div class="card">
      <h3 class="card-title">Policy History & Rollback</h3>
      ${
        history.length === 0
          ? `<div class="stat-foot">No saved policy snapshots for this manifest path yet.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Snapshot</th><th>Time</th><th>Preset</th><th>Reason</th><th>Action</th></tr></thead><tbody>
             ${history.map((h) => `<tr><td><code>${esc(h.snapshotId)}</code></td><td>${esc(h.createdAt)}</td><td>${esc(h.preset ?? "—")}</td><td>${esc(h.reason)}</td><td><button class="btn btn-sm" data-rollback="${esc(h.snapshotId)}" type="button">Rollback</button></td></tr>`).join("")}
             </tbody></table></div>`
      }
    </div>
  `;

  document.getElementById("pol-server")?.addEventListener("change", (e) => {
    policyState.serverId = (e.target as HTMLSelectElement).value;
    const s = cachedServers.find((x) => x.id === policyState.serverId);
    policyState.manifestPath = s?.manifestPath ?? "";
    void renderView();
  });
  document.getElementById("pol-preset")?.addEventListener("change", (e) => {
    policyState.preset = (e.target as HTMLSelectElement).value;
  });
  document.getElementById("pol-generate")?.addEventListener("click", async () => {
    const srv = cachedServers.find((x) => x.id === policyState.serverId);
    if (!srv) return toast("Select an MCP server first.", "err");
    try {
      const ws = (document.getElementById("pol-ws") as HTMLTextAreaElement).value.split("\n").map((s) => s.trim()).filter(Boolean);
      const hosts = (document.getElementById("pol-hosts") as HTMLTextAreaElement).value.split("\n").map((s) => s.trim()).filter(Boolean);
      const gen = await callBackend<GeneratedPolicy>("generatePolicy", {
        serverName: srv.name,
        command: srv.upstreamCommand ?? srv.command ?? "npx",
        args: srv.upstreamArgs ?? srv.args ?? [],
        envAllow: srv.envKeys,
        category: srv.category,
        preset: policyState.preset,
        workspacePaths: ws,
        allowHosts: hosts,
        tools: srv.tools,
      });
      policyState.generated = gen;
      policyState.yaml = gen.yaml;
      toast(`Generated ${policyState.preset} policy.`);
      void renderView();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  });
  document.getElementById("pol-validate")?.addEventListener("click", async () => {
    const yaml = (document.getElementById("pol-yaml") as HTMLTextAreaElement).value;
    policyState.yaml = yaml;
    const res = await callBackend<GeneratedPolicy["validation"]>("validatePolicy", { yaml });
    document.getElementById("pol-validation")!.innerHTML = `
      <div class="notice ${res.valid ? "notice-ok" : "notice-danger"}">
        <strong>${res.valid ? "Schema Valid" : "Invalid Manifest"}</strong>
        ${res.schemaErrors.map((err) => `<div>• ${esc(err)}</div>`).join("")}
        ${res.conflicts.map((c) => `<div>• [${esc(c.severity)}] ${esc(c.rule)}: ${esc(c.message)}</div>`).join("")}
      </div>
    `;
  });
  document.getElementById("pol-save")?.addEventListener("click", async () => {
    try {
      const manifestPath = (document.getElementById("pol-manifest") as HTMLInputElement).value.trim();
      const yaml = (document.getElementById("pol-yaml") as HTMLTextAreaElement).value;
      policyState.manifestPath = manifestPath;
      policyState.yaml = yaml;
      await callBackend("savePolicy", { manifestPath, yaml, preset: policyState.preset, reason: "Visual Policy Editor save" });
      toast("Policy saved with snapshot backup.");
      void renderView();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  });
  body.querySelectorAll("[data-rollback]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await callBackend("rollbackPolicy", {
          manifestPath: policyState.manifestPath,
          snapshotId: btn.getAttribute("data-rollback"),
        });
        toast("Policy rolled back.");
        void renderView();
      } catch (e) {
        toast(e instanceof Error ? e.message : String(e), "err");
      }
    });
  });
}

async function renderGateway(body: HTMLElement): Promise<void> {
  const gw = await callBackend<GatewayData>("getGatewayStatus");
  setHeader(
    "gateway",
    `<button class="btn" id="gw-toggle" type="button">${gw.monitorActive ? "Stop Health Monitor" : "Start Health Monitor"}</button>
     <button class="btn btn-primary" id="gw-refresh" type="button">Refresh Status</button>`,
  );
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Status</span><div class="stat-value">${gw.healthy ? "Healthy" : "Degraded"}</div><div class="stat-foot">${gw.monitorActive ? "Monitoring active" : "Monitor stopped"}</div></div>
      <div class="card"><span class="stat-label">Runtime</span><div class="stat-value">Node ${esc(gw.nodeVersion)}</div><div class="stat-foot">${esc(gw.platform)} / ${esc(gw.arch)}</div></div>
      <div class="card"><span class="stat-label">OS Sandbox</span><div class="stat-value">${gw.osSandboxAvailable ? "Available" : "Unavailable"}</div><div class="stat-foot">${esc(gw.osSandboxBackend)}</div></div>
      <div class="card"><span class="stat-label">Process Observer</span><div class="stat-value">${gw.processObserverAvailable ? "Active" : "Unavailable"}</div><div class="stat-foot">${esc(gw.processObserverId)}</div></div>
    </div>
    ${gw.warnings.length ? `<div class="notice notice-warn">${gw.warnings.map((w) => `• ${esc(w)}`).join("<br>")}</div>` : ""}
    <div class="card">
      <h3 class="card-title">Supervised Gateway Processes</h3>
      ${
        gw.processes.length === 0
          ? `<div class="stat-foot">No gateway processes registered yet.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Server</th><th>PID</th><th>Status</th><th>Restarts</th><th>Details</th></tr></thead><tbody>
             ${gw.processes.map((p) => `<tr><td><code>${esc(p.id)}</code></td><td>${esc(p.serverName)}</td><td>${p.pid ?? "—"}</td><td>${statusBadge(p.status)}</td><td>${p.restartCount}</td><td>${esc(p.error ?? "OK")}</td></tr>`).join("")}
             </tbody></table></div>`
      }
    </div>
  `;
  document.getElementById("gw-refresh")?.addEventListener("click", () => void renderView());
  document.getElementById("gw-toggle")?.addEventListener("click", async () => {
    await callBackend(gw.monitorActive ? "stopGatewayMonitor" : "startGatewayMonitor");
    void renderView();
  });
}

async function renderEvents(body: HTMLElement): Promise<void> {
  setHeader("events", `<button class="btn" id="ev-refresh" type="button">Refresh Events</button>`);
  const page = await callBackend<EventPage>("getSecurityEvents", {
    search: eventFilter.search || undefined,
    severity: eventFilter.severity || undefined,
    agent: eventFilter.agent || undefined,
    server: eventFilter.server || undefined,
    limit: eventFilter.limit,
    offset: eventFilter.offset,
  });

  body.innerHTML = `
    <div class="toolbar">
      <input id="ev-search" class="input" style="max-width:240px" placeholder="Search events..." value="${esc(eventFilter.search)}">
      <select id="ev-sev" class="select" style="max-width:150px">
        <option value="">All severities</option>
        ${["info", "low", "medium", "high", "critical"].map((s) => `<option value="${s}" ${s === eventFilter.severity ? "selected" : ""}>${s}</option>`).join("")}
      </select>
      <input id="ev-server" class="input" style="max-width:180px" placeholder="Server filter" value="${esc(eventFilter.server)}">
      <button class="btn btn-primary" id="ev-apply" type="button">Apply</button>
    </div>
    ${
      page.events.length === 0
        ? `<div class="empty-state">No security events match your current filters. Sources checked: ${page.sourcesChecked.length}.</div>`
        : `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Severity</th><th>Decision</th><th>Server</th><th>Tool</th><th>Rule</th><th>Reason</th></tr></thead><tbody>
           ${page.events.map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${statusBadge(e.severity)}</td><td>${statusBadge(e.decision)}</td><td>${esc(e.server)}</td><td>${esc(e.tool ?? "—")}</td><td><code>${esc(e.rule)}</code></td><td>${esc(e.reason)}</td></tr>`).join("")}
           </tbody></table></div>`
    }
    <div class="toolbar">
      <span class="stat-foot">Showing ${page.events.length} of ${page.total} events (offset ${page.offset})</span>
      <button class="btn btn-sm" id="ev-prev" ${eventFilter.offset === 0 ? "disabled" : ""} type="button">Previous</button>
      <button class="btn btn-sm" id="ev-next" ${eventFilter.offset + eventFilter.limit >= page.total ? "disabled" : ""} type="button">Next</button>
    </div>
  `;
  document.getElementById("ev-refresh")?.addEventListener("click", () => void renderView());
  document.getElementById("ev-apply")?.addEventListener("click", () => {
    eventFilter.search = (document.getElementById("ev-search") as HTMLInputElement).value.trim();
    eventFilter.severity = (document.getElementById("ev-sev") as HTMLSelectElement).value;
    eventFilter.server = (document.getElementById("ev-server") as HTMLInputElement).value.trim();
    eventFilter.offset = 0;
    void renderView();
  });
  document.getElementById("ev-prev")?.addEventListener("click", () => {
    eventFilter.offset = Math.max(0, eventFilter.offset - eventFilter.limit);
    void renderView();
  });
  document.getElementById("ev-next")?.addEventListener("click", () => {
    eventFilter.offset += eventFilter.limit;
    void renderView();
  });
}

async function renderAudit(body: HTMLElement): Promise<void> {
  setHeader("audit", `<button class="btn btn-primary" id="aud-export" type="button">Export Evidence</button>`);
  const audit = await callBackend<AuditData>("getAuditStatus");
  body.innerHTML = `
    <div class="grid-4">
      <div class="card"><span class="stat-label">Audit Health</span><div class="stat-value">${audit.healthy ? "Healthy" : "Failed"}</div><div class="stat-foot">Checked ${esc(audit.checkedAt)}</div></div>
      <div class="card"><span class="stat-label">Chains Checked</span><div class="stat-value">${audit.checks.length}</div></div>
      <div class="card"><span class="stat-label">Policy Snapshots</span><div class="stat-value">${audit.policyHistoryCount}</div></div>
      <div class="card"><span class="stat-label">Config Backups</span><div class="stat-value">${audit.backupCount}</div></div>
    </div>
    ${audit.warnings.length ? `<div class="notice notice-warn">${audit.warnings.map((w) => `• ${esc(w)}`).join("<br>")}</div>` : ""}
    <div class="card">
      <h3 class="card-title">Integrity Verification Results</h3>
      ${
        audit.checks.length === 0
          ? `<div class="stat-foot">No hash-chained audit logs discovered yet.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Source</th><th>Path</th><th>Status</th><th>Records</th><th>Notes</th></tr></thead><tbody>
             ${audit.checks.map((c) => `<tr><td>${esc(c.source)}</td><td><code>${esc(c.path)}</code></td><td>${statusBadge(c.ok ? "OK" : "FAIL")}</td><td>${c.records ?? "—"}</td><td>${esc(c.problem ?? "Chain intact")}</td></tr>`).join("")}
             </tbody></table></div>`
      }
    </div>
  `;
  document.getElementById("aud-export")?.addEventListener("click", () => {
    const modal = openModal(
      "Export Sanitized Evidence Bundle",
      `
        <div class="field"><label for="ex-path">Output Path</label><input id="ex-path" class="input mono" placeholder="/abs/path/pincullis-evidence.json"></div>
        <div class="field"><label for="ex-fmt">Format</label><select id="ex-fmt" class="select"><option value="json">JSON</option><option value="markdown">Markdown</option></select></div>
      `,
      `<button class="btn" id="ex-cancel" type="button">Cancel</button><button class="btn btn-primary" id="ex-go" type="button">Export</button>`,
    );
    modal.querySelector("#ex-cancel")?.addEventListener("click", closeModal);
    modal.querySelector("#ex-go")?.addEventListener("click", async () => {
      try {
        const res = await callBackend<{ outputPath: string; bytesWritten: number }>("exportEvidence", {
          outputPath: (modal.querySelector("#ex-path") as HTMLInputElement).value.trim(),
          format: (modal.querySelector("#ex-fmt") as HTMLSelectElement).value,
          runSuite: false,
        });
        closeModal();
        toast(`Exported evidence (${res.bytesWritten} bytes) to ${res.outputPath}`);
      } catch (e) {
        toast(e instanceof Error ? e.message : String(e), "err");
      }
    });
  });
}

async function renderSettings(body: HTMLElement): Promise<void> {
  setHeader("settings", "");
  const settings = await callBackend<SettingsData>("getSettings");
  const info = await callBackend<{ version: string; apiVersion: string; stateDir: string; codeSigningConfigured: boolean; limitations: string[] }>("getApplicationInfo");
  const upd = await callBackend<{ currentVersion: string; updateAvailable: boolean; verified: boolean; codeSigningConfigured: boolean; reason: string }>("checkForUpdates", {});

  body.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <h3 class="card-title">Preferences</h3>
        <div class="field"><label for="set-theme">Theme</label><select id="set-theme" class="select"><option value="dark" ${settings.theme === "dark" ? "selected" : ""}>Dark</option><option value="light" ${settings.theme === "light" ? "selected" : ""}>Light</option><option value="system" ${settings.theme === "system" ? "selected" : ""}>System</option></select></div>
        <div class="field"><label for="set-preset">Default Policy Preset</label><select id="set-preset" class="select">${PRESETS.map((p) => `<option value="${p}" ${settings.defaultPolicyPreset === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
        <label><input id="set-tray" type="checkbox" ${settings.minimizeToTray ? "checked" : ""}> Minimize to tray / menu bar</label>
        <button class="btn btn-primary" id="set-save" type="button">Save Settings</button>
      </div>
      <div class="card">
        <h3 class="card-title">Application & Update Verification</h3>
        <div class="stat-foot">Version: ${esc(info.version)} (API ${esc(info.apiVersion)})</div>
        <div class="stat-foot">State dir: <code>${esc(info.stateDir)}</code></div>
        <div class="stat-foot">Code signing configured: ${info.codeSigningConfigured ? "Yes" : "No (unsigned local build)"}</div>
        <div class="notice">${esc(upd.reason)}</div>
      </div>
    </div>
    <div class="card">
      <h3 class="card-title">Documented Product Limitations</h3>
      <div class="stat-foot">${info.limitations.map((l) => `• ${esc(l)}`).join("<br>")}</div>
    </div>
  `;
  document.getElementById("set-save")?.addEventListener("click", async () => {
    const theme = (document.getElementById("set-theme") as HTMLSelectElement).value as SettingsData["theme"];
    const defaultPolicyPreset = (document.getElementById("set-preset") as HTMLSelectElement).value;
    const minimizeToTray = (document.getElementById("set-tray") as HTMLInputElement).checked;
    await callBackend("updateSettings", { theme, defaultPolicyPreset, minimizeToTray });
    if (theme === "dark" || theme === "light") setTheme(theme);
    toast("Settings saved.");
  });
}

async function openFirstRunWizard(startStep = 0): Promise<void> {
  wizardStep = startStep;
  let sysCheck: SystemCheckData | undefined;
  let agents: AgentData[] = [];
  let servers: ServerData[] = [];

  const draw = async () => {
    let content = "";
    if (wizardStep === 0) {
      content = `<p>Welcome to <strong>Pincullis Desktop</strong> — your local, fail-closed MCP security control center.</p>
                 <p class="stat-foot">This 9-step setup wizard checks your system, discovers installed IDEs and MCP servers, lets you pick a policy preset, previews configuration changes, and verifies live protection. Nothing is modified without your explicit confirmation.</p>`;
    } else if (wizardStep === 1) {
      sysCheck = await callBackend<SystemCheckData>("getSystemCheck");
      content = `<div class="table-wrap"><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>
        ${sysCheck.checks.map((c) => `<tr><td>${esc(c.label)}</td><td>${statusBadge(c.status)}</td><td>${esc(c.detail)}</td></tr>`).join("")}
      </tbody></table></div>`;
    } else if (wizardStep === 2) {
      const disc = await callBackend<{ agents: AgentData[]; servers: ServerData[] }>("discoverAgents", {});
      agents = disc.agents;
      servers = disc.servers;
      content = `<p>Discovered environments:</p><div class="table-wrap"><table><thead><tr><th>Environment</th><th>Detected</th><th>Servers</th></tr></thead><tbody>
        ${agents.map((a) => `<tr><td>${esc(a.displayName)}</td><td>${a.installed ? statusBadge("OK") : statusBadge("UNKNOWN")}</td><td>${a.serverCount}</td></tr>`).join("")}
      </tbody></table></div>`;
    } else if (wizardStep === 3) {
      content = servers.length === 0
        ? `<div class="empty-state">No existing MCP servers discovered yet. You can skip ahead and add servers manually from the dashboard.</div>`
        : `<div class="table-wrap"><table><thead><tr><th>Server</th><th>Category</th><th>Transport</th><th>Status</th></tr></thead><tbody>
           ${servers.map((s) => `<tr><td>${esc(s.name)}</td><td>${esc(s.category)}</td><td>${esc(s.transport)}</td><td>${statusBadge(s.protectionStatus)}</td></tr>`).join("")}
           </tbody></table></div>`;
    } else if (wizardStep === 4) {
      content = `<div class="field"><label for="wiz-preset">Choose Default Security Preset</label>
        <select id="wiz-preset" class="select">
          <option value="strict">Strict (read-only tools, OS sandbox required, strict deny)</option>
          <option value="balanced">Balanced (read + write tools, destructive denied, auto sandbox)</option>
          <option value="development">Development (relaxed for local dev, destructive denied)</option>
          <option value="read-only">Read-only (read tools only, SQL write patterns blocked)</option>
        </select></div>`;
    } else if (wizardStep === 5) {
      const eligible = servers.filter((s) => s.transportSupportedForProtection && !s.behindPincullis && s.configPath);
      content = eligible.length === 0
        ? `<div class="notice">No unprotected stdio servers need migration right now. Remote HTTP/SSE servers remain UNSUPPORTED / UNPROTECTED.</div>`
        : `<div class="notice notice-warn">${eligible.length} unprotected stdio server(s) ready for backup + gateway activation from the MCP Servers view.</div>`;
    } else if (wizardStep === 6) {
      content = `<div class="notice">Pincullis never alters IDE configurations silently. Use the <strong>Protect</strong> button in <strong>MCP Servers</strong> to review the exact diff and activate each server with automatic backup.</div>`;
    } else if (wizardStep === 7) {
      const ver = await callBackend<Array<{ serverName: string; status: string; reason: string }>>("verifyProtection", { live: false });
      content = ver.length === 0
        ? `<div class="stat-foot">No configured servers to verify yet.</div>`
        : `<div class="table-wrap"><table><thead><tr><th>Server</th><th>Status</th><th>Reason</th></tr></thead><tbody>
           ${ver.map((v) => `<tr><td>${esc(v.serverName)}</td><td>${statusBadge(v.status)}</td><td>${esc(v.reason)}</td></tr>`).join("")}
           </tbody></table></div>`;
    } else {
      content = `<div class="notice notice-ok"><strong>Setup Complete!</strong> You can revisit this wizard anytime from the sidebar.</div>`;
    }

    const pills = WIZARD_STEPS.map(
      (label, i) => `<span class="step-pill ${i === wizardStep ? "current" : i < wizardStep ? "done" : ""}">${i + 1}. ${esc(label)}</span>`,
    ).join("");

    const modal = openModal(
      `First-Run Setup (${wizardStep + 1}/9): ${WIZARD_STEPS[wizardStep]}`,
      `<div class="stepper">${pills}</div><div style="margin-top:12px">${content}</div>`,
      `<button class="btn" id="wiz-skip" type="button">Close</button>
       <button class="btn" id="wiz-back" ${wizardStep === 0 ? "disabled" : ""} type="button">Back</button>
       <button class="btn btn-primary" id="wiz-next" type="button">${wizardStep === 8 ? "Go to Dashboard" : "Next"}</button>`,
    );

    modal.querySelector("#wiz-skip")?.addEventListener("click", closeModal);
    modal.querySelector("#wiz-back")?.addEventListener("click", () => {
      wizardStep = Math.max(0, wizardStep - 1);
      void draw();
    });
    modal.querySelector("#wiz-next")?.addEventListener("click", async () => {
      if (wizardStep === 4) {
        const p = (modal.querySelector("#wiz-preset") as HTMLSelectElement | null)?.value;
        if (p) await callBackend("updateSettings", { defaultPolicyPreset: p });
      }
      if (wizardStep >= 8) {
        await callBackend("updateSettings", { firstRunCompleted: true, firstRunStep: 9 });
        closeModal();
        currentView = "overview";
        void renderView();
        return;
      }
      wizardStep++;
      await callBackend("updateSettings", { firstRunStep: wizardStep });
      void draw();
    });
  };
  await draw();
}

async function renderView(): Promise<void> {
  renderNav();
  const body = document.getElementById("view-body")!;
  body.innerHTML = `<div class="empty-state">Loading...</div>`;
  try {
    if (currentView === "overview") await renderOverview(body);
    else if (currentView === "environments") await renderEnvironments(body);
    else if (currentView === "servers") await renderServers(body);
    else if (currentView === "policies") await renderPolicies(body);
    else if (currentView === "gateway") await renderGateway(body);
    else if (currentView === "events") await renderEvents(body);
    else if (currentView === "audit") await renderAudit(body);
    else if (currentView === "settings") await renderSettings(body);
  } catch (e) {
    body.innerHTML = `<div class="notice notice-danger">${esc(e instanceof Error ? e.message : String(e))}</div>`;
  }
}

async function init(): Promise<void> {
  try {
    const settings = await callBackend<SettingsData>("getSettings");
    if (settings.theme === "light" || settings.theme === "dark") setTheme(settings.theme);
    else if (window.matchMedia?.("(prefers-color-scheme: light)").matches) setTheme("light");
  } catch {
    setTheme("dark");
  }

  document.getElementById("wizard-launch-btn")?.addEventListener("click", () => void openFirstRunWizard(0));
  document.getElementById("theme-toggle-btn")?.addEventListener("click", async () => {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    setTheme(cur);
    try {
      await callBackend("updateSettings", { theme: cur });
    } catch {
      // ignore if persistence unavailable
    }
  });

  await renderView();
}

void init();
