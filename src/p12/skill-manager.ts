import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { PINCULLIS_VERSION } from "../protect.js";
import type { PincullisDesktopBackend } from "./backend.js";
import { DesktopBackendError } from "./types.js";
import { compareSemver } from "./updates.js";

export interface SkillHostSpec {
  id: string;
  displayName: string;
  skillSubpath: string;
  platforms: NodeJS.Platform[];
}

export interface SkillManifestFile {
  name: string;
  displayName: string;
  version: string;
  minEngineVersion: string;
  minDesktopVersion: string;
  protocolVersion: string;
  command: string;
  description: string;
  authorizationModel: string;
  supportedHosts: SkillHostSpec[];
  capabilities: string[];
  requiresConfirmationFor: string[];
}

export interface SkillHostInstallStatus {
  hostId: string;
  displayName: string;
  targetPath: string;
  installed: boolean;
  version?: string;
  compatible: boolean;
  sha256Match: boolean;
  reason: string;
}

export interface VersionCompatibilityReport {
  engineVersion: string;
  desktopVersion: string;
  skillVersion?: string;
  minEngineVersion?: string;
  compatible: boolean;
  warnings: string[];
  checkedAt: string;
}

export interface SkillStatusReport {
  command: string;
  packageVersion: string;
  sourceAvailable: boolean;
  sourcePath: string;
  authorizationModel: "shared-gateway-only";
  installedCount: number;
  hosts: SkillHostInstallStatus[];
  compatibility: VersionCompatibilityReport;
  limitations: string[];
}

export interface SkillCommandResult {
  command: string;
  intent: string;
  ok: boolean;
  requiresConfirmation: boolean;
  summary: string;
  data?: unknown;
  warnings: string[];
  executedVia: "shared-pincullis-backend";
}

function parseSemver(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function checkVersionCompatibility(input: {
  engineVersion?: string;
  desktopVersion?: string;
  skillVersion?: string;
  minEngineVersion?: string;
}): VersionCompatibilityReport {
  const engineVersion = input.engineVersion ?? PINCULLIS_VERSION;
  const desktopVersion = input.desktopVersion ?? PINCULLIS_VERSION;
  const warnings: string[] = [];
  let compatible = true;

  if (input.minEngineVersion) {
    const cmp = compareSemver(engineVersion, input.minEngineVersion);
    if (cmp !== undefined && cmp < 0) {
      compatible = false;
      warnings.push(
        `Installed engine (${engineVersion}) is older than skill requirement (${input.minEngineVersion}). Upgrade Pincullis before running mutating commands.`,
      );
    }
  }
  const eMaj = parseSemver(engineVersion)?.[0];
  const dMaj = parseSemver(desktopVersion)?.[0];
  if (eMaj !== undefined && dMaj !== undefined && eMaj !== dMaj) {
    compatible = false;
    warnings.push(`Major version mismatch between engine (${engineVersion}) and desktop (${desktopVersion}).`);
  }
  if (input.skillVersion) {
    const sMaj = parseSemver(input.skillVersion)?.[0];
    if (eMaj !== undefined && sMaj !== undefined && eMaj !== sMaj) {
      compatible = false;
      warnings.push(`Major version mismatch between engine (${engineVersion}) and skill (${input.skillVersion}).`);
    }
  }
  return {
    engineVersion,
    desktopVersion,
    skillVersion: input.skillVersion,
    minEngineVersion: input.minEngineVersion,
    compatible,
    warnings,
    checkedAt: new Date().toISOString(),
  };
}

const DEFAULT_HOSTS: SkillHostSpec[] = [
  { id: "antigravity", displayName: "Google Antigravity", skillSubpath: ".gemini/config/skills/pincullis", platforms: ["darwin", "win32", "linux"] },
  { id: "cursor", displayName: "Cursor", skillSubpath: ".cursor/skills/pincullis", platforms: ["darwin", "win32", "linux"] },
  { id: "claude-desktop", displayName: "Claude Desktop / Claude Code", skillSubpath: ".claude/skills/pincullis", platforms: ["darwin", "win32", "linux"] },
  { id: "vscode", displayName: "Visual Studio Code", skillSubpath: ".vscode/skills/pincullis", platforms: ["darwin", "win32", "linux"] },
];

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

function resolveSkillSourceDir(explicit?: string): string {
  if (explicit && existsSync(join(explicit, "manifest.json"))) return resolve(explicit);
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "..", "..", "skill", "pincullis"),
    resolve(here, "..", "..", "..", "skill", "pincullis"),
    resolve(process.cwd(), "skill", "pincullis"),
  ];
  for (const c of candidates) {
    if (existsSync(join(c, "manifest.json"))) return c;
  }
  return candidates[0];
}

export class PincullisSkillManager {
  private readonly home: string;
  private readonly sourceDir: string;

  constructor(options: { home?: string; sourceDir?: string } = {}) {
    this.home = options.home ?? homedir();
    this.sourceDir = resolveSkillSourceDir(options.sourceDir);
  }

  private loadSourceManifest(): { manifest: SkillManifestFile; skillMd: string; available: boolean } {
    const mPath = join(this.sourceDir, "manifest.json");
    const mdPath = join(this.sourceDir, "SKILL.md");
    if (!existsSync(mPath) || !existsSync(mdPath)) {
      return {
        available: false,
        skillMd: "",
        manifest: {
          name: "pincullis",
          displayName: "Pincullis Security Skill",
          version: PINCULLIS_VERSION,
          minEngineVersion: PINCULLIS_VERSION,
          minDesktopVersion: PINCULLIS_VERSION,
          protocolVersion: "1.0.0",
          command: "/pincullis",
          description: "Conversational interface for Pincullis MCP Security Gateway.",
          authorizationModel: "shared-gateway-only",
          supportedHosts: DEFAULT_HOSTS,
          capabilities: ["status", "discover-ides", "list-servers", "inspect-server", "verify-protection", "diagnostics"],
          requiresConfirmationFor: ["activate-protection", "approve-tool-definition", "save-policy", "emergency-shutdown"],
        },
      };
    }
    const manifest = JSON.parse(readFileSync(mPath, "utf8")) as SkillManifestFile;
    const skillMd = readFileSync(mdPath, "utf8");
    return { manifest, skillMd, available: true };
  }

  getStatus(): SkillStatusReport {
    const src = this.loadSourceManifest();
    const expectedHash = src.available ? sha256(src.skillMd) : undefined;
    const hosts: SkillHostInstallStatus[] = src.manifest.supportedHosts.map((h) => {
      const targetPath = join(this.home, h.skillSubpath);
      const mdPath = join(targetPath, "SKILL.md");
      const mPath = join(targetPath, "manifest.json");
      if (!existsSync(mdPath) || !existsSync(mPath)) {
        return {
          hostId: h.id,
          displayName: h.displayName,
          targetPath,
          installed: false,
          compatible: true,
          sha256Match: false,
          reason: "Not installed in this host directory",
        };
      }
      try {
        const installedManifest = JSON.parse(readFileSync(mPath, "utf8")) as {
          version?: string;
          minEngineVersion?: string;
          skillSha256?: string;
        };
        const installedMd = readFileSync(mdPath, "utf8");
        const compat = checkVersionCompatibility({
          skillVersion: installedManifest.version,
          minEngineVersion: installedManifest.minEngineVersion,
        });
        const actualHash = sha256(installedMd);
        const sha256Match = expectedHash ? actualHash === expectedHash : installedManifest.skillSha256 === actualHash;
        return {
          hostId: h.id,
          displayName: h.displayName,
          targetPath,
          installed: true,
          version: installedManifest.version,
          compatible: compat.compatible,
          sha256Match,
          reason: !compat.compatible
            ? compat.warnings[0] ?? "Incompatible version"
            : sha256Match
              ? "Installed and matches bundled skill SHA-256"
              : "Installed (modified or older skill content)",
        };
      } catch (err) {
        return {
          hostId: h.id,
          displayName: h.displayName,
          targetPath,
          installed: true,
          compatible: false,
          sha256Match: false,
          reason: `Corrupted skill installation: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    });

    const installedVersion = hosts.find((h) => h.installed && h.version)?.version;
    return {
      command: src.manifest.command,
      packageVersion: src.manifest.version,
      sourceAvailable: src.available,
      sourcePath: this.sourceDir,
      authorizationModel: "shared-gateway-only",
      installedCount: hosts.filter((h) => h.installed).length,
      hosts,
      compatibility: checkVersionCompatibility({
        skillVersion: installedVersion ?? src.manifest.version,
        minEngineVersion: src.manifest.minEngineVersion,
      }),
      limitations: [
        "The /pincullis skill is a conversational interface only and never authorizes tool execution independently.",
        "Mutating commands (protect, approve, policy save, emergency shutdown) always require explicit confirmation.",
        "Host IDE skill auto-discovery depends on the IDE supporting local SKILL.md directories.",
      ],
    };
  }

  install(hostId: string, confirm: boolean): { results: Array<{ hostId: string; displayName: string; path: string; backupPath?: string; version: string }> } {
    if (!confirm) {
      throw new DesktopBackendError("CONFIRMATION_REQUIRED", "skill.confirm-required", "Explicit confirmation is required to install /pincullis skill files.");
    }
    const src = this.loadSourceManifest();
    if (!src.available) {
      throw new DesktopBackendError("SKILL_SOURCE_MISSING", "skill.source-missing", `Bundled skill files not found at ${this.sourceDir}`);
    }
    const targets =
      hostId === "all"
        ? src.manifest.supportedHosts
        : src.manifest.supportedHosts.filter((h) => h.id === hostId || (hostId === "claude" && h.id === "claude-desktop"));
    if (targets.length === 0) {
      throw new DesktopBackendError("VALIDATION_ERROR", "skill.unknown-host", `Unsupported skill host "${hostId}"`);
    }

    const digest = sha256(src.skillMd);
    const results: Array<{ hostId: string; displayName: string; path: string; backupPath?: string; version: string }> = [];
    for (const h of targets) {
      const targetDir = join(this.home, h.skillSubpath);
      let backupPath: string | undefined;
      if (existsSync(targetDir)) {
        backupPath = `${targetDir}.backup-${Date.now()}`;
        cpSync(targetDir, backupPath, { recursive: true });
      }
      mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      writeFileSync(join(targetDir, "SKILL.md"), src.skillMd, { mode: 0o600 });
      writeFileSync(
        join(targetDir, "manifest.json"),
        JSON.stringify({ ...src.manifest, installedAt: new Date().toISOString(), skillSha256: digest }, null, 2) + "\n",
        { mode: 0o600 },
      );
      results.push({ hostId: h.id, displayName: h.displayName, path: targetDir, backupPath, version: src.manifest.version });
    }
    return { results };
  }

  remove(hostId: string, confirm: boolean): { results: Array<{ hostId: string; removed: boolean; path: string }> } {
    if (!confirm) {
      throw new DesktopBackendError("CONFIRMATION_REQUIRED", "skill.confirm-required", "Explicit confirmation is required to remove /pincullis skill files.");
    }
    const src = this.loadSourceManifest();
    const targets =
      hostId === "all"
        ? src.manifest.supportedHosts
        : src.manifest.supportedHosts.filter((h) => h.id === hostId || (hostId === "claude" && h.id === "claude-desktop"));
    if (targets.length === 0) {
      throw new DesktopBackendError("VALIDATION_ERROR", "skill.unknown-host", `Unsupported skill host "${hostId}"`);
    }
    const results: Array<{ hostId: string; removed: boolean; path: string }> = [];
    for (const h of targets) {
      const targetDir = join(this.home, h.skillSubpath);
      if (existsSync(targetDir)) {
        rmSync(targetDir, { recursive: true, force: true });
        results.push({ hostId: h.id, removed: true, path: targetDir });
      } else {
        results.push({ hostId: h.id, removed: false, path: targetDir });
      }
    }
    return { results };
  }
}

/**
 * Executes a conversational `/pincullis` command strictly through the shared
 * PincullisDesktopBackend. Mutating actions fail closed without confirmation.
 */
export async function executeSkillIntent(
  backend: PincullisDesktopBackend,
  rawCommand: string,
  options: { confirm?: boolean } = {},
): Promise<SkillCommandResult> {
  const cleaned = rawCommand.trim().replace(/^\/pincullis\s*/i, "").trim();
  const lower = cleaned.toLowerCase();
  const warnings: string[] = [];

  if (!cleaned || lower === "status" || lower === "overview" || lower === "help") {
    const overview = await backend.getOverview();
    const gates = await backend.evaluateProtectionGates();
    return {
      command: rawCommand,
      intent: "status",
      ok: true,
      requiresConfirmation: false,
      summary: `Gate=${gates.globalState} | IDEs=${overview.discoveredIdeCount} | Servers=${overview.mcpServerCount} (Protected=${overview.protectedServers}, Partial=${overview.partiallyProtectedServers}, Unprotected=${overview.unprotectedServers}) | Audit=${overview.auditHealthy ? "healthy" : "attention"}`,
      data: { overview, globalState: gates.globalState, criteriaChecks: gates.criteriaChecks },
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(discover|list).*(ide|agent)|^(ides|agents)$/.test(lower)) {
    const res = await backend.discoverAgents({});
    return {
      command: rawCommand,
      intent: "discover-ides",
      ok: true,
      requiresConfirmation: false,
      summary: `Discovered ${res.agents.length} agent adapter(s), ${res.agents.filter((a) => a.installed).length} installed, ${res.servers.length} MCP server(s).`,
      data: { agents: res.agents },
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/^(servers|mcp|list servers|list mcp)$/.test(lower)) {
    const servers = await backend.listMcpServers();
    return {
      command: rawCommand,
      intent: "list-servers",
      ok: true,
      requiresConfirmation: false,
      summary: `Found ${servers.length} MCP server(s).`,
      data: { servers },
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (lower.startsWith("inspect")) {
    const target = cleaned.slice("inspect".length).trim();
    const servers = await backend.listMcpServers();
    const match = target
      ? servers.find((s) => s.id === target || s.name.toLowerCase() === target.toLowerCase() || s.name.toLowerCase().includes(target.toLowerCase()))
      : servers[0];
    if (!match) {
      return {
        command: rawCommand,
        intent: "inspect-server",
        ok: false,
        requiresConfirmation: false,
        summary: target ? `No MCP server matched "${target}".` : "No MCP servers discovered to inspect.",
        warnings,
        executedVia: "shared-pincullis-backend",
      };
    }
    const inspection = await backend.inspectServerSecurity({ serverId: match.id });
    const pinReport = await backend.compareToolDefinitions({ serverId: match.id });
    return {
      command: rawCommand,
      intent: "inspect-server",
      ok: true,
      requiresConfirmation: false,
      summary: `${match.name}: risk=${inspection.overallRisk} (${inspection.counts.total} finding(s)), tools=${pinReport.summary.total} (modified=${pinReport.summary.modified}, new=${pinReport.summary.new}, approved=${pinReport.summary.approved}).`,
      data: { server: match.name, serverId: match.id, inspection, toolIntegrity: pinReport },
      warnings: inspection.limitations,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/^verify/.test(lower)) {
    const results = await backend.verifyProtection({ live: false });
    const protectedCount = results.filter((r) => r.status === "PROTECTED").length;
    return {
      command: rawCommand,
      intent: "verify-protection",
      ok: true,
      requiresConfirmation: false,
      summary: `Verified ${results.length} integration(s): ${protectedCount} PROTECTED (static/config check; pass live=true for upstream probe).`,
      data: { results },
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(reconcile|sync-baselines|import-baselines)/.test(lower)) {
    const res = await backend.reconcileRegistry();
    return {
      command: rawCommand,
      intent: "reconcile-registry",
      ok: true,
      requiresConfirmation: false,
      summary: `Reconciled central registry: +${res.importedServers} server(s), +${res.importedIntegrations} integration baseline(s) (${res.totalIntegrations} total tracked).`,
      data: res,
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(threat|risk|vulnerab|posture)/.test(lower)) {
    const [overview, gates, threatSummary, bypass, servers] = await Promise.all([
      backend.getOverview(),
      backend.evaluateProtectionGates(),
      backend.getThreatDetectionSummary(),
      backend.assessBypassPosture(),
      backend.listMcpServers(),
    ]);
    const inspections = [];
    for (const srv of servers) {
      inspections.push(await backend.inspectServerSecurity({ serverId: srv.id }));
    }
    const totalFindings = inspections.reduce((sum, i) => sum + i.counts.total, 0);
    return {
      command: rawCommand,
      intent: "threats",
      ok: true,
      requiresConfirmation: false,
      summary: `Posture=${gates.globalState} | Bypass=${bypass.scoreLabel} (${bypass.findings.length} finding(s)) | ServerFindings=${totalFindings} | BlockedCalls=${threatSummary.blockedCalls} | Drift=${threatSummary.configDriftCount}`,
      data: { overview, globalState: gates.globalState, threatSummary, bypass, inspections },
      warnings: [
        ...bypass.residualRisks,
        "Heuristic and static checks cannot guarantee universal prompt-injection prevention (LIM-16).",
      ],
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(drift|external|changes)/.test(lower)) {
    const reg = backend.getRegistry();
    const changes = backend.detectExternalChanges();
    const baselineCount = reg.integrations.filter((i) => Boolean(i.lastAppliedCanonicalHash || i.lastAppliedConfigHash)).length;
    const driftedCount = changes.filter((i) => i.externalChangeDetected || i.syncStatus === "conflict" || i.syncStatus === "drifted").length;
    const driftWarnings = baselineCount === 0
      ? ["No registered integration baselines exist yet; run /pincullis reconcile first so drift checks are meaningful."]
      : [];
    return {
      command: rawCommand,
      intent: "check-drift",
      ok: true,
      requiresConfirmation: false,
      summary: `External configuration check complete: ${driftedCount} of ${baselineCount} baselined integration(s) with drift or conflict.`,
      data: { baselineCount, driftedCount, changes },
      warnings: driftWarnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/approval/.test(lower)) {
    const approvals = backend.listApprovals({});
    return {
      command: rawCommand,
      intent: "list-approvals",
      ok: true,
      requiresConfirmation: false,
      summary: `${approvals.length} approval record(s), ${approvals.filter((a) => a.status === "pending").length} pending.`,
      data: { approvals },
      warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(events|blocked|activity)/.test(lower)) {
    const page = backend.getSecurityEvents({ limit: 25, offset: 0 });
    return {
      command: rawCommand,
      intent: "list-events",
      ok: true,
      requiresConfirmation: false,
      summary: `Retrieved ${page.events.length} of ${page.total} security event(s).`,
      data: page,
      warnings: page.warnings,
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/(diag|health)/.test(lower)) {
    const report = await backend.runDiagnostics();
    const notApp = report.subsystems.filter((s) => s.status === "not-applicable").length;
    const unsup = report.subsystems.filter((s) => s.status === "unsupported").length;
    return {
      command: rawCommand,
      intent: "diagnostics",
      ok: report.overallStatus !== "critical",
      requiresConfirmation: false,
      summary: `Diagnostics: overall=${report.overallStatus} (${report.subsystems.length} subsystems checked; not-applicable=${notApp}, unsupported=${unsup}).`,
      data: report,
      warnings: [],
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/pin/.test(lower)) {
    const pins = backend.listToolPins({});
    return {
      command: rawCommand,
      intent: "list-tool-pins",
      ok: pins.storeIntegrityOk,
      requiresConfirmation: false,
      summary: pins.storeIntegrityOk
        ? `${pins.pins.length} SHA-256 tool pin(s) loaded; store integrity verified.`
        : `Pin store integrity FAILED: ${pins.storeError}`,
      data: pins,
      warnings: pins.storeError ? [pins.storeError] : [],
      executedVia: "shared-pincullis-backend",
    };
  }

  if (/^(protect|connect|activate|approve|delete|remove|shutdown|lockdown)/.test(lower)) {
    if (!options.confirm) {
      return {
        command: rawCommand,
        intent: "mutating-action-blocked",
        ok: false,
        requiresConfirmation: true,
        summary: `Refused to execute mutating command "${cleaned}" without explicit user confirmation. Open Pincullis Desktop to preview the exact diff, backup plan, and confirm.`,
        warnings: ["Mutating actions never run silently from the /pincullis skill."],
        executedVia: "shared-pincullis-backend",
      };
    }
    return {
      command: rawCommand,
      intent: "mutating-action-guided",
      ok: false,
      requiresConfirmation: true,
      summary: `For safety, "${cleaned}" must be executed via its explicit typed RPC or CLI workflow (activateProtection, approveToolDefinition, emergencyShutdown) so the exact diff and target server are confirmed.`,
      warnings: ["No implicit wildcard mutation is performed by /pincullis."],
      executedVia: "shared-pincullis-backend",
    };
  }

  return {
    command: rawCommand,
    intent: "unknown",
    ok: false,
    requiresConfirmation: false,
    summary: `Unrecognized /pincullis command "${cleaned}". Try: status, discover ides, servers, inspect <server>, verify, drift, reconcile, threats, approvals, events, diagnostics, pins.`,
    warnings: [],
    executedVia: "shared-pincullis-backend",
  };
}
