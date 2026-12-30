import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { applyOwnerOnlyPermissions, createProcessObserver, verifyOwnerOnlyPermissions } from "../platform.js";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { redactArgs } from "../scan.js";
import type { RegistrySnapshot } from "./registry.js";
import { isEphemeralTempPath } from "./security-inspector.js";
import {
  generateIsolationSetupGuide,
  inspectOsIdentitySeparation,
  type IsolationSetupGuide,
  type OsIdentitySeparationReport,
} from "./execution-supervisor.js";
import type { McpServerRecord } from "./types.js";
import { DesktopBackendError } from "./types.js";

export interface BypassFinding {
  id: string;
  severity: "high" | "medium" | "low";
  rule: string;
  serverName?: string;
  configPath?: string;
  detail: string;
  remediation: string;
}

export interface BypassPostureReport {
  checkedAt: string;
  scoreLabel: "HARDENED" | "MODERATE" | "EXPOSED";
  directUnroutedCount: number;
  duplicateDirectCount: number;
  exposedCredentialsCount: number;
  permissiveConfigCount: number;
  ephemeralManifestCount?: number;
  wrapperRemovedCount?: number;
  unmanagedProcessCount?: number;
  findings: BypassFinding[];
  residualRisks: string[];
  identitySeparation?: OsIdentitySeparationReport;
  isolationGuide?: Pick<IsolationSetupGuide, "platform" | "serviceAccount" | "requiresAdminConsent" | "configPath" | "setupSteps">;
}

/**
 * Owner-only secret vault (`<stateDir>/secrets/`, 0700 dir / 0600 files, O_NOFOLLOW)
 * so MCP credentials can be removed from IDE JSON configs and scoped strictly to Pincullis.
 */
export class SecretVaultStore {
  readonly vaultDir: string;

  constructor(stateDir: string) {
    this.vaultDir = join(resolve(stateDir), "secrets");
  }

  private ensureDir(): void {
    if (!existsSync(this.vaultDir)) {
      mkdirSync(this.vaultDir, { recursive: true });
      applyOwnerOnlyPermissions(this.vaultDir, 0o700, true);
    }
  }

  private fileFor(refId: string): string {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(refId)) {
      throw new DesktopBackendError("INVALID_SECRET_REF", "vault.invalid-ref", `invalid secret reference "${refId}"`);
    }
    return join(this.vaultDir, `${refId}.secret.json`);
  }

  put(refId: string, envValues: Record<string, string>): { refId: string; keys: string[]; path: string } {
    this.ensureDir();
    const keys = Object.keys(envValues).filter((k) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(k)).sort();
    const clean: Record<string, string> = {};
    for (const k of keys) clean[k] = envValues[k];
    const file = this.fileFor(refId);
    const payload = {
      schemaVersion: 1,
      refId,
      keys,
      sha256: sha256Hex(JSON.stringify(clean)),
      updatedAt: new Date().toISOString(),
      values: clean,
    };
    safeAtomicWriteNoFollow(file, JSON.stringify(payload, null, 2) + "\n", 0o600, {
      rejectHardlinks: true,
      allowDarwinSystemRoots: true,
    });
    return { refId, keys, path: file };
  }

  listKeys(refId: string): string[] {
    const file = this.fileFor(refId);
    if (!existsSync(file)) return [];
    const raw = safeReadFileNoFollow(file, { rejectHardlinks: true, allowDarwinSystemRoots: true });
    const parsed = safeJsonParse(raw) as { keys?: string[] };
    return Array.isArray(parsed.keys) ? parsed.keys : [];
  }

  getValues(refId: string): Record<string, string> {
    const file = this.fileFor(refId);
    if (!existsSync(file)) {
      throw new DesktopBackendError("SECRET_NOT_FOUND", "vault.missing", `secret reference "${refId}" not found`);
    }
    const raw = safeReadFileNoFollow(file, { rejectHardlinks: true, allowDarwinSystemRoots: true });
    const parsed = safeJsonParse(raw) as { sha256: string; values: Record<string, string> };
    if (sha256Hex(JSON.stringify(parsed.values)) !== parsed.sha256) {
      throw new DesktopBackendError("SECRET_CORRUPT", "vault.integrity", `secret vault entry "${refId}" failed integrity check`);
    }
    return parsed.values;
  }
}

export interface BypassAssessmentOptions {
  registry?: RegistrySnapshot;
  checkRunningProcesses?: boolean;
}

const KNOWN_MCP_PROC_RE = /(@modelcontextprotocol\/server-|server-filesystem|server-github|server-git|server-postgres|server-sqlite)/i;

/**
 * Assesses direct-upstream bypass exposure across all discovered IDE configurations,
 * central registry drift state, ephemeral manifest locations, and (optionally) live processes.
 * Never claims universal bypass prevention under a shared OS user account.
 */
export function assessBypassPosture(servers: McpServerRecord[], options: BypassAssessmentOptions = {}): BypassPostureReport {
  const findings: BypassFinding[] = [];
  let directUnroutedCount = 0;
  let duplicateDirectCount = 0;
  let exposedCredentialsCount = 0;
  let permissiveConfigCount = 0;
  let ephemeralManifestCount = 0;
  let wrapperRemovedCount = 0;
  let unmanagedProcessCount = 0;

  // Map upstream command signatures that ARE behind Pincullis.
  const protectedUpstreams = new Set<string>();
  for (const s of servers) {
    if (s.behindPincullis && s.upstreamCommand) {
      protectedUpstreams.add(`${s.upstreamCommand}::${(s.upstreamArgs ?? []).join(" ")}`);
    }
  }

  const checkedConfigPaths = new Set<string>();
  for (const s of servers) {
    // 1. Direct unrouted entry
    if (!s.behindPincullis) {
      directUnroutedCount++;
      findings.push({
        id: `bypass-unrouted-${s.id}`,
        severity: "high",
        rule: "bypass.direct-upstream",
        serverName: s.name,
        configPath: s.configPath,
        detail: `Server "${s.name}" (${s.agentDisplayName}) launches directly without the Pincullis gateway.`,
        remediation: "Activate protection in MCP Servers so requests route through Pincullis.",
      });

      // 2. Duplicate direct entry mirroring a protected upstream
      const sig = `${s.command ?? ""}::${(s.args ?? []).join(" ")}`;
      if (s.command && protectedUpstreams.has(sig)) {
        duplicateDirectCount++;
        findings.push({
          id: `bypass-dup-${s.id}`,
          severity: "high",
          rule: "bypass.duplicate-direct-entry",
          serverName: s.name,
          configPath: s.configPath,
          detail: `Server "${s.name}" duplicates an upstream command already protected elsewhere, creating a direct bypass path.`,
          remediation: "Remove the duplicate direct entry or route it through Pincullis.",
        });
      }
    }

    // 3. Inline credentials exposed in IDE config args
    if (s.args && redactArgs(s.args).hasSecretArg) {
      exposedCredentialsCount++;
      findings.push({
        id: `bypass-creds-${s.id}`,
        severity: "high",
        rule: "bypass.exposed-credentials",
        serverName: s.name,
        configPath: s.configPath,
        detail: `Server "${s.name}" has inline credential-like arguments inside the IDE config file.`,
        remediation: "Isolate secrets into Pincullis' owner-only secret vault and pass only env var references.",
      });
    }

    // 4. Overly permissive config file mode
    if (s.configPath && existsSync(s.configPath) && !checkedConfigPaths.has(s.configPath)) {
      checkedConfigPaths.add(s.configPath);
      const perm = verifyOwnerOnlyPermissions(s.configPath);
      if (!perm.ok) {
        permissiveConfigCount++;
        findings.push({
          id: `bypass-perm-${sha256Hex(s.configPath).slice(0, 8)}`,
          severity: "medium",
          rule: "bypass.permissive-config",
          configPath: s.configPath,
          detail: `Config file "${s.configPath}" permissions are overly permissive: ${perm.reason}`,
          remediation: "Restrict configuration file permissions to owner-only (0600 on POSIX or protected NTFS ACL on Windows).",
        });
      }
    }

    // 5. Ephemeral /tmp manifest path
    if (isEphemeralTempPath(s.manifestPath)) {
      ephemeralManifestCount++;
      findings.push({
        id: `bypass-tmp-${s.id}`,
        severity: "medium",
        rule: "bypass.ephemeral-temp-manifest",
        serverName: s.name,
        configPath: s.manifestPath,
        detail: `Manifest for "${s.name}" is stored in an ephemeral temp directory (${s.manifestPath}).`,
        remediation: "Use /tmp only for isolated test fixtures; migrate persistent policies into an owner-only (0700) state directory.",
      });
    }
  }

  // 6. Registry wrapper-removal / external bypass drift
  if (options.registry) {
    for (const intg of options.registry.integrations) {
      if (intg.driftDetails?.includes("wrapper-removed")) {
        wrapperRemovedCount++;
        findings.push({
          id: `bypass-wraprm-${intg.integrationId}`,
          severity: "high",
          rule: "bypass.wrapper-removed",
          serverName: intg.serverName,
          configPath: intg.configPath,
          detail: `Pincullis gateway wrapper was externally removed from "${intg.serverName}" in ${intg.configPath}.`,
          remediation: "Restore the backup or re-apply protection through Pincullis Desktop.",
        });
      }
    }
  }

  // 7. Best-effort check for unmanaged MCP server child processes (never terminates anything)
  if (options.checkRunningProcesses) {
    try {
      const obs = createProcessObserver();
      const procs = obs.snapshot();
      const byPid = new Map(procs.map((p) => [p.pid, p]));
      for (const p of procs) {
        if (p.pid === process.pid) continue;
        if (!KNOWN_MCP_PROC_RE.test(p.name)) continue;
        let cur = byPid.get(p.ppid);
        let managedByPincullis = false;
        for (let depth = 0; depth < 6 && cur; depth++) {
          if (/pincullis/i.test(cur.name)) {
            managedByPincullis = true;
            break;
          }
          cur = cur.ppid !== cur.pid ? byPid.get(cur.ppid) : undefined;
        }
        if (!managedByPincullis) {
          unmanagedProcessCount++;
          findings.push({
            id: `bypass-proc-${p.pid}`,
            severity: "medium",
            rule: "bypass.unmanaged-mcp-process",
            detail: `Detected running MCP-like process pid=${p.pid} (${p.name.slice(0, 80)}) without a Pincullis parent gateway.`,
            remediation: "Confirm whether this process belongs to an unprotected direct launch or an unrelated test.",
          });
        }
      }
    } catch {
      // Process observer unavailable in restricted sandboxes; omit without failing.
    }
  }

  const scoreLabel: BypassPostureReport["scoreLabel"] =
    directUnroutedCount > 0 || duplicateDirectCount > 0 || exposedCredentialsCount > 0 || wrapperRemovedCount > 0
      ? "EXPOSED"
      : permissiveConfigCount > 0 || ephemeralManifestCount > 0 || unmanagedProcessCount > 0
        ? "MODERATE"
        : "HARDENED";

  const identitySeparation = inspectOsIdentitySeparation();
  const guide = generateIsolationSetupGuide();

  return {
    checkedAt: new Date().toISOString(),
    scoreLabel,
    directUnroutedCount,
    duplicateDirectCount,
    exposedCredentialsCount,
    permissiveConfigCount,
    ephemeralManifestCount,
    wrapperRemovedCount,
    unmanagedProcessCount,
    findings,
    residualRisks: [
      ...identitySeparation.residualRisks,
      "For stronger isolation, run the Pincullis gateway under a dedicated service account with restricted access to upstream credentials and binaries.",
    ],
    identitySeparation,
    isolationGuide: {
      platform: guide.platform,
      serviceAccount: guide.serviceAccount,
      requiresAdminConsent: guide.requiresAdminConsent,
      configPath: guide.configPath,
      setupSteps: guide.setupSteps,
    },
  };
}

export interface MigrateManifestResult {
  sourceManifest: string;
  targetDir: string;
  targetManifest: string;
  targetLock?: string;
  backupManifest: string;
  migratedAt: string;
}

/**
 * Safely migrates a persistent manifest (+ lockfile) out of an ephemeral directory
 * into an owner-only (0700/0600) Pincullis state directory using O_NOFOLLOW atomic writes.
 * Requires explicit `confirm: true` and preserves the original as a backup copy.
 */
export function migrateManifestToStateDir(input: {
  manifestPath: string;
  stateDir: string;
  serverName: string;
  confirm: boolean;
}): MigrateManifestResult {
  if (!input.confirm) {
    throw new DesktopBackendError("CONFIRMATION_REQUIRED", "migrate.confirm-required", "explicit confirmation is required to migrate a manifest");
  }
  const safeName = input.serverName.replace(/[^A-Za-z0-9._-]/g, "_");
  if (!safeName || safeName === "." || safeName === "..") {
    throw new DesktopBackendError("VALIDATION_ERROR", "migrate.invalid-name", "invalid server name for policy migration directory");
  }
  const srcManifest = resolve(input.manifestPath);
  const srcContent = safeReadFileNoFollow(srcManifest, { allowDarwinSystemRoots: true, maxBytes: 2 * 1024 * 1024 });
  const targetDir = join(resolve(input.stateDir), "policies", safeName);
  mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  applyOwnerOnlyPermissions(targetDir, 0o700, true);

  const backupManifest = join(targetDir, `pincullis.yaml.bak-${Date.now()}`);
  safeAtomicWriteNoFollow(backupManifest, srcContent, 0o600, { rejectHardlinks: true, allowDarwinSystemRoots: true });

  const targetManifest = join(targetDir, "pincullis.yaml");
  safeAtomicWriteNoFollow(targetManifest, srcContent, 0o600, { rejectHardlinks: true, allowDarwinSystemRoots: true });

  const srcLock = join(dirname(srcManifest), "pincullis.lock.json");
  let targetLock: string | undefined;
  if (existsSync(srcLock)) {
    const lockContent = safeReadFileNoFollow(srcLock, { allowDarwinSystemRoots: true, maxBytes: 10 * 1024 * 1024 });
    targetLock = join(targetDir, "pincullis.lock.json");
    safeAtomicWriteNoFollow(targetLock, lockContent, 0o600, { rejectHardlinks: true, allowDarwinSystemRoots: true });
  }

  return {
    sourceManifest: srcManifest,
    targetDir,
    targetManifest,
    targetLock,
    backupManifest,
    migratedAt: new Date().toISOString(),
  };
}

/**
 * Extracts literal `env` values from an IDE config server entry into the owner-only
 * `SecretVaultStore`, replacing them with empty references inside the config file only when confirmed.
 */
export function isolateCredentialsFromConfig(
  configPath: string,
  serverName: string,
  vault: SecretVaultStore,
): { refId: string; isolatedKeys: string[]; vaultPath: string } {
  const resolved = resolve(configPath);
  const raw = safeReadFileNoFollow(resolved, { allowDarwinSystemRoots: true, maxBytes: 5 * 1024 * 1024 });
  const parsed = safeJsonParse(raw) as Record<string, unknown>;
  const root =
    (typeof parsed.mcpServers === "object" && parsed.mcpServers !== null ? parsed.mcpServers : undefined) ??
    (typeof parsed.servers === "object" && parsed.servers !== null ? parsed.servers : undefined);
  const container = root as Record<string, Record<string, unknown>> | undefined;
  if (!container || !container[serverName]) {
    throw new DesktopBackendError("SERVER_NOT_FOUND", "bypass.server-missing", `server "${serverName}" not found in ${resolved}`);
  }
  const entry = container[serverName];
  const envObj = typeof entry.env === "object" && entry.env !== null && !Array.isArray(entry.env)
    ? (entry.env as Record<string, unknown>)
    : {};
  const secretValues: Record<string, string> = {};
  for (const [k, v] of Object.entries(envObj)) {
    if (typeof v === "string") secretValues[k] = v;
  }
  const refId = `${serverName}-${sha256Hex(resolved).slice(0, 8)}`;
  const stored = vault.put(refId, secretValues);
  if (Object.keys(secretValues).length > 0) {
    entry.env = Object.fromEntries(stored.keys.map((k) => [k, `<vault:${refId}:${k}>`]));
    const dir = dirname(resolved);
    if (existsSync(dir)) {
      safeAtomicWriteNoFollow(resolved, JSON.stringify(parsed, null, 2) + "\n", 0o600, { allowDarwinSystemRoots: true });
    }
  }
  return { refId, isolatedKeys: stored.keys, vaultPath: stored.path };
}
