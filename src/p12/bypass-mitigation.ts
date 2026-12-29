import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { verifyOwnerOnlyPermissions } from "../platform.js";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { redactArgs } from "../scan.js";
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
  findings: BypassFinding[];
  residualRisks: string[];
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

/**
 * Assesses direct-upstream bypass exposure across all discovered IDE configurations.
 * Never claims universal bypass prevention under a shared OS user account.
 */
export function assessBypassPosture(servers: McpServerRecord[]): BypassPostureReport {
  const findings: BypassFinding[] = [];
  let directUnroutedCount = 0;
  let duplicateDirectCount = 0;
  let exposedCredentialsCount = 0;
  let permissiveConfigCount = 0;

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
  }

  const scoreLabel: BypassPostureReport["scoreLabel"] =
    directUnroutedCount > 0 || duplicateDirectCount > 0 || exposedCredentialsCount > 0
      ? "EXPOSED"
      : permissiveConfigCount > 0
        ? "MODERATE"
        : "HARDENED";

  return {
    checkedAt: new Date().toISOString(),
    scoreLabel,
    directUnroutedCount,
    duplicateDirectCount,
    exposedCredentialsCount,
    permissiveConfigCount,
    findings,
    residualRisks: [
      "Under a single shared OS user account, any process with the same UID/SID can still invoke locally installed executables directly.",
      "For stronger isolation, run the Pincullis gateway under a dedicated service account with restricted access to upstream credentials and binaries.",
    ],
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
  const raw = readFileSync(resolved, "utf8");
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
