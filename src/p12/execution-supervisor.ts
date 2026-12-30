import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import {
  applyOwnerOnlyPermissions,
  buildWindowsOwnerOnlySddl,
  createProcessObserver,
  validateWindowsExecutablePath,
} from "../platform.js";
import { safeAppendAuditNoFollow, safeReadFileBufferNoFollow } from "../safefs.js";
import { redactArgs } from "../scan.js";
import type { SecretVaultStore } from "./bypass-mitigation.js";
import type { RegistrySnapshot } from "./registry.js";
import { DesktopBackendError, type McpServerRecord } from "./types.js";

/**
 * OS-Enforced Upstream Execution Isolation & Restricted Execution Supervisor (LIM-07).
 *
 * Target Architecture:
 *   AI Agent / IDE
 *          |
 *          v
 *   Pincullis Gateway
 *          |
 *          v
 *   Restricted Execution Supervisor   <-- enforces vault-only creds, exec hash, lifecycle
 *          |
 *          v
 *   Protected Upstream MCP Servers
 *
 * Honest limitation: Running the gateway as a service does NOT automatically prevent
 * bypass if the interactive user has root/Administrator privileges or direct read/exec
 * access to the same upstream credentials and binaries.
 */

export interface OsIdentitySeparationReport {
  platform: NodeJS.Platform;
  level: "isolated-service" | "shared-user" | "elevated-admin";
  currentUser: string;
  isElevated: boolean;
  dedicatedServiceIdentity: boolean;
  warnings: string[];
  residualRisks: string[];
}

export function inspectOsIdentitySeparation(options: {
  platform?: NodeJS.Platform;
  uid?: number;
  username?: string;
} = {}): OsIdentitySeparationReport {
  const platform = options.platform ?? process.platform;
  const uid = options.uid ?? (typeof process.getuid === "function" ? process.getuid() : undefined);
  const username = options.username ?? (process.env.USER || process.env.USERNAME || "unknown");

  const isElevated = platform === "win32"
    ? /^(administrator|system)$/i.test(username)
    : uid === 0;
  const dedicatedServiceIdentity = /^(_?pincullis|pincullissvc|nt service\\pincullis)/i.test(username);

  const warnings: string[] = [];
  const residualRisks: string[] = [
    "Shared root or Administrator accounts can inspect or replace any local process, credential vault, or gateway binary.",
  ];

  let level: OsIdentitySeparationReport["level"];
  if (isElevated) {
    level = "elevated-admin";
    warnings.push("Process is running with elevated root/Administrator privileges; least-privilege OS isolation is NOT active.");
    residualRisks.push("An elevated agent or plugin can bypass all local user-boundary controls.");
  } else if (dedicatedServiceIdentity) {
    level = "isolated-service";
    residualRisks.push("Verify that the interactive IDE user has no read/execute ACL on the Pincullis secret vault or upstream credentials.");
  } else {
    level = "shared-user";
    warnings.push(`Gateway is running under interactive user "${username}" without a dedicated service account boundary.`);
    residualRisks.push("Processes running as the same OS user (UID/SID) can still invoke locally installed upstream MCP binaries directly.");
  }

  return {
    platform,
    level,
    currentUser: username,
    isElevated,
    dedicatedServiceIdentity,
    warnings,
    residualRisks,
  };
}

export interface IsolationSetupGuide {
  platform: NodeJS.Platform;
  serviceAccount: string;
  requiresAdminConsent: true;
  configPath: string;
  profileContent: string;
  setupSteps: string[];
  networkControls: string[];
  credentialControls: string[];
  limitations: string[];
}

export function generateMacOsLaunchdProfile(options: {
  gatewayBinaryPath: string;
  manifestPath: string;
  stateDir: string;
  serviceAccount?: string;
} = {
  gatewayBinaryPath: "/Applications/Pincullis Desktop.app/Contents/MacOS/Pincullis Desktop",
  manifestPath: "/Library/Application Support/Pincullis/pincullis.yaml",
  stateDir: "/Library/Application Support/Pincullis",
}): IsolationSetupGuide {
  const user = options.serviceAccount ?? "_pincullis";
  const escXml = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.pincullis.gateway</string>
  <key>UserName</key><string>${escXml(user)}</string>
  <key>Umask</key><integer>63</integer>
  <key>ProgramArguments</key>
  <array>
    <string>${escXml(options.gatewayBinaryPath)}</string>
    <string>--manifest</string>
    <string>${escXml(options.manifestPath)}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PINCULLIS_STATE_DIR</key><string>${escXml(options.stateDir)}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardOutPath</key><string>${escXml(options.stateDir)}/gateway.out.log</string>
  <key>StandardErrorPath</key><string>${escXml(options.stateDir)}/gateway.err.log</string>
</dict>
</plist>
`;
  return {
    platform: "darwin",
    serviceAccount: user,
    requiresAdminConsent: true,
    configPath: "/Library/LaunchDaemons/dev.pincullis.gateway.plist",
    profileContent: plist,
    setupSteps: [
      `Review and approve creating dedicated non-login account "${user}" via sudo sysadminctl / dscl.`,
      `Create "${options.stateDir}" owned by ${user}:staff with mode 0700 (secrets dir 0700, vault files 0600).`,
      `Install plist to /Library/LaunchDaemons/dev.pincullis.gateway.plist owned by root:wheel (0644).`,
      `Load with: sudo launchctl bootstrap system /Library/LaunchDaemons/dev.pincullis.gateway.plist`,
      "Restrict upstream MCP binaries/tokens so only the _pincullis account can read or execute them.",
      "Combine with macOS Seatbelt (sandbox.mode: required) for child process filesystem/network isolation.",
    ],
    networkControls: [
      "macOS Seatbelt profile denies network* unless allow.hosts is explicitly declared.",
      "Optional PF (pfctl) anchor rules restrict egress strictly to approved upstream endpoints for UID _pincullis.",
    ],
    credentialControls: [
      "Move literal API keys out of IDE JSON configs into the _pincullis-owned SecretVaultStore (0700/0600).",
      "Interactive IDE user retains no direct read access to protected upstream credentials.",
    ],
    limitations: [
      "Requires explicit administrator consent (sudo) to provision the dedicated account and LaunchDaemon.",
      "Root/sudo users can override launchd policies, PF rules, and file ownership.",
      "Does not prevent an IDE from spawning a separate user-installed MCP binary if credentials are also accessible to the user.",
    ],
  };
}

export function generateLinuxSystemdUnit(options: {
  gatewayBinaryPath: string;
  manifestPath: string;
  stateDir: string;
  serviceAccount?: string;
} = {
  gatewayBinaryPath: "/opt/Pincullis Desktop/pincullis-desktop",
  manifestPath: "/etc/pincullis/pincullis.yaml",
  stateDir: "/var/lib/pincullis",
}): IsolationSetupGuide {
  const user = options.serviceAccount ?? "pincullis";
  const unit = `[Unit]
Description=Pincullis Restricted MCP Security Gateway
After=network-online.target

[Service]
Type=simple
User=${user}
Group=${user}
UMask=0077
ExecStart="${options.gatewayBinaryPath}" --manifest "${options.manifestPath}"
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=${options.stateDir}
CapabilityBoundingSet=
AmbientCapabilities=
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Environment=PINCULLIS_STATE_DIR=${options.stateDir}

[Install]
WantedBy=multi-user.target
`;
  return {
    platform: "linux",
    serviceAccount: user,
    requiresAdminConsent: true,
    configPath: "/etc/systemd/system/pincullis-gateway.service",
    profileContent: unit,
    setupSteps: [
      `Create dedicated system account: sudo useradd --system --no-create-home --shell /usr/sbin/nologin ${user}`,
      `Create ${options.stateDir} owned by ${user}:${user} with mode 0700 and /etc/pincullis with mode 0750.`,
      `Install unit to /etc/systemd/system/pincullis-gateway.service (0644).`,
      `Enable and start: sudo systemctl daemon-reload && sudo systemctl enable --now pincullis-gateway.service`,
      "Combine with bubblewrap (bwrap) or Landlock LSM (sandbox.mode: required) for upstream child isolation.",
    ],
    networkControls: [
      "Use bwrap --unshare-net or Landlock ABI v4+ TCP rules per upstream server.",
      "Optional IPAddressDeny=any / IPAddressAllow=... or nftables rules scoped to uid pincullis.",
    ],
    credentialControls: [
      "Store upstream secrets in /var/lib/pincullis/secrets/ (0700/0600, owned by pincullis).",
      "Remove direct secrets from user-readable IDE config files.",
    ],
    limitations: [
      "Requires root/sudo to install systemd units and create system users.",
      "Root users and processes with CAP_SYS_PTRACE/CAP_DAC_OVERRIDE can bypass user boundaries.",
      "bubblewrap requires unprivileged user namespaces (or setuid bwrap) on hardened kernels.",
    ],
  };
}

export function generateWindowsServiceIsolationPlan(options: {
  gatewayBinaryPath: string;
  manifestPath: string;
  stateDir: string;
  serviceAccountSid?: string;
} = {
  gatewayBinaryPath: "C:\\Program Files\\Pincullis Desktop\\Pincullis Desktop.exe",
  manifestPath: "C:\\ProgramData\\Pincullis\\pincullis.yaml",
  stateDir: "C:\\ProgramData\\Pincullis",
}): IsolationSetupGuide {
  const svcSid = options.serviceAccountSid ?? "S-1-5-80-1913148863-3492339771-4165695881-2082267978-2377052095";
  const sddl = buildWindowsOwnerOnlySddl(svcSid, 0o700, true);
  const script = [
    "# Requires elevated Administrator PowerShell (explicit user consent)",
    `$stateDir = '${options.stateDir.replace(/'/g, "''")}'`,
    `$sddl = '${sddl}'`,
    "New-Item -ItemType Directory -Force -Path $stateDir | Out-Null",
    "# Apply protected owner-only DACL (service SID + SYSTEM + Administrators; no interactive Users access)",
    "Write-Host \"Target protected SDDL: $sddl\"",
    "# Configure virtual service account: NT SERVICE\\PincullisGateway",
    "# Restrict outbound traffic with Windows Defender Firewall scoped to service executable",
    `# New-NetFirewallRule -DisplayName 'Pincullis Gateway Block Default Outbound' -Direction Outbound -Program '${options.gatewayBinaryPath.replace(/'/g, "''")}' -Action Block`,
  ].join("\n");

  return {
    platform: "win32",
    serviceAccount: "NT SERVICE\\PincullisGateway",
    requiresAdminConsent: true,
    configPath: `${options.stateDir}\\isolation-setup.ps1`,
    profileContent: script,
    setupSteps: [
      "Run the generated setup script from an elevated Administrator PowerShell after explicit review.",
      "Provision virtual service account NT SERVICE\\PincullisGateway (or dedicated restricted local account PincullisSvc).",
      `Protect ${options.stateDir} and its secrets subdirectory with protected SDDL (${sddl}), denying interactive Users access.`,
      "Use AppContainer / Job Objects only after native Windows binding verification; Windows sandbox.mode: required fails closed until implemented.",
      "Configure Windows Defender Firewall outbound rules scoped to the gateway/upstream binary.",
    ],
    networkControls: [
      "Per-program Windows Defender Firewall rules restrict outbound connectivity for the gateway identity.",
      "Direct external HTTP/SSE URLs remain bypassable if interactive users have unrestricted egress.",
    ],
    credentialControls: [
      "Protected NTFS DACLs deny standard interactive users read access to C:\\ProgramData\\Pincullis\\secrets.",
      "IDE configurations hold only <vault:refId:key> placeholder references.",
    ],
    limitations: [
      "Native Windows AppContainer and Job Object kernel enforcement are NOT shipped in the Node runtime (LIM-06).",
      "Local Administrators and SYSTEM can inspect or alter any service account, ACL, or firewall rule.",
      "Requires elevated Administrator consent to provision the service account and ACLs.",
    ],
  };
}

export function generateIsolationSetupGuide(
  platform: NodeJS.Platform = process.platform,
  options?: { gatewayBinaryPath?: string; manifestPath?: string; stateDir?: string },
): IsolationSetupGuide {
  if (platform === "darwin") return generateMacOsLaunchdProfile(options?.gatewayBinaryPath && options.manifestPath && options.stateDir ? { gatewayBinaryPath: options.gatewayBinaryPath, manifestPath: options.manifestPath, stateDir: options.stateDir } : undefined);
  if (platform === "linux") return generateLinuxSystemdUnit(options?.gatewayBinaryPath && options.manifestPath && options.stateDir ? { gatewayBinaryPath: options.gatewayBinaryPath, manifestPath: options.manifestPath, stateDir: options.stateDir } : undefined);
  return generateWindowsServiceIsolationPlan(options?.gatewayBinaryPath && options.manifestPath && options.stateDir ? { gatewayBinaryPath: options.gatewayBinaryPath, manifestPath: options.manifestPath, stateDir: options.stateDir } : undefined);
}

export interface SupervisedUpstreamSpec {
  id: string;
  serverName: string;
  command: string;
  args: string[];
  cwd?: string;
  envAllow?: string[];
  /** Only `<vault:refId:key>` placeholders are permitted here — raw secrets are rejected. */
  env?: Record<string, string>;
  expectedSha256?: string;
  autoRestart?: boolean;
}

export interface SupervisedProcessStatus {
  id: string;
  serverName: string;
  pid?: number;
  status: "running" | "stopped" | "crashed" | "blocked";
  restartCount: number;
  lastExitCode?: number | null;
  startedAt?: string;
  lastError?: string;
  executableSha256?: string;
}

const VAULT_REF_RE = /^<vault:([A-Za-z0-9_.-]{1,128}):([A-Za-z_][A-Za-z0-9_]*)>$/;
const RAW_SECRET_NAME_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL|AUTH_KEY)/i;

/**
 * Restricted Execution Supervisor managing protected upstream MCP child processes.
 * Enforces vault-only credential resolution, executable SHA-256 verification,
 * Windows path hygiene, tracked PID trees, bounded crash recovery, and audit logging.
 */
export class RestrictedExecutionSupervisor {
  private readonly children = new Map<string, ChildProcess>();
  private readonly states = new Map<string, SupervisedProcessStatus>();
  private readonly specs = new Map<string, SupervisedUpstreamSpec>();
  private readonly auditPath: string;
  private readonly maxRestarts: number;
  private readonly backoffMs: number;
  private shuttingDown = false;

  constructor(
    private readonly options: {
      vault: SecretVaultStore;
      stateDir: string;
      maxRestarts?: number;
      backoffMs?: number;
    },
  ) {
    this.auditPath = join(resolve(options.stateDir), "supervisor.audit.jsonl");
    this.maxRestarts = options.maxRestarts ?? 3;
    this.backoffMs = options.backoffMs ?? 250;
  }

  private audit(entry: Record<string, unknown>): void {
    const dir = resolve(this.options.stateDir);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
      applyOwnerOnlyPermissions(dir, 0o700, true);
    }
    safeAppendAuditNoFollow(
      this.auditPath,
      JSON.stringify({ timestamp: new Date().toISOString(), ...entry }) + "\n",
    );
  }

  /**
   * Resolves a minimal supervised environment strictly from `envAllow` + `SecretVaultStore`.
   * Fails closed on raw inline secrets in `spec.env` or `spec.args`.
   */
  resolveSupervisedEnv(spec: SupervisedUpstreamSpec): Record<string, string> {
    if (redactArgs(spec.args).hasSecretArg) {
      throw new DesktopBackendError(
        "INLINE_SECRET_FORBIDDEN",
        "supervisor.inline-secret",
        `upstream "${spec.serverName}" args contain inline credential-like data; isolate secrets in SecretVaultStore first`,
      );
    }

    const out: Record<string, string> = {};
    for (const key of spec.envAllow ?? []) {
      const val = process.env[key];
      if (val !== undefined) out[key] = val;
    }

    for (const [k, raw] of Object.entries(spec.env ?? {})) {
      const m = VAULT_REF_RE.exec(raw);
      if (m) {
        const [, refId, vaultKey] = m;
        const values = this.options.vault.getValues(refId);
        if (!Object.hasOwn(values, vaultKey)) {
          throw new DesktopBackendError(
            "SECRET_NOT_FOUND",
            "supervisor.vault-key-missing",
            `vault reference "${refId}:${vaultKey}" missing for "${spec.serverName}"`,
          );
        }
        out[k] = values[vaultKey];
        continue;
      }
      if (RAW_SECRET_NAME_RE.test(k) && raw.trim().length > 0) {
        throw new DesktopBackendError(
          "INLINE_SECRET_FORBIDDEN",
          "supervisor.inline-secret",
          `raw secret env "${k}" is forbidden in supervised spec for "${spec.serverName}"; use <vault:refId:${k}>`,
        );
      }
      out[k] = raw;
    }
    return out;
  }

  /**
   * Verifies executable path safety and optional SHA-256 hash before spawning.
   */
  verifyExecutableBeforeSpawn(spec: SupervisedUpstreamSpec): { ok: true; sha256?: string } {
    if (process.platform === "win32") {
      const winCheck = validateWindowsExecutablePath(spec.command);
      if (!winCheck.ok) {
        throw new DesktopBackendError("EXECUTABLE_UNSAFE", "supervisor.exec-unsafe", winCheck.reason);
      }
    }

    if (spec.expectedSha256) {
      if (!isAbsolute(spec.command) || !existsSync(spec.command)) {
        throw new DesktopBackendError(
          "EXECUTABLE_INTEGRITY_MISMATCH",
          "supervisor.exec-missing",
          `cannot verify SHA-256 for executable "${spec.command}"`,
        );
      }
      const { buffer } = safeReadFileBufferNoFollow(spec.command, {
        allowDarwinSystemRoots: true,
        maxBytes: 256 * 1024 * 1024,
      });
      const actual = createHash("sha256").update(buffer).digest("hex");
      if (actual.toLowerCase() !== spec.expectedSha256.toLowerCase()) {
        this.audit({
          event: "supervisor.exec-blocked",
          id: spec.id,
          server: spec.serverName,
          expectedSha256: spec.expectedSha256,
          actualSha256: actual,
        });
        throw new DesktopBackendError(
          "EXECUTABLE_INTEGRITY_MISMATCH",
          "supervisor.exec-tampered",
          `executable SHA-256 mismatch for "${spec.serverName}" (expected ${spec.expectedSha256.slice(0, 12)}, got ${actual.slice(0, 12)})`,
        );
      }
      return { ok: true, sha256: actual };
    }
    return { ok: true };
  }

  startSupervised(spec: SupervisedUpstreamSpec): SupervisedProcessStatus {
    this.shuttingDown = false;
    this.specs.set(spec.id, spec);
    let execCheck: { ok: true; sha256?: string };
    let env: Record<string, string>;
    try {
      execCheck = this.verifyExecutableBeforeSpawn(spec);
      env = this.resolveSupervisedEnv(spec);
    } catch (e) {
      const blocked: SupervisedProcessStatus = {
        id: spec.id,
        serverName: spec.serverName,
        status: "blocked",
        restartCount: this.states.get(spec.id)?.restartCount ?? 0,
        lastError: e instanceof Error ? e.message : String(e),
      };
      this.states.set(spec.id, blocked);
      throw e;
    }

    const prev = this.states.get(spec.id);
    const child = spawn(spec.command, spec.args, {
      cwd: spec.cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.children.set(spec.id, child);
    const status: SupervisedProcessStatus = {
      id: spec.id,
      serverName: spec.serverName,
      pid: child.pid,
      status: "running",
      restartCount: prev?.restartCount ?? 0,
      startedAt: new Date().toISOString(),
      executableSha256: execCheck.sha256,
    };
    this.states.set(spec.id, status);
    this.audit({ event: "supervisor.started", id: spec.id, server: spec.serverName, pid: child.pid });

    child.on("exit", (code) => {
      this.children.delete(spec.id);
      const cur = this.states.get(spec.id);
      if (!cur) return;
      cur.lastExitCode = code;
      cur.pid = undefined;
      if (this.shuttingDown || code === 0) {
        cur.status = "stopped";
        this.audit({ event: "supervisor.stopped", id: spec.id, server: spec.serverName, code });
        return;
      }
      cur.status = "crashed";
      cur.lastError = `exited unexpectedly with code ${code}`;
      this.audit({ event: "supervisor.crashed", id: spec.id, server: spec.serverName, code });

      if (spec.autoRestart && cur.restartCount < this.maxRestarts && !this.shuttingDown) {
        cur.restartCount++;
        const delay = this.backoffMs * cur.restartCount;
        const timer = setTimeout(() => {
          if (this.shuttingDown) return;
          try {
            this.startSupervised(spec);
          } catch {
            // Recorded as blocked in startSupervised
          }
        }, delay);
        timer.unref?.();
      }
    });

    return { ...status };
  }

  stopSupervised(id: string): void {
    const child = this.children.get(id);
    const st = this.states.get(id);
    if (st) st.status = "stopped";
    if (child && !child.killed) {
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
    }
    this.children.delete(id);
  }

  shutdownAll(): void {
    this.shuttingDown = true;
    for (const id of [...this.children.keys()]) {
      this.stopSupervised(id);
    }
  }

  getSupervisedPids(): Set<number> {
    const pids = new Set<number>();
    for (const st of this.states.values()) {
      if (st.status === "running" && typeof st.pid === "number") pids.add(st.pid);
    }
    return pids;
  }

  listSupervised(): SupervisedProcessStatus[] {
    return [...this.states.values()].map((s) => ({ ...s }));
  }
}

export interface ActiveBypassDetection {
  checkedAt: string;
  identitySeparation: OsIdentitySeparationReport;
  tamperedExecutables: Array<{ serverName: string; path: string; expectedSha256: string; actualSha256: string }>;
  wrapperRemoved: string[];
  configTampered: Array<{ serverName: string; details: string[] }>;
  unmanagedProcesses: Array<{ pid: number; name: string }>;
  bypassDetected: boolean;
  residualRisks: string[];
}

const KNOWN_MCP_PROC_RE = /(@modelcontextprotocol\/server-|server-filesystem|server-github|server-git|server-postgres|server-sqlite)/i;

export function detectActiveBypassAttempts(input: {
  servers: McpServerRecord[];
  registry?: RegistrySnapshot;
  supervisedPids?: Set<number>;
  expectedExecutableHashes?: Record<string, string>;
  checkRunningProcesses?: boolean;
  identityOptions?: { platform?: NodeJS.Platform; uid?: number; username?: string };
}): ActiveBypassDetection {
  const identitySeparation = inspectOsIdentitySeparation(input.identityOptions);
  const tamperedExecutables: ActiveBypassDetection["tamperedExecutables"] = [];
  const wrapperRemoved: string[] = [];
  const configTampered: ActiveBypassDetection["configTampered"] = [];
  const unmanagedProcesses: ActiveBypassDetection["unmanagedProcesses"] = [];

  if (input.expectedExecutableHashes) {
    for (const s of input.servers) {
      const cmd = s.upstreamCommand ?? s.command;
      const expected = input.expectedExecutableHashes[s.name] ?? (cmd ? input.expectedExecutableHashes[cmd] : undefined);
      if (!expected || !cmd || !isAbsolute(cmd) || !existsSync(cmd)) continue;
      try {
        const { buffer } = safeReadFileBufferNoFollow(cmd, { allowDarwinSystemRoots: true, maxBytes: 256 * 1024 * 1024 });
        const actual = createHash("sha256").update(buffer).digest("hex");
        if (actual.toLowerCase() !== expected.toLowerCase()) {
          tamperedExecutables.push({ serverName: s.name, path: cmd, expectedSha256: expected, actualSha256: actual });
        }
      } catch {
        tamperedExecutables.push({ serverName: s.name, path: cmd, expectedSha256: expected, actualSha256: "UNREADABLE" });
      }
    }
  }

  if (input.registry) {
    for (const intg of input.registry.integrations) {
      const details = intg.driftDetails ?? [];
      if (details.includes("wrapper-removed")) {
        wrapperRemoved.push(intg.serverName);
      }
      const configChanges = details.filter((d) =>
        ["command-modified", "args-modified", "env-modified", "cwd-modified", "endpoint-modified", "config-deleted"].includes(d),
      );
      if (configChanges.length > 0) {
        configTampered.push({ serverName: intg.serverName, details: configChanges });
      }
    }
  }

  if (input.checkRunningProcesses) {
    try {
      const procs = createProcessObserver().snapshot();
      const byPid = new Map(procs.map((p) => [p.pid, p]));
      const supervised = input.supervisedPids ?? new Set<number>();
      for (const p of procs) {
        if (p.pid === process.pid || !KNOWN_MCP_PROC_RE.test(p.name)) continue;
        if (supervised.has(p.pid)) continue;
        let cur = byPid.get(p.ppid);
        let managed = false;
        for (let depth = 0; depth < 6 && cur; depth++) {
          if (supervised.has(cur.pid) || /pincullis/i.test(cur.name)) {
            managed = true;
            break;
          }
          cur = cur.ppid !== cur.pid ? byPid.get(cur.ppid) : undefined;
        }
        if (!managed) {
          unmanagedProcesses.push({ pid: p.pid, name: p.name.slice(0, 80) });
        }
      }
    } catch {
      // Process observer unavailable in restricted sandbox
    }
  }

  const bypassDetected =
    tamperedExecutables.length > 0 ||
    wrapperRemoved.length > 0 ||
    configTampered.length > 0 ||
    unmanagedProcesses.length > 0;

  return {
    checkedAt: new Date().toISOString(),
    identitySeparation,
    tamperedExecutables,
    wrapperRemoved,
    configTampered,
    unmanagedProcesses,
    bypassDetected,
    residualRisks: [...identitySeparation.residualRisks],
  };
}
