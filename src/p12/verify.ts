import { existsSync } from "node:fs";
import { launchProblem, readLock, verifyWithTools } from "../lock.js";
import type { ToolDef } from "../pin.js";
import { loadManifest, type Manifest } from "../manifest.js";
import { decide } from "../policy.js";
import { staticUnpinnedReason } from "../scan.js";
import type { RawDiscoveredServerEntry } from "./adapters.js";
import { defaultTransportRegistry } from "./transports.js";
import { isLoopbackGatewayUrl } from "./remote-gateway.js";
import type { DesktopProtectionStatus, VerificationCheck, VerificationResult } from "./types.js";

export interface VerifyServerOptions {
  serverId: string;
  entry: RawDiscoveredServerEntry;
  live?: boolean;
  timeoutMs?: number;
}

/**
 * Verifies real protection evidence for one server and assigns one of the four statuses:
 * PROTECTED | PARTIALLY_PROTECTED | UNPROTECTED | UNKNOWN.
 * Static inspection alone never returns PROTECTED.
 */
export async function verifyServerProtection(opts: VerifyServerOptions): Promise<VerificationResult> {
  const { serverId, entry, live = false, timeoutMs = 15_000 } = opts;
  const verifiedAt = new Date().toISOString();
  const checks: VerificationCheck[] = [];
  const notChecked: string[] = ["internal upstream server code outside the MCP boundary"];

  // 1. Config readability
  if (!existsSync(entry.configPath)) {
    checks.push({
      id: "config-readable",
      label: "Agent configuration readable",
      status: "fail",
      detail: `configuration file not found: ${entry.configPath}`,
    });
    return {
      serverId,
      serverName: entry.name,
      agentId: entry.agentId,
      configPath: entry.configPath,
      status: "UNKNOWN",
      reason: "configuration file is missing or unreadable",
      verifiedAt,
      liveChecked: false,
      checks,
      notChecked,
    };
  }
  checks.push({
    id: "config-readable",
    label: "Agent configuration readable",
    status: "pass",
    detail: entry.configPath,
  });

  // 2. Transport support
  const transportAdapter = defaultTransportRegistry.get(entry.transport);
  if (!transportAdapter.supportedForProtection) {
    // Allow remote Streamable HTTP / SSE to qualify ONLY when routed through a live loopback Pincullis gateway.
    const isRemoteRouted =
      (entry.transport === "streamable-http" || entry.transport === "sse") &&
      Boolean(entry.behindPincullis && entry.endpoint && isLoopbackGatewayUrl(entry.endpoint));
    if (!isRemoteRouted) {
      checks.push({
        id: "transport-supported",
        label: "MCP transport enforcement support",
        status: "fail",
        detail: `transport "${entry.transport}" is direct/unrouted (UNPROTECTED); route through pincullis proxy-${entry.transport === "sse" ? "sse" : "http"}`,
        rule: "transport.unsupported",
      });
      return {
        serverId,
        serverName: entry.name,
        agentId: entry.agentId,
        configPath: entry.configPath,
        status: "UNPROTECTED",
        reason: `direct ${entry.transport} endpoint is not routed through a Pincullis remote gateway`,
        verifiedAt,
        liveChecked: false,
        checks,
        notChecked,
      };
    }
    checks.push({
      id: "transport-supported",
      label: "MCP transport enforcement support",
      status: "pass",
      detail: `${entry.transport} routed through loopback Pincullis remote gateway`,
    });
  } else {
    checks.push({
      id: "transport-supported",
      label: "MCP transport enforcement support",
      status: "pass",
      detail: "stdio proxy enforcement supported",
    });
  }

  // 3. Gateway routing check (must invoke `pincullis run`)
  if (!entry.behindPincullis) {
    checks.push({
      id: "gateway-routed",
      label: "Routed through Pincullis gateway",
      status: "fail",
      detail: "server is launched directly without `pincullis run` (direct upstream bypass)",
      rule: "gateway.unrouted",
    });
    return {
      serverId,
      serverName: entry.name,
      agentId: entry.agentId,
      configPath: entry.configPath,
      status: "UNPROTECTED",
      reason: "server is not routed behind `pincullis run`",
      verifiedAt,
      liveChecked: false,
      checks,
      notChecked,
    };
  }
  checks.push({
    id: "gateway-routed",
    label: "Routed through Pincullis gateway",
    status: "pass",
    detail: "configured with `pincullis run`",
  });

  // 4. Launch pinning check
  const upCmd = entry.upstreamCommand ?? entry.command ?? "";
  const upArgs = entry.upstreamArgs ?? [];
  const unpinned = staticUnpinnedReason(upCmd, upArgs);
  if (unpinned) {
    checks.push({
      id: "launch-pinned",
      label: "Upstream launch pinned",
      status: "fail",
      detail: unpinned,
      rule: "launch.unpinned",
    });
  } else {
    checks.push({
      id: "launch-pinned",
      label: "Upstream launch pinned",
      status: "pass",
      detail: `pinned command: ${upCmd}`,
    });
  }

  // 5. Manifest validation
  let manifest: Manifest | undefined;
  let manifestServerName = entry.manifestServer;
  if (!entry.manifestPath || !existsSync(entry.manifestPath)) {
    checks.push({
      id: "manifest-valid",
      label: "Manifest valid",
      status: "fail",
      detail: entry.manifestPath ? `manifest missing: ${entry.manifestPath}` : "no manifest path specified in `pincullis run` args",
      rule: "manifest.missing",
    });
  } else {
    try {
      manifest = loadManifest(entry.manifestPath);
      if (!manifestServerName) {
        manifestServerName = Object.hasOwn(manifest.servers, entry.name)
          ? entry.name
          : Object.keys(manifest.servers)[0];
      }
      if (!manifestServerName || !Object.hasOwn(manifest.servers, manifestServerName)) {
        checks.push({
          id: "manifest-valid",
          label: "Manifest valid",
          status: "fail",
          detail: `server "${entry.name}" not declared in manifest ${entry.manifestPath}`,
          rule: "manifest.server-missing",
        });
        manifest = undefined;
      } else {
        checks.push({
          id: "manifest-valid",
          label: "Manifest valid",
          status: "pass",
          detail: `${entry.manifestPath} (server: ${manifestServerName})`,
        });
      }
    } catch (e) {
      checks.push({
        id: "manifest-valid",
        label: "Manifest valid",
        status: "fail",
        detail: e instanceof Error ? e.message : String(e),
        rule: "manifest.invalid",
      });
    }
  }

  // 6. Lockfile verification
  let lockOk = false;
  if (manifest && manifestServerName) {
    try {
      const lock = readLock(manifest);
      const launchProb = launchProblem(lock, manifestServerName, manifest.servers[manifestServerName], manifest.dir);
      if (launchProb) {
        checks.push({
          id: "lock-valid",
          label: "Lockfile & executable integrity valid",
          status: "fail",
          detail: launchProb.message,
          rule: launchProb.rule,
        });
      } else {
        lockOk = true;
        checks.push({
          id: "lock-valid",
          label: "Lockfile & executable integrity valid",
          status: "pass",
          detail: `lock v${lock.version} matches launch & executable integrity`,
        });
      }
    } catch (e) {
      checks.push({
        id: "lock-valid",
        label: "Lockfile & executable integrity valid",
        status: "fail",
        detail: e instanceof Error ? e.message : String(e),
        rule: "lock.invalid",
      });
    }
  } else {
    checks.push({
      id: "lock-valid",
      label: "Lockfile & executable integrity valid",
      status: "skipped",
      detail: "skipped because manifest validation failed",
    });
  }

  // 7. Enforcement probe (runs real decide() against declared path_args)
  let enforcementOk = true;
  if (manifest && manifestServerName) {
    const srvCfg = manifest.servers[manifestServerName];
    const pathTool = Object.entries(srvCfg.tools).find(([, tp]) => tp.path_args.length > 0);
    if (pathTool) {
      const [toolName, tp] = pathTool;
      const probe = decide(
        tp,
        `servers.${manifestServerName}.tools.${toolName}`,
        { [tp.path_args[0]]: "../pincullis-verify-escape" },
        manifest.dir,
        [manifest.file],
      );
      if ("block" in probe) {
        checks.push({
          id: "enforcement-probe",
          label: "Policy enforcement probe",
          status: "pass",
          detail: `traversal probe blocked by ${probe.block.rule}`,
        });
      } else {
        enforcementOk = false;
        checks.push({
          id: "enforcement-probe",
          label: "Policy enforcement probe",
          status: "fail",
          detail: `traversal probe was unexpectedly allowed for ${toolName}`,
          rule: "policy.enforcement-failed",
        });
      }
    } else {
      checks.push({
        id: "enforcement-probe",
        label: "Policy enforcement probe",
        status: "pass",
        detail: "default-deny active (no path_args tools declared)",
      });
    }
  } else {
    enforcementOk = false;
    checks.push({
      id: "enforcement-probe",
      label: "Policy enforcement probe",
      status: "skipped",
      detail: "manifest unavailable",
    });
  }

  // 8. Live tool-definition verification against upstream server
  let liveChecked = false;
  let liveOk = false;
  let liveTools: ToolDef[] | undefined;
  if (live && manifest && lockOk) {
    let timer: NodeJS.Timeout | undefined;
    try {
      const result = await Promise.race([
        verifyWithTools(manifest),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error(`live verification timed out after ${timeoutMs}ms`)), timeoutMs);
        }),
      ]);
      const problems = result.problems;
      if (manifestServerName && Array.isArray(result.toolsByServer[manifestServerName])) {
        liveTools = result.toolsByServer[manifestServerName];
      }
      liveChecked = true;
      if (problems.length === 0) {
        liveOk = true;
        checks.push({
          id: "live-verify",
          label: "Live tool-definition verification",
          status: "pass",
          detail: "live MCP tool definitions match lockfile",
        });
      } else {
        checks.push({
          id: "live-verify",
          label: "Live tool-definition verification",
          status: "fail",
          detail: problems.map((p) => `${p.tool}: ${p.message}`).join("; "),
          rule: problems[0].rule,
        });
      }
    } catch (e) {
      liveChecked = true;
      checks.push({
        id: "live-verify",
        label: "Live tool-definition verification",
        status: "fail",
        detail: e instanceof Error ? e.message : String(e),
        rule: "live-verify.failed",
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
  } else {
    notChecked.push("live tool definitions against lockfile (pass live=true / click Verify Now)");
    checks.push({
      id: "live-verify",
      label: "Live tool-definition verification",
      status: "skipped",
      detail: live ? "skipped because manifest/lock failed" : "not executed in static check",
    });
  }

  // Determine honest 4-state status
  let status: DesktopProtectionStatus;
  let reason: string;
  if (!manifest || !lockOk || !enforcementOk) {
    status = "PARTIALLY_PROTECTED";
    const firstFail = checks.find((c) => c.status === "fail");
    reason = firstFail ? firstFail.detail : "gateway route configured, but required verification checks are incomplete";
  } else if (unpinned) {
    status = "PARTIALLY_PROTECTED";
    reason = `launch is unpinned: ${unpinned}`;
  } else if (!liveChecked) {
    status = "PARTIALLY_PROTECTED";
    reason = "routed behind Pincullis with valid manifest & lockfile; run live Verify Now for full PROTECTED status";
  } else if (!liveOk) {
    status = "UNPROTECTED";
    const firstFail = checks.find((c) => c.id === "live-verify");
    reason = `live verification failed: ${firstFail?.detail ?? "tool mismatch"}`;
  } else {
    status = "PROTECTED";
    reason = "gateway route, pinning, manifest, lockfile, enforcement probe, and live verification all passed";
  }

  return {
    serverId,
    serverName: entry.name,
    agentId: entry.agentId,
    configPath: entry.configPath,
    status,
    reason,
    verifiedAt,
    liveChecked,
    checks,
    notChecked,
    ...(liveTools ? { liveTools } : {}),
  };
}
