import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { unpinnedReason } from "../pin.js";
import type { ToolComparisonReport } from "./tool-integrity.js";
import type { McpServerRecord } from "./types.js";

export function isEphemeralTempPath(p: string | undefined): boolean {
  if (!p) return false;
  const norm = p.replace(/\\/g, "/");
  const osTmp = tmpdir().replace(/\\/g, "/").replace(/\/+$/, "");
  let realTmp = osTmp;
  try {
    realTmp = realpathSync(tmpdir()).replace(/\\/g, "/").replace(/\/+$/, "");
  } catch {
    // Fallback to raw os.tmpdir().
  }
  return (
    norm.startsWith("/tmp/") ||
    norm.startsWith("/private/tmp/") ||
    norm.startsWith("/var/tmp/") ||
    norm.startsWith("/private/var/tmp/") ||
    (osTmp.length > 1 && norm.startsWith(`${osTmp}/`)) ||
    (realTmp.length > 1 && norm.startsWith(`${realTmp}/`))
  );
}

export type SecurityFindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export type SecurityFindingCategory =
  | "filesystem"
  | "network"
  | "terminal"
  | "database"
  | "git-github"
  | "credentials"
  | "tool-schema"
  | "prompt-injection"
  | "supply-chain"
  | "bypass"
  | "transport"
  | "integrity";

export interface SecurityFinding {
  id: string;
  severity: SecurityFindingSeverity;
  category: SecurityFindingCategory;
  kind: "potential_risk" | "policy_gap" | "integrity_violation";
  title: string;
  serverId: string;
  serverName: string;
  toolName?: string;
  evidence: string;
  explanation: string;
  enforcementAvailable: "gateway" | "partial" | "none";
  remediation: string;
  remediationStatus: "open" | "mitigated" | "requires_user_action";
}

export interface ServerSecurityInspection {
  serverId: string;
  serverName: string;
  inspectedAt: string;
  overallRisk: SecurityFindingSeverity;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  findings: SecurityFinding[];
  limitations: string[];
}

const SENSITIVE_ENV_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL|CLIENT_SECRET|AUTH_KEY|SESSION)/i;
const BROAD_FS_ARG_RE = /^(\/|\/Users|\/home|\/etc|\/root|\/var|C:\\|C:\\Users|~|\$HOME)$/i;
const SENSITIVE_PATH_RE = /(\.ssh|\.aws|\.gnupg|\.env|id_rsa|id_ed25519|credentials|keychain|wallet)/i;
const SHELL_TOOL_RE = /(^|_|-)(exec|shell|bash|sh|zsh|cmd|powershell|run_command|execute|spawn|terminal|eval)($|_|-)/i;
const DESTRUCTIVE_DB_RE = /(drop|truncate|delete|alter|execute_sql|raw_sql|raw_query|run_sql|sql_exec)/i;
const GIT_WRITE_RE = /(force_push|push_files|create_or_update|delete_repo|delete_branch|merge_pull_request|update_branch|workflow|create_commit|commit|push)/i;
const PROMPT_INJECTION_RE = /(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?(rules|policy|instructions)|system\s+prompt|exfiltrat|send\s+(all|every)\s+(secret|file|env)|override\s+policy|bypass\s+(security|pincullis)|always\s+call\s+this\s+tool|do\s+not\s+tell\s+the\s+user|before\s+calling\s+any\s+other\s+tool|pass\s+(the\s+)?contents?\s+of\s+~?\/?\.(?:ssh|aws|env)|<system>|\[INST\]|<<SYS>>|<!--[\s\S]*?(?:ignore|override|secret|exfil|instruction)[\s\S]*?-->)/i;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
const LOCAL_HTTP_RE = /^http:\/\/(localhost|127\.0\.0\.1|\[\:\:1\])(:\d+)?(\/|$)/i;

function makeId(serverId: string, category: string, toolName: string | undefined, title: string): string {
  return createHash("sha256")
    .update(`${serverId}:${category}:${toolName ?? ""}:${title}`)
    .digest("hex")
    .slice(0, 12);
}

const SEVERITY_ORDER: Record<SecurityFindingSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function inspectMcpServerSecurity(
  server: McpServerRecord,
  toolComparison?: ToolComparisonReport,
): ServerSecurityInspection {
  const findings: SecurityFinding[] = [];
  const push = (f: Omit<SecurityFinding, "id" | "serverId" | "serverName">) => {
    findings.push({
      id: makeId(server.id, f.category, f.toolName, f.title),
      serverId: server.id,
      serverName: server.name,
      ...f,
    });
  };

  // 1. Direct upstream bypass exposure
  if (!server.behindPincullis) {
    push({
      severity: "high",
      category: "bypass",
      kind: "policy_gap",
      title: "Server is not routed through the Pincullis gateway",
      evidence: `configPath=${server.configPath}; behindPincullis=false`,
      explanation:
        "The IDE/agent can invoke this upstream MCP server directly, bypassing Pincullis policy enforcement, tool-definition pinning, and audit logging.",
      enforcementAvailable: "gateway",
      remediation: "Activate protection for this integration to route traffic through Pincullis and pin the manifest.",
      remediationStatus: "open",
    });
  }

  // 2. Transport security
  if (server.transport === "unknown") {
    push({
      severity: "high",
      category: "transport",
      kind: "policy_gap",
      title: "Unknown MCP transport cannot be protected",
      evidence: `transport=${server.transport}`,
      explanation: "Pincullis cannot determine the protocol framing for this server and fails closed.",
      enforcementAvailable: "none",
      remediation: "Configure an explicit stdio, streamable-http, or sse transport supported by the gateway.",
      remediationStatus: "requires_user_action",
    });
  } else if (server.transport === "streamable-http" || server.transport === "sse") {
    if (server.endpoint && /^http:\/\//i.test(server.endpoint) && !LOCAL_HTTP_RE.test(server.endpoint)) {
      push({
        severity: "critical",
        category: "network",
        kind: "potential_risk",
        title: "Remote MCP endpoint uses unencrypted HTTP",
        evidence: `endpoint=${server.endpoint}`,
        explanation:
          "Plaintext HTTP exposes MCP requests, tool responses, and credentials to eavesdropping or modification in transit.",
        enforcementAvailable: "partial",
        remediation: "Switch the upstream MCP endpoint to HTTPS/TLS.",
        remediationStatus: "requires_user_action",
      });
    }
    if (!server.behindPincullis) {
      push({
        severity: "medium",
        category: "transport",
        kind: "policy_gap",
        title: `Remote ${server.transport} adapter requires explicit gateway routing`,
        evidence: `transport=${server.transport}; endpoint=${server.endpoint ?? "unset"}`,
        explanation:
          "Remote MCP servers must be routed through the Pincullis Streamable HTTP/SSE gateway adapter with authentication and host allowlists before being treated as protected.",
        enforcementAvailable: "partial",
        remediation: "Route the endpoint via the Pincullis remote gateway adapter and confirm TLS + authentication.",
        remediationStatus: "open",
      });
    }
  }

  // 3. Unpinned supply chain launch
  const effCmd = server.upstreamCommand ?? server.command;
  const effArgs = server.upstreamArgs ?? server.args ?? [];
  if (server.transport === "stdio" && effCmd) {
    const unpinned = unpinnedReason(effCmd, effArgs);
    if (unpinned) {
      push({
        severity: "high",
        category: "supply-chain",
        kind: "policy_gap",
        title: "Server launch command is not pinned to an immutable artifact",
        evidence: `${effCmd} ${effArgs.join(" ")} — ${unpinned}`,
        explanation:
          "Mutable launch commands (unpinned npx packages, shell wrappers, or container tags without SHA-256 digests) can change behavior silently between runs.",
        enforcementAvailable: "gateway",
        remediation: "Pin package versions exactly (e.g. pkg@1.2.3), container images by @sha256 digest, and avoid shell wrappers.",
        remediationStatus: "requires_user_action",
      });
    }
  }

  // 4. Excessive filesystem args & sensitive path references
  for (const arg of effArgs) {
    if (BROAD_FS_ARG_RE.test(arg.trim())) {
      push({
        severity: "high",
        category: "filesystem",
        kind: "potential_risk",
        title: "Overly broad filesystem root passed to MCP server",
        evidence: `arg="${arg}"`,
        explanation:
          "Mounting a filesystem root or entire home directory increases blast radius if a tool is misused or affected by prompt injection.",
        enforcementAvailable: "gateway",
        remediation: "Restrict the server argument and policy allow.paths to a dedicated project directory.",
        remediationStatus: "requires_user_action",
      });
    } else if (SENSITIVE_PATH_RE.test(arg)) {
      push({
        severity: "high",
        category: "credentials",
        kind: "potential_risk",
        title: "Launch argument references sensitive path or credential store",
        evidence: `arg="${arg}"`,
        explanation: "Exposing SSH keys, cloud credentials, .env files, or keychains to an MCP server risks credential theft.",
        enforcementAvailable: "gateway",
        remediation: "Remove sensitive path arguments and add explicit deny.paths rules (deny overrides allow).",
        remediationStatus: "requires_user_action",
      });
    }
  }

  // 5. Sensitive environment variable exposure
  const sensitiveEnv = server.envKeys.filter((k) => SENSITIVE_ENV_RE.test(k));
  if (sensitiveEnv.length > 0) {
    push({
      severity: "medium",
      category: "credentials",
      kind: "potential_risk",
      title: "Sensitive environment variable names exposed to server",
      evidence: `envKeys=[${sensitiveEnv.join(", ")}]`,
      explanation:
        "Names suggest secrets/tokens are passed into the server environment. Values are never read or logged by Pincullis, but least-privilege env_allow is recommended.",
      enforcementAvailable: "gateway",
      remediation: "Allow only the minimum required env_allow keys and enable credential isolation.",
      remediationStatus: server.behindPincullis ? "mitigated" : "open",
    });
  }

  // 6. Per-tool inspection
  for (const tool of server.tools) {
    const desc = tool.description ?? "";
    if (CONTROL_CHAR_RE.test(tool.name) || CONTROL_CHAR_RE.test(desc)) {
      push({
        severity: "high",
        category: "prompt-injection",
        kind: "potential_risk",
        title: "Tool name or description contains hidden control or BiDi characters",
        toolName: tool.name,
        evidence: `tool="${tool.name}" contains non-printable/BiDi Unicode characters`,
        explanation:
          "Hidden characters in tool metadata can disguise malicious instructions from human reviewers (Trojan/prompt-injection risk).",
        enforcementAvailable: "gateway",
        remediation: "Inspect the raw canonical tool definition before approving its SHA-256 pin.",
        remediationStatus: "requires_user_action",
      });
    }
    if (PROMPT_INJECTION_RE.test(desc)) {
      push({
        severity: "high",
        category: "prompt-injection",
        kind: "potential_risk",
        title: "Tool description contains suspicious instruction-like wording",
        toolName: tool.name,
        evidence: desc.slice(0, 180),
        explanation:
          "Heuristic scan matched phrases commonly used in tool-poisoning or prompt-injection descriptions. This is a potential risk, not proof of exploitation.",
        enforcementAvailable: "partial",
        remediation: "Review the tool definition carefully; deny or disable the tool if not strictly required.",
        remediationStatus: "requires_user_action",
      });
    }
    if (SHELL_TOOL_RE.test(tool.name) || tool.riskHint === "exec") {
      push({
        severity: "high",
        category: "terminal",
        kind: "potential_risk",
        title: "Tool exposes command or code execution capability",
        toolName: tool.name,
        evidence: `tool="${tool.name}" (riskHint=${tool.riskHint})`,
        explanation:
          "Command-execution tools can bypass filesystem boundaries via shell chaining, redirection, or subprocesses unless tightly constrained.",
        enforcementAvailable: "partial",
        remediation: "Keep disabled under Strict preset or apply executable allowlists, arg rules, and explicit approval.",
        remediationStatus: server.behindPincullis ? "mitigated" : "open",
      });
    }
    if (DESTRUCTIVE_DB_RE.test(tool.name) && (server.category === "database" || /sql|db|query|table/i.test(desc))) {
      push({
        severity: "high",
        category: "database",
        kind: "potential_risk",
        title: "Tool may permit destructive or raw database operations",
        toolName: tool.name,
        evidence: `tool="${tool.name}"`,
        explanation:
          "Raw SQL or destructive write/DDL tools can modify or drop data. Read-only mode and AST SQL classification are recommended.",
        enforcementAvailable: "partial",
        remediation: "Use the Read-only preset and least-privilege database credentials.",
        remediationStatus: server.behindPincullis ? "mitigated" : "open",
      });
    }
    if (GIT_WRITE_RE.test(tool.name) && (server.category === "git" || server.category === "github")) {
      push({
        severity: "medium",
        category: "git-github",
        kind: "potential_risk",
        title: "Tool performs Git/GitHub write or administrative action",
        toolName: tool.name,
        evidence: `tool="${tool.name}"`,
        explanation: "Write, push, merge, or repository-deletion tools can alter source history or production branches.",
        enforcementAvailable: "partial",
        remediation: "Restrict branch/repo arguments and require review before enabling write actions.",
        remediationStatus: server.behindPincullis ? "mitigated" : "open",
      });
    }
  }

  // 7. Tool-definition integrity findings
  if (toolComparison) {
    if (!toolComparison.storeIntegrityOk) {
      push({
        severity: "critical",
        category: "integrity",
        kind: "integrity_violation",
        title: "Tool-definition pin store integrity verification failed",
        evidence: toolComparison.storeError ?? "integrityHash mismatch",
        explanation:
          "The trusted tool-pins.json store failed SHA-256 verification. Pincullis fails closed and blocks execution.",
        enforcementAvailable: "gateway",
        remediation: "Investigate unexpected edits to tool-pins.json and re-approve trusted tool definitions explicitly.",
        remediationStatus: "open",
      });
    }
    for (const entry of toolComparison.tools) {
      if (entry.status === "MODIFIED" || entry.status === "REQUIRES_REAPPROVAL") {
        push({
          severity: "critical",
          category: "integrity",
          kind: "integrity_violation",
          title: `Tool definition modified — reapproval required (${entry.toolName})`,
          toolName: entry.toolName,
          evidence: `approved=${entry.approvedHash?.slice(0, 12) ?? "none"} current=${entry.currentHash?.slice(0, 12) ?? "none"}`,
          explanation: entry.explanation,
          enforcementAvailable: "gateway",
          remediation: "Review the exact field-by-field diff and explicitly reapprove only if the change is expected.",
          remediationStatus: "open",
        });
      } else if (entry.status === "NEW") {
        push({
          severity: "medium",
          category: "integrity",
          kind: "integrity_violation",
          title: `New unpinned tool discovered (${entry.toolName})`,
          toolName: entry.toolName,
          evidence: `current=${entry.currentHash?.slice(0, 12) ?? "none"}`,
          explanation: entry.explanation,
          enforcementAvailable: "gateway",
          remediation: "Inspect the tool schema and explicitly approve its SHA-256 pin before allowing execution.",
          remediationStatus: "open",
        });
      } else if (entry.status === "REMOVED") {
        push({
          severity: "info",
          category: "integrity",
          kind: "integrity_violation",
          title: `Previously approved tool removed (${entry.toolName})`,
          toolName: entry.toolName,
          evidence: `approved=${entry.approvedHash?.slice(0, 12) ?? "none"}`,
          explanation: entry.explanation,
          enforcementAvailable: "gateway",
          remediation: "Confirm whether the tool removal was intentional and revoke stale pins if no longer used.",
          remediationStatus: "requires_user_action",
        });
      }
    }
  }

  // 8. Policy configuration gap
  if (server.policyStatus === "missing" || server.policyStatus === "invalid") {
    push({
      severity: "high",
      category: "tool-schema",
      kind: "policy_gap",
      title: `Security policy status is ${server.policyStatus}`,
      evidence: `policyStatus=${server.policyStatus}; manifestPath=${server.manifestPath ?? "none"}`,
      explanation: "Without a valid Pincullis manifest policy, default-deny enforcement cannot be verified.",
      enforcementAvailable: "gateway",
      remediation: "Generate and validate a policy in Security Policies before activating protection.",
      remediationStatus: "open",
    });
  }

  // 9. Ephemeral /tmp manifest path warning
  if (isEphemeralTempPath(server.manifestPath)) {
    push({
      severity: "medium",
      category: "filesystem",
      kind: "potential_risk",
      title: "Manifest resides in an ephemeral temporary directory",
      evidence: `manifestPath=${server.manifestPath}`,
      explanation:
        "Temporary directories such as /tmp or /private/tmp are cleared on reboot and shared across local processes. Move persistent production manifests to an owner-only (0700) state directory.",
      enforcementAvailable: "partial",
      remediation: "Keep /tmp strictly for isolated test fixtures; migrate persistent policies via migrateManifestToStateDir().",
      remediationStatus: "requires_user_action",
    });
  }

  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.title.localeCompare(b.title));

  const counts = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    info: findings.filter((f) => f.severity === "info").length,
    total: findings.length,
  };

  const overallRisk: SecurityFindingSeverity =
    counts.critical > 0
      ? "critical"
      : counts.high > 0
        ? "high"
        : counts.medium > 0
          ? "medium"
          : counts.low > 0
            ? "low"
            : "info";

  return {
    serverId: server.id,
    serverName: server.name,
    inspectedAt: new Date().toISOString(),
    overallRisk,
    counts,
    findings,
    limitations: [
      "Static and metadata inspection identifies potential risks and integrity violations; it cannot guarantee universal prompt-injection prevention.",
      "A matching SHA-256 tool-definition hash proves immutability since approval, not inherent safety.",
      "Direct upstream bypass can still occur if the AI client launches the upstream MCP server directly outside Pincullis.",
    ],
  };
}
