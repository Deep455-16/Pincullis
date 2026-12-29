import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { parse, stringify } from "yaml";
import { manifestSchema, type ToolPolicy } from "../manifest.js";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { decide, matchesPolicyGlob } from "../policy.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { staticUnpinnedReason } from "../scan.js";
import { inferMcpCategory } from "./mcp.js";
import type {
  DiscoveredToolInfo,
  McpCategory,
  PolicyConflict,
  PolicyHistoryEntry,
  PolicyPresetId,
  PolicyValidationResult,
  VisualServerPolicy,
  VisualToolPolicy,
} from "./types.js";
import { DesktopBackendError } from "./types.js";

const DEFAULT_DENY_PATHS = ["**/.ssh/**", "**/.env", "**/.env.*", "**/id_rsa*", "**/*.pem", "**/credentials*"];
const BROAD_PATH_GLOBS = new Set(["/", "/**", "/*", "**", "*", "~", "~/**"]);
const SENSITIVE_ENV_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)/i;
const PATH_ARG_NAMES = new Set(["path", "paths", "file", "filepath", "file_path", "source", "destination", "dest", "dir", "directory", "folder", "target", "root"]);
const URL_ARG_NAMES = new Set(["url", "uri", "endpoint", "href", "host", "target_url"]);

export const INTERACTIVE_APPROVALS_NOTE =
  "Interactive call-holding approvals are enforced via ApprovalBroker when attached (default DENY on timeout, single-use request-bound hash). Tools with approval.required: true fail closed if no broker is attached.";

export function categoryPolicyLimitations(category: McpCategory): string[] {
  switch (category) {
    case "database":
      return [
        "Database read-only/strict presets emit a real lexical SQL tokenizer policy (semantic.sql) blocking stacked queries, comments bypass, writable CTEs, DDL, and destructive operations. Complex dialect-specific SQL stored procedures remain fail-closed / limited.",
      ];
    case "github":
    case "git":
      return [
        "Repository, branch, and PR restrictions rely on tool-level rules and arg_rules regexes over discovered argument names; verify actual tool schemas before relying on granular filters.",
      ];
    case "terminal":
      return [
        "Shell/terminal MCP servers can execute arbitrary commands inside the upstream process. Keep high-risk execution tools denied unless strictly required and combine with OS sandboxing where available.",
      ];
    case "browser":
      return [
        "Browser automation enforces URL/host rules only for declared url_args. In-page navigation initiated by scripts cannot be inspected by the stdio gateway alone.",
      ];
    case "cloud":
      return [
        "Cloud SDK calls use the upstream server's credentials. Restrict env_allow to the minimum required variables and deny destructive tools.",
      ];
    case "filesystem":
      return [
        "Filesystem rules enforce canonical realpath checks, deny-overrides-allow, traversal/symlink blocking, protected control-file blocking, and macOS /tmp ↔ /private/tmp normalization.",
      ];
    default:
      return [
        "Policy enforcement covers declared path_args, url_args, args, arg_rules, and env_allow. Internal upstream behavior outside the MCP boundary requires OS sandboxing where supported.",
      ];
  }
}

function classifyAccessLevel(tool: DiscoveredToolInfo): VisualToolPolicy["accessLevel"] {
  if (tool.riskHint === "destructive" || tool.riskHint === "exec") return "destructive";
  if (tool.riskHint === "write") return "write";
  if (tool.riskHint === "read") return "read";
  return "custom";
}

function shouldEnableToolForPreset(tool: DiscoveredToolInfo, preset: PolicyPresetId): boolean {
  if (preset === "read-only") {
    return tool.riskHint === "read";
  }
  if (preset === "strict") {
    return tool.riskHint === "read";
  }
  if (preset === "balanced") {
    return tool.riskHint !== "destructive" && tool.riskHint !== "exec";
  }
  if (preset === "development") {
    return tool.riskHint !== "destructive";
  }
  return true;
}

export interface GeneratePolicyInput {
  serverName: string;
  command: string;
  args?: string[];
  envAllow?: string[];
  category?: McpCategory;
  preset?: PolicyPresetId;
  workspacePaths?: string[];
  denyPaths?: string[];
  allowHosts?: string[];
  denyHosts?: string[];
  tools?: DiscoveredToolInfo[];
}

export interface GeneratedPolicyResult {
  visual: VisualServerPolicy;
  yaml: string;
  validation: PolicyValidationResult;
}

export function generatePolicyFromPreset(input: GeneratePolicyInput): GeneratedPolicyResult {
  const preset: PolicyPresetId = input.preset ?? "strict";
  const category =
    input.category ??
    inferMcpCategory({
      name: input.serverName,
      command: input.command,
      args: input.args ?? [],
      tools: input.tools ?? [],
    });

  const baseAllowPaths =
    input.workspacePaths && input.workspacePaths.length > 0
      ? input.workspacePaths.map((p) => (p.includes("*") ? p : `${p.replace(/[\\/]+$/, "")}/**`))
      : [];
  const baseDenyPaths = [...new Set([...DEFAULT_DENY_PATHS, ...(input.denyPaths ?? [])])];
  const baseAllowHosts = [...new Set(input.allowHosts ?? [])];
  const baseDenyHosts = [...new Set(input.denyHosts ?? [])];

  const visualTools: VisualToolPolicy[] = (input.tools ?? []).map((t) => {
    const enabled = shouldEnableToolForPreset(t, preset);
    const pathArgs = t.inputSchemaKeys.filter((k) => PATH_ARG_NAMES.has(k.toLowerCase()));
    const urlArgs = t.inputSchemaKeys.filter((k) => URL_ARG_NAMES.has(k.toLowerCase()));
    const extraArgs = t.inputSchemaKeys.filter((k) => !pathArgs.includes(k) && !urlArgs.includes(k));
    const allowPaths = pathArgs.length > 0 ? [...baseAllowPaths] : [];
    const denyPaths = pathArgs.length > 0 ? [...baseDenyPaths] : [];
    const allowHosts = urlArgs.length > 0 ? [...baseAllowHosts] : [];
    const denyHosts = urlArgs.length > 0 ? [...baseDenyHosts] : [];
    const argRules: VisualToolPolicy["argRules"] =
      category === "database" && (preset === "read-only" || preset === "strict") && extraArgs.some((k) => /query|sql/i.test(k))
        ? Object.fromEntries(
            extraArgs
              .filter((k) => /query|sql/i.test(k))
              .map((k) => [
                k,
                {
                  type: "string" as const,
                  deny_patterns: ["\\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE)\\b"],
                },
              ]),
          )
        : undefined;

    return {
      name: t.name,
      description: t.description,
      enabled,
      accessLevel: enabled ? classifyAccessLevel(t) : "denied",
      pathArgs,
      urlArgs,
      args: extraArgs,
      allowPaths,
      denyPaths,
      allowHosts,
      denyHosts,
      ...(argRules ? { argRules } : {}),
    };
  });

  const envAllow = [...new Set((input.envAllow ?? []).filter((k) => preset !== "strict" || !SENSITIVE_ENV_RE.test(k)))];
  const sandboxMode: VisualServerPolicy["sandboxMode"] =
    preset === "strict" || preset === "read-only" ? "required" : "auto";
  const sandboxNetwork: VisualServerPolicy["sandboxNetwork"] =
    preset === "strict" || preset === "read-only"
      ? baseAllowHosts.length > 0
        ? "auto"
        : "deny"
      : "auto";

  const visual: VisualServerPolicy = {
    serverName: input.serverName,
    command: input.command,
    args: input.args ?? [],
    envAllow,
    category,
    preset,
    sandboxMode,
    sandboxNetwork,
    tools: visualTools,
    interactiveApprovalsSupported: false,
    interactiveApprovalsNote: INTERACTIVE_APPROVALS_NOTE,
    categoryLimitations: categoryPolicyLimitations(category),
  };

  const yaml = visualPolicyToManifestYaml(visual);
  const validation = validatePolicyYaml(yaml);
  return { visual, yaml, validation };
}

export function visualPolicyToManifestYaml(visual: VisualServerPolicy): string {
  const tools: Record<string, Record<string, unknown>> = {};
  for (const t of visual.tools) {
    if (!t.enabled) continue; // default: deny handles omitted tools fail-closed
    const entry: Record<string, unknown> = {};
    if (t.pathArgs.length > 0) entry.path_args = t.pathArgs;
    if (t.urlArgs.length > 0) entry.url_args = t.urlArgs;
    if (t.args.length > 0) entry.args = t.args;
    if (t.argRules && Object.keys(t.argRules).length > 0) entry.arg_rules = t.argRules;
    if (visual.category === "database" && (visual.preset === "read-only" || visual.preset === "strict")) {
      const sqlArg = t.args.find((k) => /query|sql/i.test(k));
      if (sqlArg) {
        entry.semantic = {
          sql: {
            arg: sqlArg,
            mode: "read-only",
            allow_multi_statement: false,
            allow_ddl: false,
            allow_transactions: false,
          },
        };
      }
    }
    if (t.allowPaths.length > 0 || t.allowHosts.length > 0) {
      entry.allow = {
        ...(t.allowPaths.length > 0 ? { paths: t.allowPaths } : {}),
        ...(t.allowHosts.length > 0 ? { hosts: t.allowHosts } : {}),
      };
    }
    if (t.denyPaths.length > 0 || t.denyHosts.length > 0) {
      entry.deny = {
        ...(t.denyPaths.length > 0 ? { paths: t.denyPaths } : {}),
        ...(t.denyHosts.length > 0 ? { hosts: t.denyHosts } : {}),
      };
    }
    tools[t.name] = entry;
  }

  const manifestObj = {
    version: 1,
    default: "deny",
    servers: {
      [visual.serverName]: {
        command: visual.command,
        args: visual.args,
        env_allow: visual.envAllow,
        ...(visual.sandboxMode || visual.sandboxNetwork
          ? {
              sandbox: {
                mode: visual.sandboxMode ?? "auto",
                network: visual.sandboxNetwork ?? "auto",
              },
            }
          : {}),
        ...(visual.preset === "strict" || visual.preset === "balanced" || visual.preset === "read-only"
          ? { response_inspection: { mode: "redact" } }
          : {}),
        tools,
      },
    },
  };
  return stringify(manifestObj);
}

export function validatePolicyYaml(yamlText: string, baseDir: string = process.cwd()): PolicyValidationResult {
  const schemaErrors: string[] = [];
  const conflicts: PolicyConflict[] = [];
  const warnings: string[] = [];

  let raw: unknown;
  try {
    raw = parse(yamlText);
  } catch (e) {
    return {
      valid: false,
      schemaErrors: [`YAML syntax error: ${e instanceof Error ? e.message : String(e)}`],
      conflicts: [],
      warnings: [],
    };
  }

  const parsed = manifestSchema.safeParse(raw);
  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      schemaErrors.push(`${issue.path.join(".") || "root"}: ${issue.message}`);
    }
    return { valid: false, schemaErrors, conflicts, warnings };
  }

  const manifest = parsed.data;
  for (const [serverName, srv] of Object.entries(manifest.servers)) {
    const unpinned = staticUnpinnedReason(srv.command, srv.args);
    if (unpinned) {
      conflicts.push({
        severity: "high",
        rule: "launch.unpinned",
        message: `Server "${serverName}" launch is unpinned: ${unpinned}`,
        remediation: "Pin exact executable path or package version (e.g., pkg@1.2.3).",
      });
    }

    for (const envName of srv.env_allow) {
      if (SENSITIVE_ENV_RE.test(envName)) {
        conflicts.push({
          severity: "medium",
          rule: "policy.sensitive-env-allow",
          message: `Server "${serverName}" exposes potentially sensitive env var "${envName}" in env_allow.`,
          remediation: "Confirm this variable is strictly required by the upstream server.",
        });
      }
    }

    for (const [toolName, toolPol] of Object.entries(srv.tools)) {
      const tp: ToolPolicy = toolPol;
      if (tp.path_args.length > 0 && tp.allow.paths.length === 0) {
        conflicts.push({
          severity: "low",
          rule: "policy.empty-allow-paths",
          tool: toolName,
          message: `Tool "${toolName}" declares path_args with empty allow.paths (all calls will be denied fail-closed).`,
          remediation: "Add the minimum required workspace directory glob if this tool should be usable.",
        });
      }
      if (tp.url_args.length > 0 && tp.allow.hosts.length === 0) {
        conflicts.push({
          severity: "low",
          rule: "policy.empty-allow-hosts",
          tool: toolName,
          message: `Tool "${toolName}" declares url_args with empty allow.hosts (all URL calls will be denied fail-closed).`,
          remediation: "Add explicit allowed hostnames if this tool needs network access.",
        });
      }
      for (const glob of tp.allow.paths) {
        if (BROAD_PATH_GLOBS.has(glob.trim())) {
          conflicts.push({
            severity: "high",
            rule: "policy.broad-allow-path",
            tool: toolName,
            message: `Tool "${toolName}" allows overly broad path glob "${glob}".`,
            remediation: "Restrict allow.paths to a dedicated workspace directory.",
          });
        }
      }
      if (tp.allow.hosts.some((h) => h.trim() === "*")) {
        conflicts.push({
          severity: "high",
          rule: "policy.broad-allow-host",
          tool: toolName,
          message: `Tool "${toolName}" allows wildcard host "*".`,
          remediation: "List exact allowed hostnames instead of '*'.",
        });
      }
      for (const allowGlob of tp.allow.paths) {
        for (const denyGlob of tp.deny.paths) {
          if (allowGlob.trim().toLowerCase() === denyGlob.trim().toLowerCase()) {
            conflicts.push({
              severity: "medium",
              rule: "policy.deny-overrides-allow",
              tool: toolName,
              message: `Tool "${toolName}" lists "${allowGlob}" in both allow.paths and deny.paths (deny always wins).`,
              remediation: "Remove the redundant allow.paths entry or narrow the rule.",
            });
          } else if (matchesPolicyGlob(denyGlob, allowGlob.replace(/\/\*\*$/, "/.env"), baseDir, baseDir, "i")) {
            warnings.push(`Tool "${toolName}": deny rule "${denyGlob}" overrides sensitive matches inside "${allowGlob}".`);
          }
        }
      }
      for (const allowHost of tp.allow.hosts) {
        if (tp.deny.hosts.some((d) => d.trim().toLowerCase() === allowHost.trim().toLowerCase())) {
          conflicts.push({
            severity: "medium",
            rule: "policy.deny-overrides-allow-host",
            tool: toolName,
            message: `Tool "${toolName}" lists host "${allowHost}" in both allow.hosts and deny.hosts (deny always wins).`,
            remediation: "Remove the conflicting host entry.",
          });
        }
      }
      if (tp.arg_rules) {
        for (const [argName, ar] of Object.entries(tp.arg_rules)) {
          if (ar.pattern) {
            try {
              new RegExp(ar.pattern);
            } catch {
              schemaErrors.push(`servers.${serverName}.tools.${toolName}.arg_rules.${argName}.pattern: invalid regular expression`);
            }
          }
          for (const dp of ar.deny_patterns ?? []) {
            try {
              new RegExp(dp);
            } catch {
              schemaErrors.push(`servers.${serverName}.tools.${toolName}.arg_rules.${argName}.deny_patterns: invalid regular expression "${dp}"`);
            }
          }
        }
      }
      // Smoke-test traversal denial using authoritative policy.ts engine.
      if (tp.path_args.length > 0) {
        const probe = decide(tp, `servers.${serverName}.tools.${toolName}`, { [tp.path_args[0]]: "../pincullis-probe" }, baseDir);
        if (!("block" in probe)) {
          conflicts.push({
            severity: "high",
            rule: "policy.traversal-not-blocked",
            tool: toolName,
            message: `Tool "${toolName}" failed traversal probe.`,
            remediation: "Ensure path_args are properly enforced.",
          });
        }
      }
    }
  }

  return {
    valid: schemaErrors.length === 0,
    schemaErrors,
    conflicts,
    warnings,
    yaml: yamlText,
  };
}

interface PolicySnapshotFile extends PolicyHistoryEntry {
  content: string;
}

export class PolicyHistoryStore {
  readonly historyDir: string;

  constructor(stateDir: string) {
    this.historyDir = join(resolve(stateDir), "policy-history");
  }

  private ensureDir(): void {
    if (!existsSync(this.historyDir)) {
      mkdirSync(this.historyDir, { recursive: true });
      applyOwnerOnlyPermissions(this.historyDir, 0o700, true);
    }
  }

  recordSnapshot(manifestPath: string, content: string, reason: string, preset?: PolicyPresetId): PolicyHistoryEntry {
    this.ensureDir();
    const resolved = resolve(manifestPath);
    const snapshotId = `pol-${Date.now()}-${randomBytes(4).toString("hex")}`;
    const sha256 = sha256Hex(content);
    let serverNames: string[] = [];
    try {
      const parsed = manifestSchema.safeParse(parse(content));
      if (parsed.success) serverNames = Object.keys(parsed.data.servers);
    } catch {
      serverNames = [];
    }
    const entry: PolicySnapshotFile = {
      snapshotId,
      createdAt: new Date().toISOString(),
      manifestPath: resolved,
      sha256,
      preset,
      serverNames,
      reason,
      content,
    };
    const file = join(this.historyDir, `${snapshotId}.json`);
    safeAtomicWriteNoFollow(file, JSON.stringify(entry, null, 2) + "\n", 0o600, {
      rejectHardlinks: true,
      allowDarwinSystemRoots: true,
    });
    const { content: _omit, ...meta } = entry;
    void _omit;
    return meta;
  }

  list(manifestPath?: string): PolicyHistoryEntry[] {
    if (!existsSync(this.historyDir)) return [];
    const target = manifestPath ? resolve(manifestPath) : undefined;
    const out: PolicyHistoryEntry[] = [];
    for (const file of readdirSync(this.historyDir).sort().reverse()) {
      if (!file.endsWith(".json")) continue;
      try {
        const raw = safeReadFileNoFollow(join(this.historyDir, file), {
          rejectHardlinks: true,
          allowDarwinSystemRoots: true,
        });
        const parsed = safeJsonParse(raw) as Partial<PolicySnapshotFile>;
        if (!parsed.snapshotId || !parsed.manifestPath || !parsed.sha256 || typeof parsed.content !== "string") continue;
        if (sha256Hex(parsed.content) !== parsed.sha256) continue;
        if (target && parsed.manifestPath !== target) continue;
        out.push({
          snapshotId: parsed.snapshotId,
          createdAt: parsed.createdAt ?? "",
          manifestPath: parsed.manifestPath,
          sha256: parsed.sha256,
          preset: parsed.preset,
          serverNames: Array.isArray(parsed.serverNames) ? parsed.serverNames : [],
          reason: parsed.reason ?? "",
        });
      } catch {
        // skip unreadable/tampered snapshot entry
      }
    }
    return out;
  }

  getSnapshotContent(snapshotId: string): PolicySnapshotFile {
    if (!/^pol-[0-9]+-[a-f0-9]+$/.test(snapshotId)) {
      throw new DesktopBackendError("INVALID_SNAPSHOT_ID", "policy.invalid-snapshot", `invalid snapshot id "${snapshotId}"`);
    }
    const file = join(this.historyDir, `${snapshotId}.json`);
    if (!existsSync(file)) {
      throw new DesktopBackendError("SNAPSHOT_NOT_FOUND", "policy.snapshot-missing", `policy snapshot "${snapshotId}" not found`);
    }
    const raw = safeReadFileNoFollow(file, { rejectHardlinks: true, allowDarwinSystemRoots: true });
    const parsed = safeJsonParse(raw) as PolicySnapshotFile;
    if (typeof parsed.content !== "string" || sha256Hex(parsed.content) !== parsed.sha256) {
      throw new DesktopBackendError("SNAPSHOT_CORRUPT", "policy.snapshot-integrity", `policy snapshot "${snapshotId}" failed integrity check`);
    }
    return parsed;
  }

  savePolicyWithHistory(manifestPath: string, yamlText: string, reason: string, preset?: PolicyPresetId): PolicyHistoryEntry {
    const resolved = resolve(manifestPath);
    const validation = validatePolicyYaml(yamlText);
    if (!validation.valid) {
      throw new DesktopBackendError(
        "POLICY_INVALID",
        "policy.validation-failed",
        `policy validation failed: ${validation.schemaErrors.join("; ")}`,
        { schemaErrors: validation.schemaErrors, conflicts: validation.conflicts },
      );
    }
    // Back up existing manifest before overwriting.
    if (existsSync(resolved)) {
      try {
        const previous = safeReadFileNoFollow(resolved, { allowDarwinSystemRoots: true });
        this.recordSnapshot(resolved, previous, `Backup before: ${reason}`);
      } catch {
        // Continue only if we can snapshot or file is brand new? Fail closed on unreadable existing file.
        throw new DesktopBackendError("POLICY_BACKUP_FAILED", "policy.backup-failed", `could not back up existing manifest at ${resolved}`);
      }
    }
    safeAtomicWriteNoFollow(resolved, yamlText, 0o600, { allowDarwinSystemRoots: true });
    return this.recordSnapshot(resolved, yamlText, reason, preset);
  }

  rollback(manifestPath: string, snapshotId: string): PolicyHistoryEntry {
    const resolved = resolve(manifestPath);
    const snap = this.getSnapshotContent(snapshotId);
    if (snap.manifestPath !== resolved) {
      throw new DesktopBackendError(
        "SNAPSHOT_MISMATCH",
        "policy.snapshot-mismatch",
        `snapshot "${snapshotId}" belongs to "${snap.manifestPath}", not "${resolved}"`,
      );
    }
    return this.savePolicyWithHistory(resolved, snap.content, `Rollback to ${snapshotId}`, snap.preset);
  }
}
