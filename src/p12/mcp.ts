import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parse } from "yaml";
import { manifestSchema } from "../manifest.js";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { applyOwnerOnlyPermissions } from "../platform.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { redactArgs, redactUrl, staticUnpinnedReason } from "../scan.js";
import { defaultTransportRegistry, type TransportRegistry } from "./transports.js";
import type {
  DesktopSettings,
  DesktopState,
  DiscoveredToolInfo,
  McpCategory,
  McpTransportType,
  StoredMcpServerEntry,
} from "./types.js";
import { DesktopBackendError, UNSAFE_OBJECT_KEYS } from "./types.js";

export function defaultDesktopSettings(): DesktopSettings {
  return {
    theme: "system",
    minimizeToTray: true,
    autoCheckUpdates: false,
    firstRunCompleted: false,
    firstRunStep: 0,
    selectedAgentIds: [],
    extraScanPaths: [],
    defaultPolicyPreset: "strict",
  };
}

export function defaultDesktopState(): DesktopState {
  return {
    schemaVersion: 1,
    settings: defaultDesktopSettings(),
    customAgents: [],
    manualServers: [],
    lastVerificationByServer: {},
  };
}

/** Ensures a stable deterministic ID for a server based on agent, config path, and name. */
export function buildServerId(agentId: string, configPath: string | undefined, name: string): string {
  const key = `${agentId}::${configPath ?? "manual"}::${name}`;
  return `srv-${sha256Hex(key).slice(0, 12)}`;
}

/**
 * Infers one of the 9 MCP categories from server name, command/args, endpoint, and discovered tools.
 * Never assumes fixed tool definitions; only provides UI categorization and policy guidance.
 */
export function inferMcpCategory(input: {
  name: string;
  command?: string;
  args?: string[];
  endpoint?: string;
  tools?: DiscoveredToolInfo[];
}): McpCategory {
  const toolText = (input.tools ?? []).map((t) => `${t.name} ${t.description}`).join(" ");
  const text = [input.name, input.command ?? "", ...(input.args ?? []), input.endpoint ?? "", toolText]
    .join(" ")
    .toLowerCase();

  if (/(server-filesystem|filesystem|\bfs\b|read_text_file|write_file|list_directory|directory_tree)/.test(text)) {
    return "filesystem";
  }
  if (/(playwright|puppeteer|browser|selenium|chromedriver|webview|navigate_page)/.test(text)) {
    return "browser";
  }
  if (/(postgres|postgresql|mysql|sqlite|mariadb|mongodb|redis|supabase|database|\bsql\b|query_db)/.test(text)) {
    return "database";
  }
  if (/(github|pull_request|create_issue|octokit|server-github)/.test(text)) {
    return "github";
  }
  if (/(server-git|\bgit\b|git_status|git_diff|git_commit|git_log)/.test(text)) {
    return "git";
  }
  if (/(aws|gcp|azure|kubernetes|k8s|docker|terraform|cloudflare|vercel|s3_bucket|cloud)/.test(text)) {
    return "cloud";
  }
  if (/(terminal|shell|exec_command|run_command|bash-mcp|command-line|powershell)/.test(text)) {
    return "terminal";
  }
  if (input.endpoint || /(http|https|openapi|rest.?api|graphql|fetch|axios|server-fetch)/.test(text)) {
    return "api-http";
  }
  return "custom";
}

export interface ImportedServerPreview {
  name: string;
  agentId: string;
  category: McpCategory;
  transport: McpTransportType;
  command?: string;
  argsRedacted?: string[];
  rawArgs?: string[];
  endpoint?: string;
  envKeys: string[];
  pinned: boolean;
  supportedForProtection: boolean;
  duplicate: boolean;
  warnings: string[];
  errors: string[];
}

export interface ImportConfigurationResult {
  format: "json" | "yaml";
  dryRun: boolean;
  sourcePath?: string;
  servers: ImportedServerPreview[];
  validCount: number;
  invalidCount: number;
  duplicateCount: number;
  warnings: string[];
  errors: string[];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function importMcpConfiguration(
  input: {
    content?: string;
    filePath?: string;
    format?: "auto" | "json" | "yaml";
    agentId?: string;
    dryRun?: boolean;
  },
  existingNames: Set<string> = new Set(),
  transports: TransportRegistry = defaultTransportRegistry,
): ImportConfigurationResult {
  let raw = input.content;
  let sourcePath: string | undefined;
  if (!raw && input.filePath) {
    sourcePath = resolve(input.filePath);
    if (!existsSync(sourcePath)) {
      throw new DesktopBackendError("IMPORT_NOT_FOUND", "import.missing-file", `configuration file not found: ${sourcePath}`);
    }
    try {
      raw = safeReadFileNoFollow(sourcePath, { allowDarwinSystemRoots: true, maxBytes: 5 * 1024 * 1024 });
    } catch (e) {
      throw new DesktopBackendError("IMPORT_READ_FAILED", "import.unreadable", `cannot read configuration file safely: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (!raw || raw.trim().length === 0) {
    throw new DesktopBackendError("IMPORT_EMPTY", "import.empty", "provide configuration content or a filePath");
  }

  let fmt: "json" | "yaml";
  if (input.format === "json" || input.format === "yaml") {
    fmt = input.format;
  } else if (sourcePath && /\.ya?ml$/i.test(sourcePath)) {
    fmt = "yaml";
  } else if (raw.trimStart().startsWith("{")) {
    fmt = "json";
  } else {
    fmt = "yaml";
  }

  const agentId = input.agentId ?? "custom";
  const servers: ImportedServerPreview[] = [];
  const topWarnings: string[] = [];
  const topErrors: string[] = [];
  const seenLocal = new Set<string>();

  const pushEntry = (name: string, obj: Record<string, unknown>, fromYamlManifest: boolean) => {
    const lower = name.toLowerCase();
    const duplicate = seenLocal.has(lower) || existingNames.has(lower);
    seenLocal.add(lower);

    const warnings: string[] = [];
    const errors: string[] = [];
    if (duplicate) warnings.push(`duplicate server name "${name}"`);

    const envKeys = fromYamlManifest
      ? (Array.isArray(obj.env_allow) ? obj.env_allow.map((k) => String(k)) : [])
      : (isPlainObject(obj.env) ? Object.keys(obj.env).filter((k) => !UNSAFE_OBJECT_KEYS.has(k)).sort() : []);

    let transport: McpTransportType = "unknown";
    if (fromYamlManifest) {
      transport = "stdio";
    } else {
      const declared = typeof obj.type === "string" ? obj.type.toLowerCase() : typeof obj.transport === "string" ? obj.transport.toLowerCase() : "";
      if (declared === "stdio") transport = "stdio";
      else if (declared === "streamable-http" || declared === "http" || declared === "streamablehttp") transport = "streamable-http";
      else if (declared === "sse") transport = "sse";
      else if (typeof obj.command === "string") transport = "stdio";
      else if (typeof obj.url === "string" || typeof obj.serverUrl === "string" || typeof obj.endpoint === "string") {
        const u = String(obj.url ?? obj.serverUrl ?? obj.endpoint).toLowerCase();
        transport = u.includes("/sse") ? "sse" : "streamable-http";
      }
    }

    const command = typeof obj.command === "string" ? obj.command : undefined;
    const rawArgs = Array.isArray(obj.args) ? obj.args.map((a) => String(a)) : [];
    const rawEndpoint =
      typeof obj.url === "string"
        ? obj.url
        : typeof obj.serverUrl === "string"
          ? obj.serverUrl
          : typeof obj.endpoint === "string"
            ? obj.endpoint
            : undefined;

    const adapter = transports.get(transport);
    const val = adapter.validateConfig({
      transport,
      command,
      args: rawArgs,
      endpoint: rawEndpoint,
      envKeys,
    });
    warnings.push(...val.warnings);
    errors.push(...val.errors);

    const argsRedacted = transport === "stdio" ? redactArgs(rawArgs).redacted : undefined;
    const endpoint = rawEndpoint ? redactUrl(rawEndpoint).redacted : undefined;
    const pinned = transport === "stdio" && command ? !staticUnpinnedReason(command, rawArgs) : false;

    servers.push({
      name,
      agentId,
      category: inferMcpCategory({ name, command, args: rawArgs, endpoint }),
      transport,
      command,
      argsRedacted,
      rawArgs: transport === "stdio" ? rawArgs : undefined,
      endpoint,
      envKeys,
      pinned,
      supportedForProtection: adapter.supportedForProtection,
      duplicate,
      warnings,
      errors,
    });
  };

  if (fmt === "json") {
    let parsed: unknown;
    try {
      parsed = safeJsonParse(raw);
    } catch (e) {
      topErrors.push(`invalid JSON syntax: ${e instanceof Error ? e.message : String(e)}`);
      return {
        format: "json",
        dryRun: input.dryRun ?? true,
        sourcePath,
        servers: [],
        validCount: 0,
        invalidCount: 0,
        duplicateCount: 0,
        warnings: topWarnings,
        errors: topErrors,
      };
    }
    if (!isPlainObject(parsed)) {
      topErrors.push("JSON configuration root must be an object");
    } else {
      const container = isPlainObject(parsed.mcpServers)
        ? parsed.mcpServers
        : isPlainObject(parsed.servers)
          ? parsed.servers
          : isPlainObject(parsed.mcp) && isPlainObject((parsed.mcp as Record<string, unknown>).servers)
            ? ((parsed.mcp as Record<string, unknown>).servers as Record<string, unknown>)
            : undefined;
      if (!container) {
        topErrors.push("JSON configuration must contain an `mcpServers` or `servers` object");
      } else {
        for (const [name, entry] of Object.entries(container)) {
          if (UNSAFE_OBJECT_KEYS.has(name)) {
            topWarnings.push(`ignored unsafe key "${name}"`);
            continue;
          }
          if (!isPlainObject(entry)) {
            topErrors.push(`server entry "${name}" is not a JSON object`);
            continue;
          }
          pushEntry(name, entry, false);
        }
      }
    }
  } else {
    let parsed: unknown;
    try {
      parsed = parse(raw);
    } catch (e) {
      topErrors.push(`invalid YAML syntax: ${e instanceof Error ? e.message : String(e)}`);
      return {
        format: "yaml",
        dryRun: input.dryRun ?? true,
        sourcePath,
        servers: [],
        validCount: 0,
        invalidCount: 0,
        duplicateCount: 0,
        warnings: topWarnings,
        errors: topErrors,
      };
    }
    const check = manifestSchema.safeParse(parsed);
    if (!check.success) {
      for (const issue of check.error.issues) {
        topErrors.push(`${issue.path.join(".") || "root"}: ${issue.message}`);
      }
    } else {
      for (const [name, cfg] of Object.entries(check.data.servers)) {
        pushEntry(name, cfg as unknown as Record<string, unknown>, true);
      }
    }
  }

  const validCount = servers.filter((s) => s.errors.length === 0).length;
  const invalidCount = servers.filter((s) => s.errors.length > 0).length;
  const duplicateCount = servers.filter((s) => s.duplicate).length;

  return {
    format: fmt,
    dryRun: input.dryRun ?? true,
    sourcePath,
    servers,
    validCount,
    invalidCount,
    duplicateCount,
    warnings: topWarnings,
    errors: topErrors,
  };
}

export class DesktopStateStore {
  readonly stateFile: string;

  constructor(readonly stateDir: string) {
    this.stateFile = join(resolve(stateDir), "state.json");
  }

  ensureDir(): void {
    const dir = dirname(this.stateFile);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
      applyOwnerOnlyPermissions(dir, 0o700, true);
    }
  }

  load(): DesktopState {
    if (!existsSync(this.stateFile)) return defaultDesktopState();
    try {
      const raw = safeReadFileNoFollow(this.stateFile, { rejectHardlinks: true, allowDarwinSystemRoots: true });
      const parsed = safeJsonParse(raw);
      if (!isPlainObject(parsed)) return defaultDesktopState();
      const base = defaultDesktopState();
      const settings = isPlainObject(parsed.settings) ? { ...base.settings, ...(parsed.settings as Partial<DesktopSettings>) } : base.settings;
      const customAgents = Array.isArray(parsed.customAgents) ? parsed.customAgents : [];
      const manualServers = Array.isArray(parsed.manualServers) ? (parsed.manualServers as StoredMcpServerEntry[]) : [];
      const lastVerificationByServer = isPlainObject(parsed.lastVerificationByServer)
        ? (parsed.lastVerificationByServer as DesktopState["lastVerificationByServer"])
        : {};
      const lastVerifiedToolsByServer = isPlainObject(parsed.lastVerifiedToolsByServer)
        ? (parsed.lastVerifiedToolsByServer as DesktopState["lastVerifiedToolsByServer"])
        : {};
      return {
        schemaVersion: 1,
        settings,
        customAgents: customAgents as DesktopState["customAgents"],
        manualServers,
        lastVerificationByServer,
        lastVerifiedToolsByServer,
        lastDiscoveryAt: typeof parsed.lastDiscoveryAt === "string" ? parsed.lastDiscoveryAt : undefined,
        emergencyShutdown: Boolean(parsed.emergencyShutdown),
        emergencyReason: typeof parsed.emergencyReason === "string" ? parsed.emergencyReason : undefined,
        revokedServerIds: Array.isArray(parsed.revokedServerIds)
          ? parsed.revokedServerIds.filter((x): x is string => typeof x === "string")
          : [],
      };
    } catch {
      return defaultDesktopState();
    }
  }

  save(state: DesktopState): void {
    this.ensureDir();
    safeAtomicWriteNoFollow(
      this.stateFile,
      JSON.stringify(state, null, 2) + "\n",
      0o600,
      { rejectHardlinks: true, allowDarwinSystemRoots: true },
    );
  }
}
