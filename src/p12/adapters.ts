import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { safeJsonParse, sha256Hex } from "../p9/types.js";
import { protect, unprotect, type ProtectResult, type UnprotectResult } from "../protect.js";
import { safeReadFileNoFollow, SafeFsError } from "../safefs.js";
import { parsePincullisWrapper, redactArgs, redactUrl, staticUnpinnedReason } from "../scan.js";
import type {
  AgentId,
  AgentRecord,
  CustomAgentDefinition,
  DiscoveredConfigFile,
  McpTransportType,
} from "./types.js";
import { UNSAFE_OBJECT_KEYS } from "./types.js";

export interface AdapterContext {
  platform?: NodeJS.Platform;
  home?: string;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

export interface RawDiscoveredServerEntry {
  name: string;
  agentId: AgentId;
  configPath: string;
  configHash: string;
  transport: McpTransportType;
  command?: string;
  args?: string[];
  upstreamCommand?: string;
  upstreamArgs?: string[];
  endpoint?: string;
  cwd?: string;
  envKeys: string[];
  behindPincullis: boolean;
  pinned: boolean;
  manifestPath?: string;
  manifestServer?: string;
  warnings: string[];
}

export interface ReadServersResult {
  config: DiscoveredConfigFile;
  servers: RawDiscoveredServerEntry[];
}

export interface MigrationOptions {
  configPath: string;
  serverName: string;
  manifestPath?: string;
  lock?: boolean;
  verify?: boolean;
  cliPath?: string;
  cwd?: string;
}

export interface RollbackOptions {
  configPath: string;
  serverName: string;
  backupId?: string;
  dryRun?: boolean;
  cwd?: string;
}

export interface AgentAdapter {
  readonly id: AgentId;
  readonly displayName: string;
  readonly supportedPlatforms: NodeJS.Platform[];
  readonly supportedTransports: McpTransportType[];
  readonly configFormat: "json-mcpServers" | "json-servers" | "custom-json";
  readonly rootKey?: string;
  readonly custom: boolean;
  readonly knownLimitations: string[];
  configLocations(ctx: AdapterContext): string[];
  detectInstallation(ctx: AdapterContext): { installed: boolean; evidence: string };
  discoverConfigs(ctx: AdapterContext): DiscoveredConfigFile[];
  readServers(configPath: string): ReadServersResult;
  previewMigration(opts: MigrationOptions): Promise<ProtectResult>;
  activateProtection(opts: MigrationOptions): Promise<ProtectResult>;
  rollbackConfiguration(opts: RollbackOptions): Promise<UnprotectResult>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function uniquePaths(paths: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const p of paths) {
    const key = process.platform === "win32" ? p.toLowerCase() : p;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

function safeFileExists(p: string): boolean {
  try {
    return existsSync(p) && statSync(p).isFile();
  } catch {
    return false;
  }
}

function safeDirExists(p: string): boolean {
  try {
    return existsSync(p) && statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function detectRawTransport(entry: Record<string, unknown>): McpTransportType {
  const declared = typeof entry.type === "string" ? entry.type.toLowerCase() : typeof entry.transport === "string" ? entry.transport.toLowerCase() : "";
  if (declared === "stdio") return "stdio";
  if (declared === "streamable-http" || declared === "http" || declared === "streamablehttp") return "streamable-http";
  if (declared === "sse") return "sse";
  if (typeof entry.command === "string") return "stdio";
  if (typeof entry.url === "string" || typeof entry.serverUrl === "string" || typeof entry.endpoint === "string") {
    const urlStr = String(entry.url ?? entry.serverUrl ?? entry.endpoint).toLowerCase();
    return urlStr.includes("/sse") ? "sse" : "streamable-http";
  }
  return "unknown";
}

function extractServersObject(
  parsed: Record<string, unknown>,
  configFormat: AgentAdapter["configFormat"],
  rootKey?: string,
): { container: Record<string, unknown> | undefined; warnings: string[] } {
  const warnings: string[] = [];
  if (rootKey && isPlainObject(parsed[rootKey])) {
    return { container: parsed[rootKey] as Record<string, unknown>, warnings };
  }
  if (isPlainObject(parsed.mcpServers)) {
    return { container: parsed.mcpServers as Record<string, unknown>, warnings };
  }
  if (isPlainObject(parsed.servers)) {
    return { container: parsed.servers as Record<string, unknown>, warnings };
  }
  if (isPlainObject(parsed.mcp) && isPlainObject((parsed.mcp as Record<string, unknown>).servers)) {
    return { container: (parsed.mcp as Record<string, unknown>).servers as Record<string, unknown>, warnings };
  }
  if (configFormat === "json-servers" && Object.keys(parsed).length === 0) {
    return { container: {}, warnings };
  }
  if (Object.keys(parsed).length > 0) {
    warnings.push("configuration file does not contain a recognized mcpServers or servers object");
  }
  return { container: undefined, warnings };
}

function readJsonAgentServers(adapter: AgentAdapter, configPath: string): ReadServersResult {
  const resolved = resolve(configPath);
  const warnings: string[] = [];
  if (!existsSync(resolved)) {
    return {
      config: {
        path: resolved,
        exists: false,
        readable: false,
        serverCount: 0,
        warnings: [],
        configFormat: adapter.configFormat,
      },
      servers: [],
    };
  }

  let raw: string;
  try {
    raw = safeReadFileNoFollow(resolved, { allowDarwinSystemRoots: true, maxBytes: 5 * 1024 * 1024 });
  } catch (e) {
    const code = e instanceof SafeFsError ? e.rule : ((e as NodeJS.ErrnoException)?.code ?? "UNKNOWN");
    return {
      config: {
        path: resolved,
        exists: true,
        readable: false,
        parseError: `cannot read config file safely (${code}): ${e instanceof Error ? e.message : String(e)}`,
        serverCount: 0,
        warnings: [`security, permission, or I/O error reading ${resolved}`],
        configFormat: adapter.configFormat,
      },
      servers: [],
    };
  }

  const configHash = sha256Hex(raw);
  let parsed: unknown;
  try {
    parsed = safeJsonParse(raw);
  } catch (e) {
    return {
      config: {
        path: resolved,
        exists: true,
        readable: true,
        parseError: `invalid JSON: ${e instanceof Error ? e.message : String(e)}`,
        configHash,
        serverCount: 0,
        warnings: ["corrupted JSON configuration"],
        configFormat: adapter.configFormat,
      },
      servers: [],
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      config: {
        path: resolved,
        exists: true,
        readable: true,
        parseError: "configuration root must be a JSON object",
        configHash,
        serverCount: 0,
        warnings: [],
        configFormat: adapter.configFormat,
      },
      servers: [],
    };
  }

  const { container, warnings: containerWarnings } = extractServersObject(parsed, adapter.configFormat, adapter.rootKey);
  warnings.push(...containerWarnings);
  if (!container) {
    return {
      config: {
        path: resolved,
        exists: true,
        readable: true,
        configHash,
        serverCount: 0,
        warnings,
        configFormat: adapter.configFormat,
      },
      servers: [],
    };
  }

  const servers: RawDiscoveredServerEntry[] = [];
  const seenNames = new Set<string>();
  for (const [name, value] of Object.entries(container)) {
    if (UNSAFE_OBJECT_KEYS.has(name)) {
      warnings.push(`ignored unsafe server key "${name}"`);
      continue;
    }
    const lower = name.toLowerCase();
    const serverWarnings: string[] = [];
    if (seenNames.has(lower)) {
      serverWarnings.push(`duplicate server name "${name}" (case-insensitive collision)`);
    }
    seenNames.add(lower);

    if (!isPlainObject(value)) {
      serverWarnings.push(`server entry "${name}" is not a JSON object`);
      servers.push({
        name,
        agentId: adapter.id,
        configPath: resolved,
        configHash,
        transport: "unknown",
        envKeys: [],
        behindPincullis: false,
        pinned: false,
        warnings: serverWarnings,
      });
      continue;
    }

    const transport = detectRawTransport(value);
    const envKeys = isPlainObject(value.env)
      ? Object.keys(value.env).filter((k) => !UNSAFE_OBJECT_KEYS.has(k)).sort()
      : [];
    const command = typeof value.command === "string" ? value.command : undefined;
    const args = Array.isArray(value.args) ? value.args.map((a) => String(a)) : [];
    const cwd = typeof value.cwd === "string" ? value.cwd : undefined;
    const rawEndpoint =
      typeof value.url === "string"
        ? value.url
        : typeof value.serverUrl === "string"
          ? value.serverUrl
          : typeof value.endpoint === "string"
            ? value.endpoint
            : undefined;

    if (transport === "stdio" && !command) {
      serverWarnings.push("stdio server entry is missing command");
    }

    let behindPincullis = false;
    let upstreamCommand = command;
    let upstreamArgs = args;
    let manifestPath: string | undefined;
    let manifestServer: string | undefined;

    if (transport === "stdio" && command) {
      const wrapped = parsePincullisWrapper(command, args);
      if (wrapped) {
        if (wrapped.mode === "run") {
          behindPincullis = true;
          if (wrapped.upstream) {
            upstreamCommand = wrapped.upstream[0];
            upstreamArgs = wrapped.upstream.slice(1);
          }
          manifestPath = wrapped.manifestArg
            ? (wrapped.manifestArg.startsWith("/") || /^[A-Za-z]:[\\/]/.test(wrapped.manifestArg)
                ? wrapped.manifestArg
                : resolve(dirname(resolved), wrapped.manifestArg))
            : undefined;
        } else {
          serverWarnings.push("server uses `pincullis learn` (observe-only, NOT enforced)");
        }
      }
      const { hasSecretArg } = redactArgs(args);
      if (hasSecretArg) {
        serverWarnings.push("inline credential detected in server arguments (redacted)");
      }
    }

    let endpoint: string | undefined;
    if (rawEndpoint) {
      const redacted = redactUrl(rawEndpoint);
      endpoint = redacted.redacted;
      if (redacted.hasCredentials) {
        serverWarnings.push("endpoint URL contains credentials (redacted)");
      }
      if (redacted.isInsecureHttp) {
        serverWarnings.push("endpoint uses insecure http:// transport");
      }
    }

    const pinned =
      transport === "stdio" && upstreamCommand
        ? !staticUnpinnedReason(upstreamCommand, upstreamArgs)
        : false;

    servers.push({
      name,
      agentId: adapter.id,
      configPath: resolved,
      configHash,
      transport,
      command,
      args: transport === "stdio" && command ? redactArgs(args).redacted : undefined,
      upstreamCommand,
      upstreamArgs,
      endpoint,
      cwd,
      envKeys,
      behindPincullis,
      pinned,
      manifestPath,
      manifestServer,
      warnings: serverWarnings,
    });
  }

  return {
    config: {
      path: resolved,
      exists: true,
      readable: true,
      configHash,
      serverCount: servers.length,
      warnings,
      configFormat: adapter.configFormat,
    },
    servers,
  };
}

class BaseJsonAgentAdapter implements AgentAdapter {
  readonly custom: boolean;
  readonly rootKey?: string;

  constructor(
    readonly id: AgentId,
    readonly displayName: string,
    readonly supportedPlatforms: NodeJS.Platform[],
    readonly supportedTransports: McpTransportType[],
    readonly configFormat: "json-mcpServers" | "json-servers" | "custom-json",
    readonly knownLimitations: string[],
    private readonly locateFn: (ctx: AdapterContext) => string[],
    private readonly installFn: (ctx: AdapterContext) => { installed: boolean; evidence: string },
    options: { custom?: boolean; rootKey?: string } = {},
  ) {
    this.custom = options.custom ?? false;
    this.rootKey = options.rootKey;
  }

  configLocations(ctx: AdapterContext): string[] {
    return uniquePaths(this.locateFn(ctx));
  }

  detectInstallation(ctx: AdapterContext): { installed: boolean; evidence: string } {
    return this.installFn(ctx);
  }

  discoverConfigs(ctx: AdapterContext): DiscoveredConfigFile[] {
    const out: DiscoveredConfigFile[] = [];
    for (const loc of this.configLocations(ctx)) {
      if (existsSync(loc)) {
        out.push(this.readServers(loc).config);
      }
    }
    return out;
  }

  readServers(configPath: string): ReadServersResult {
    return readJsonAgentServers(this, configPath);
  }

  async previewMigration(opts: MigrationOptions): Promise<ProtectResult> {
    return protect({
      configPath: opts.configPath,
      serverName: opts.serverName,
      manifestPath: opts.manifestPath,
      cwd: opts.cwd,
      cliPath: opts.cliPath,
      lock: opts.lock ?? true,
      verify: opts.verify ?? false,
      dryRun: true,
      yes: true,
    });
  }

  async activateProtection(opts: MigrationOptions): Promise<ProtectResult> {
    return protect({
      configPath: opts.configPath,
      serverName: opts.serverName,
      manifestPath: opts.manifestPath,
      cwd: opts.cwd,
      cliPath: opts.cliPath,
      lock: opts.lock ?? true,
      verify: opts.verify ?? false,
      dryRun: false,
      yes: true,
    });
  }

  async rollbackConfiguration(opts: RollbackOptions): Promise<UnprotectResult> {
    return unprotect({
      configPath: opts.configPath,
      serverName: opts.serverName,
      backupId: opts.backupId,
      cwd: opts.cwd,
      dryRun: opts.dryRun ?? false,
      yes: true,
    });
  }
}

export class AgentAdapterRegistry {
  private readonly adapters = new Map<string, AgentAdapter>();

  constructor() {
    this.registerBuiltIns();
  }

  private registerBuiltIns(): void {
    this.register(
      new BaseJsonAgentAdapter(
        "antigravity",
        "Google Antigravity",
        ["darwin", "win32", "linux"],
        ["stdio", "streamable-http", "sse"],
        "json-mcpServers",
        [
          "Antigravity must be restarted or its MCP servers reloaded after configuration migration for changes to take effect.",
          "Remote HTTP/SSE entries remain UNSUPPORTED / UNPROTECTED until remote MCP transport adapters are implemented.",
        ],
        (ctx) => {
          const home = ctx.home ?? homedir();
          const env = ctx.env ?? process.env;
          const plat = ctx.platform ?? process.platform;
          const paths = [
            join(home, ".gemini", "config", "mcp_config.json"),
            join(home, ".gemini", "antigravity", "mcp_config.json"),
          ];
          if (plat === "win32" && env.APPDATA) {
            paths.push(join(env.APPDATA, "Antigravity", "mcp_config.json"));
          }
          return paths;
        },
        (ctx) => {
          const home = ctx.home ?? homedir();
          const plat = ctx.platform ?? process.platform;
          if (plat === "darwin" && safeDirExists("/Applications/Antigravity.app")) {
            return { installed: true, evidence: "/Applications/Antigravity.app" };
          }
          const cfgDir = join(home, ".gemini", "antigravity");
          if (safeDirExists(cfgDir)) return { installed: true, evidence: cfgDir };
          const sharedCfg = join(home, ".gemini", "config", "mcp_config.json");
          if (safeFileExists(sharedCfg)) return { installed: true, evidence: sharedCfg };
          return { installed: false, evidence: "no standard Antigravity installation or config directory detected" };
        },
      ),
    );

    this.register(
      new BaseJsonAgentAdapter(
        "cursor",
        "Cursor",
        ["darwin", "win32", "linux"],
        ["stdio", "streamable-http", "sse"],
        "json-mcpServers",
        [
          "Project-scoped .cursor/mcp.json files override global settings; protect both if used.",
          "Reload Cursor MCP servers after applying changes.",
        ],
        (ctx) => {
          const home = ctx.home ?? homedir();
          const cwd = ctx.cwd ?? process.cwd();
          return [
            join(home, ".cursor", "mcp.json"),
            join(cwd, ".cursor", "mcp.json"),
          ];
        },
        (ctx) => {
          const home = ctx.home ?? homedir();
          const plat = ctx.platform ?? process.platform;
          if (plat === "darwin" && safeDirExists("/Applications/Cursor.app")) {
            return { installed: true, evidence: "/Applications/Cursor.app" };
          }
          const dotCursor = join(home, ".cursor");
          if (safeDirExists(dotCursor)) return { installed: true, evidence: dotCursor };
          return { installed: false, evidence: "no standard Cursor installation or ~/.cursor directory detected" };
        },
      ),
    );

    this.register(
      new BaseJsonAgentAdapter(
        "claude-desktop",
        "Claude Desktop",
        ["darwin", "win32", "linux"],
        ["stdio"],
        "json-mcpServers",
        [
          "Claude Desktop primarily supports stdio MCP servers in claude_desktop_config.json.",
          "Fully quit and restart Claude Desktop after activating or restoring protection.",
        ],
        (ctx) => {
          const home = ctx.home ?? homedir();
          const env = ctx.env ?? process.env;
          const plat = ctx.platform ?? process.platform;
          const paths = [
            join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
            join(home, ".config", "Claude", "claude_desktop_config.json"),
          ];
          if (plat === "win32" && env.APPDATA) {
            paths.unshift(join(env.APPDATA, "Claude", "claude_desktop_config.json"));
          } else if (env.APPDATA) {
            paths.push(join(env.APPDATA, "Claude", "claude_desktop_config.json"));
          }
          return paths;
        },
        (ctx) => {
          const home = ctx.home ?? homedir();
          const env = ctx.env ?? process.env;
          const plat = ctx.platform ?? process.platform;
          if (plat === "darwin" && safeDirExists("/Applications/Claude.app")) {
            return { installed: true, evidence: "/Applications/Claude.app" };
          }
          const macCfg = join(home, "Library", "Application Support", "Claude");
          if (safeDirExists(macCfg)) return { installed: true, evidence: macCfg };
          const linuxCfg = join(home, ".config", "Claude");
          if (safeDirExists(linuxCfg)) return { installed: true, evidence: linuxCfg };
          if (env.APPDATA && safeDirExists(join(env.APPDATA, "Claude"))) {
            return { installed: true, evidence: join(env.APPDATA, "Claude") };
          }
          return { installed: false, evidence: "no standard Claude Desktop installation or config directory detected" };
        },
      ),
    );

    this.register(
      new BaseJsonAgentAdapter(
        "vscode",
        "Visual Studio Code",
        ["darwin", "win32", "linux"],
        ["stdio", "streamable-http", "sse"],
        "json-servers",
        [
          "VS Code may store MCP entries under `servers` (mcp.json) or `mcp.servers` (settings.json).",
          "Portable VS Code installations require specifying the custom configuration path.",
        ],
        (ctx) => {
          const home = ctx.home ?? homedir();
          const cwd = ctx.cwd ?? process.cwd();
          const env = ctx.env ?? process.env;
          const paths = [
            join(cwd, ".vscode", "mcp.json"),
            join(cwd, ".vscode", "settings.json"),
            join(home, "Library", "Application Support", "Code", "User", "mcp.json"),
            join(home, "Library", "Application Support", "Code", "User", "settings.json"),
            join(home, ".config", "Code", "User", "mcp.json"),
            join(home, ".config", "Code", "User", "settings.json"),
          ];
          if (env.APPDATA) {
            paths.push(
              join(env.APPDATA, "Code", "User", "mcp.json"),
              join(env.APPDATA, "Code", "User", "settings.json"),
            );
          }
          return paths;
        },
        (ctx) => {
          const home = ctx.home ?? homedir();
          const env = ctx.env ?? process.env;
          const plat = ctx.platform ?? process.platform;
          if (plat === "darwin" && safeDirExists("/Applications/Visual Studio Code.app")) {
            return { installed: true, evidence: "/Applications/Visual Studio Code.app" };
          }
          for (const d of [
            join(home, "Library", "Application Support", "Code", "User"),
            join(home, ".config", "Code", "User"),
            ...(env.APPDATA ? [join(env.APPDATA, "Code", "User")] : []),
          ]) {
            if (safeDirExists(d)) return { installed: true, evidence: d };
          }
          return { installed: false, evidence: "no standard VS Code installation or User config directory detected" };
        },
      ),
    );

    this.register(
      new BaseJsonAgentAdapter(
        "custom",
        "Custom MCP Client",
        ["darwin", "win32", "linux"],
        ["stdio", "streamable-http", "sse"],
        "custom-json",
        [
          "Custom clients must use a JSON configuration file containing an `mcpServers` or `servers` object.",
          "Automated restart/reload is not available for arbitrary custom clients.",
        ],
        () => [],
        () => ({ installed: false, evidence: "user-configured custom client" }),
        { custom: true },
      ),
    );
  }

  register(adapter: AgentAdapter): void {
    this.adapters.set(adapter.id, adapter);
  }

  registerCustomAgent(def: CustomAgentDefinition): AgentAdapter {
    const adapter = new BaseJsonAgentAdapter(
      def.id,
      def.displayName,
      ["darwin", "win32", "linux"],
      def.supportedTransports,
      def.configFormat,
      [
        "Custom user-registered adapter. Verify client reload behavior after configuration changes.",
      ],
      () => [resolve(def.configPath)],
      () =>
        safeFileExists(resolve(def.configPath))
          ? { installed: true, evidence: resolve(def.configPath) }
          : { installed: false, evidence: `config file not found: ${resolve(def.configPath)}` },
      { custom: true, rootKey: def.rootKey },
    );
    this.register(adapter);
    return adapter;
  }

  get(id: string): AgentAdapter | undefined {
    return this.adapters.get(id);
  }

  list(): AgentAdapter[] {
    return [...this.adapters.values()];
  }

  discoverAll(ctx: AdapterContext): Array<{ record: AgentRecord; servers: RawDiscoveredServerEntry[] }> {
    const results: Array<{ record: AgentRecord; servers: RawDiscoveredServerEntry[] }> = [];
    for (const adapter of this.list()) {
      const install = adapter.detectInstallation(ctx);
      const configFiles: DiscoveredConfigFile[] = [];
      const servers: RawDiscoveredServerEntry[] = [];
      for (const loc of adapter.configLocations(ctx)) {
        if (!existsSync(loc)) continue;
        const read = adapter.readServers(loc);
        configFiles.push(read.config);
        servers.push(...read.servers);
      }
      const installed = install.installed || configFiles.some((f) => f.exists);
      results.push({
        record: {
          id: adapter.id,
          displayName: adapter.displayName,
          supportedPlatforms: adapter.supportedPlatforms,
          supportedTransports: adapter.supportedTransports,
          configFormat: adapter.configFormat,
          installed,
          installEvidence: install.installed
            ? install.evidence
            : configFiles.length > 0
              ? `discovered config: ${configFiles[0].path}`
              : install.evidence,
          configFiles,
          serverCount: servers.length,
          protectedCount: 0,
          partialCount: 0,
          unprotectedCount: servers.length,
          unknownCount: 0,
          knownLimitations: adapter.knownLimitations,
          custom: adapter.custom,
        },
        servers,
      });
    }
    return results;
  }
}
