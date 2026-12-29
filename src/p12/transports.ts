import { existsSync, statSync } from "node:fs";
import { basename, isAbsolute, join, resolve } from "node:path";
import { redactArgs, redactUrl, staticUnpinnedReason } from "../scan.js";
import { connect, listTools } from "../upstream.js";
import type { DiscoveredToolInfo, McpTransportType } from "./types.js";

export interface TransportValidationInput {
  transport: McpTransportType;
  command?: string;
  args?: string[];
  cwd?: string;
  endpoint?: string;
  envKeys?: string[];
}

export interface TransportValidationResult {
  valid: boolean;
  supportedForProtection: boolean;
  protectionLabel: "SUPPORTED" | "UNSUPPORTED / UNPROTECTED";
  errors: string[];
  warnings: string[];
  pinned: boolean;
  redactedArgs?: string[];
  redactedEndpoint?: string;
  executableResolved?: string;
}

export interface TransportLiveProbeResult {
  ok: boolean;
  tools: DiscoveredToolInfo[];
  error?: string;
  durationMs: number;
}

export interface McpTransportAdapter {
  readonly type: McpTransportType;
  readonly supportedForProtection: boolean;
  readonly knownLimitations: string[];
  validateConfig(input: TransportValidationInput): TransportValidationResult;
  inspectLive(input: TransportValidationInput, timeoutMs: number): Promise<TransportLiveProbeResult>;
}

const SHELL_EXEC_NAMES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
]);

const INLINE_SHELL_FLAGS = new Set(["-c", "/c", "-command", "-encodedcommand", "-enc", "-lc"]);
const SHELL_INJECTION_RE = /(?:&&|\|\||`|(?:\$\()|;|\r|\n|\x00)/;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

function classifyToolRisk(name: string, description: string): DiscoveredToolInfo["riskHint"] {
  const combined = `${name} ${description}`.toLowerCase();
  if (/(delete|remove|drop|truncate|destroy|purge|rmdir|unlink|force.?push|reset.?hard)/.test(combined)) {
    return "destructive";
  }
  if (/(exec|spawn|shell|command|terminal|run.?script|bash|powershell|eval)/.test(combined)) {
    return "exec";
  }
  if (/(fetch|http|request|curl|browse|navigate|scrape|download|upload|url)/.test(combined)) {
    return "network";
  }
  if (/(write|edit|append|create|update|insert|patch|move|copy|rename|commit|push|merge|post|put|set)/.test(combined)) {
    return "write";
  }
  if (/(read|get|list|search|find|query|select|show|info|describe|inspect|tree|view|stat|cat)/.test(combined)) {
    return "read";
  }
  return "unknown";
}

function summarizeTool(tool: { name: string; description?: string; inputSchema?: Record<string, unknown>; annotations?: Record<string, unknown> }): DiscoveredToolInfo {
  const schema = tool.inputSchema ?? {};
  const props =
    typeof schema.properties === "object" && schema.properties !== null && !Array.isArray(schema.properties)
      ? Object.keys(schema.properties as Record<string, unknown>)
      : [];
  const required = Array.isArray(schema.required)
    ? schema.required.filter((x): x is string => typeof x === "string")
    : [];
  const desc = typeof tool.description === "string" ? tool.description.slice(0, 1024) : "";
  return {
    name: tool.name,
    description: desc,
    inputSchemaKeys: props,
    requiredArgs: required,
    riskHint: classifyToolRisk(tool.name, desc),
    ...(tool.inputSchema ? { inputSchema: tool.inputSchema } : {}),
    ...(tool.annotations !== undefined ? { annotations: tool.annotations } : {}),
  };
}

function resolveExecutable(command: string, cwd: string): string | undefined {
  if (command.includes("/") || command.includes("\\")) {
    const abs = isAbsolute(command) ? command : resolve(cwd, command);
    return existsSync(abs) ? abs : undefined;
  }
  const pathEnv = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";") : [""];
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    for (const ext of exts) {
      const candidate = join(dir, command.endsWith(ext) ? command : `${command}${ext}`);
      if (existsSync(candidate)) return candidate;
    }
  }
  return undefined;
}

class StdioTransportAdapter implements McpTransportAdapter {
  readonly type = "stdio" as const;
  readonly supportedForProtection = true;
  readonly knownLimitations = [
    "Protection relies on routing the client through `pincullis run`. Direct upstream bypass cannot be prevented if the agent can independently invoke the original executable.",
    "OS-level kernel sandboxing is platform-dependent (Seatbelt on macOS, bubblewrap/Landlock on Linux, unavailable on Windows).",
  ];

  validateConfig(input: TransportValidationInput): TransportValidationResult {
    const errors: string[] = [];
    const warnings: string[] = [];
    const command = (input.command ?? "").trim();
    const args = input.args ?? [];
    const cwd = input.cwd ? resolve(input.cwd) : process.cwd();

    if (!command) {
      errors.push("stdio server requires a non-empty command");
      return {
        valid: false,
        supportedForProtection: true,
        protectionLabel: "SUPPORTED",
        errors,
        warnings,
        pinned: false,
      };
    }

    if (CONTROL_CHAR_RE.test(command) || SHELL_INJECTION_RE.test(command)) {
      errors.push("command contains forbidden control characters or shell metacharacters");
    }

    const cmdBase = basename(command).toLowerCase();
    const isShell = SHELL_EXEC_NAMES.has(cmdBase);
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (CONTROL_CHAR_RE.test(arg)) {
        errors.push(`argument[${i}] contains forbidden control characters`);
      }
      if (isShell && INLINE_SHELL_FLAGS.has(arg.toLowerCase())) {
        errors.push(`shell wrapper invocation "${cmdBase} ${arg}" is blocked to prevent command injection`);
      } else if (SHELL_INJECTION_RE.test(arg)) {
        errors.push(`argument[${i}] contains unsafe shell chaining or substitution syntax`);
      }
    }

    if (input.cwd) {
      if (!existsSync(cwd)) {
        errors.push(`working directory does not exist: ${input.cwd}`);
      } else {
        try {
          if (!statSync(cwd).isDirectory()) errors.push(`working directory is not a directory: ${input.cwd}`);
        } catch {
          errors.push(`working directory cannot be inspected: ${input.cwd}`);
        }
      }
    }

    const resolved = resolveExecutable(command, cwd);
    if (!resolved) {
      warnings.push(`executable "${command}" was not found on disk or current PATH (may still resolve in another environment)`);
    }

    const unpinned = staticUnpinnedReason(command, args);
    if (unpinned) warnings.push(`launch is not strictly pinned: ${unpinned}`);

    const { redacted, hasSecretArg } = redactArgs(args);
    if (hasSecretArg) {
      warnings.push("command arguments appear to contain inline credentials (redacted in UI and logs)");
    }

    return {
      valid: errors.length === 0,
      supportedForProtection: true,
      protectionLabel: "SUPPORTED",
      errors,
      warnings,
      pinned: !unpinned,
      redactedArgs: redacted,
      executableResolved: resolved,
    };
  }

  async inspectLive(input: TransportValidationInput, timeoutMs: number): Promise<TransportLiveProbeResult> {
    const start = Date.now();
    const validation = this.validateConfig(input);
    if (!validation.valid || !input.command) {
      return {
        ok: false,
        tools: [],
        error: validation.errors.join("; ") || "invalid stdio configuration",
        durationMs: Date.now() - start,
      };
    }

    const cwd = input.cwd ? resolve(input.cwd) : process.cwd();
    const envAllow = [...(input.envKeys ?? [])];
    let client: Awaited<ReturnType<typeof connect>> | undefined;
    let timer: NodeJS.Timeout | undefined;
    try {
      const probePromise = (async () => {
        client = await connect(
          {
            command: input.command!,
            args: input.args ?? [],
            env_allow: envAllow,
            tools: {},
          },
          cwd,
        );
        const tools = await listTools(client);
        return tools.map((t) => summarizeTool(t as { name: string; description?: string; inputSchema?: Record<string, unknown> }));
      })();
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`stdio tool discovery timed out after ${timeoutMs}ms`)), timeoutMs);
      });
      const tools = await Promise.race([probePromise, timeoutPromise]);
      return { ok: true, tools, durationMs: Date.now() - start };
    } catch (e) {
      return {
        ok: false,
        tools: [],
        error: e instanceof Error ? e.message : String(e),
        durationMs: Date.now() - start,
      };
    } finally {
      if (timer) clearTimeout(timer);
      if (client) await client.close().catch(() => {});
    }
  }
}

function isLoopbackEndpointHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

class RemoteUnsupportedTransportAdapter implements McpTransportAdapter {
  readonly supportedForProtection = false;

  constructor(
    readonly type: "streamable-http" | "sse",
    readonly knownLimitations: string[],
  ) {}

  validateConfig(input: TransportValidationInput): TransportValidationResult {
    const errors: string[] = [];
    const warnings: string[] = [
      `Remote ${this.type} MCP transport enforcement is not implemented in Pincullis yet. This server is classified as UNSUPPORTED / UNPROTECTED.`,
    ];
    const endpoint = (input.endpoint ?? "").trim();
    if (!endpoint) {
      errors.push(`${this.type} server requires an endpoint URL`);
      return {
        valid: false,
        supportedForProtection: false,
        protectionLabel: "UNSUPPORTED / UNPROTECTED",
        errors,
        warnings,
        pinned: false,
      };
    }

    const urlInfo = redactUrl(endpoint);
    if (!urlInfo.valid) {
      errors.push(`${this.type} endpoint is not a valid URL`);
    } else {
      try {
        const parsed = new URL(endpoint);
        if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
          errors.push(`${this.type} endpoint must use https:// (or http:// on loopback only)`);
        } else if (parsed.protocol === "http:" && !isLoopbackEndpointHost(parsed.hostname)) {
          errors.push(`insecure http:// endpoint is forbidden on non-loopback host "${parsed.hostname}"; require TLS (https://)`);
        }
        if (parsed.username || parsed.password || urlInfo.hasCredentials) {
          errors.push("URL-embedded credentials or sensitive query parameters are not permitted");
        }
      } catch {
        errors.push(`${this.type} endpoint could not be parsed`);
      }
    }

    return {
      valid: errors.length === 0,
      supportedForProtection: false,
      protectionLabel: "UNSUPPORTED / UNPROTECTED",
      errors,
      warnings,
      pinned: false,
      redactedEndpoint: urlInfo.redacted,
    };
  }

  async inspectLive(_input: TransportValidationInput, _timeoutMs: number): Promise<TransportLiveProbeResult> {
    return {
      ok: false,
      tools: [],
      error: `Live ${this.type} MCP gateway inspection is unsupported; P9 coordinator HTTP is NOT remote MCP transport protection.`,
      durationMs: 0,
    };
  }
}

class UnknownTransportAdapter implements McpTransportAdapter {
  readonly type = "unknown" as const;
  readonly supportedForProtection = false;
  readonly knownLimitations = ["Unknown or unrecognized MCP transport cannot be protected by Pincullis."];

  validateConfig(_input: TransportValidationInput): TransportValidationResult {
    return {
      valid: false,
      supportedForProtection: false,
      protectionLabel: "UNSUPPORTED / UNPROTECTED",
      errors: ["unknown or unsupported MCP transport type"],
      warnings: ["Unrecognized transports always fail closed as UNPROTECTED."],
      pinned: false,
    };
  }

  async inspectLive(_input: TransportValidationInput, _timeoutMs: number): Promise<TransportLiveProbeResult> {
    return {
      ok: false,
      tools: [],
      error: "cannot inspect server with unknown transport",
      durationMs: 0,
    };
  }
}

export class TransportRegistry {
  private readonly adapters = new Map<McpTransportType, McpTransportAdapter>();

  constructor() {
    this.register(new StdioTransportAdapter());
    this.register(
      new RemoteUnsupportedTransportAdapter("streamable-http", [
        "Streamable HTTP protection is ONLY active when routed through `pincullis proxy-http` (`StreamableHttpMcpGateway`). Direct external endpoints remain UNPROTECTED.",
        "P9 coordinator HTTP is distinct and does NOT protect remote MCP traffic.",
      ]),
    );
    this.register(
      new RemoteUnsupportedTransportAdapter("sse", [
        "Legacy SSE protection is ONLY active when routed through `pincullis proxy-sse` (`LegacySseMcpGateway`). Direct external SSE endpoints remain UNPROTECTED.",
        "Direct SSE endpoints are never silently treated as protected.",
      ]),
    );
    this.register(new UnknownTransportAdapter());
  }

  register(adapter: McpTransportAdapter): void {
    this.adapters.set(adapter.type, adapter);
  }

  get(type: McpTransportType): McpTransportAdapter {
    return this.adapters.get(type) ?? this.adapters.get("unknown")!;
  }

  list(): Array<{ type: McpTransportType; supported: boolean; reason: string }> {
    return (["stdio", "streamable-http", "sse", "unknown"] as McpTransportType[]).map((t) => {
      const a = this.get(t);
      return {
        type: t,
        supported: a.supportedForProtection,
        reason: a.knownLimitations[0] ?? (a.supportedForProtection ? "Supported stdio proxy" : "Unsupported"),
      };
    });
  }
}

export const defaultTransportRegistry = new TransportRegistry();
