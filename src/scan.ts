import { lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { launchProblem, lockPath, nameProblem, readLock, verify } from "./lock.js";
import { loadManifest, type Manifest, type ServerConfig } from "./manifest.js";
import { launchHash, unpinnedReason } from "./pin.js";

export type ProtectionStatus = "PROTECTED" | "PARTIAL" | "UNPROTECTED";
export type Severity = "high" | "medium" | "low";

export interface Finding {
  severity: Severity;
  rule: string;
  configPath: string;
  server?: string;
  evidence: string;
  remediation: string;
}

export interface ScannedServer {
  name: string;
  client: string;
  configPath: string;
  transport: "stdio" | "remote" | "invalid";
  status: ProtectionStatus;
  statusReason: string;
  behindPincullis: boolean;
  pinned: boolean;
  locked: boolean;
  liveVerified: boolean;
  command?: string;
  args?: string[];
  upstreamCommand?: string;
  upstreamArgs?: string[];
  manifestPath?: string;
  manifestServer?: string;
  envKeys: string[];
  notChecked: string[];
  findings: Finding[];
}

export interface ScanReport {
  scannedPaths: string[];
  configsFound: string[];
  servers: ScannedServer[];
  findings: Finding[];
  summary: {
    total: number;
    protected: number;
    partial: number;
    unprotected: number;
    findings: { high: number; medium: number; low: number };
  };
}

export interface ScanOptions {
  cwd?: string;
  home?: string;
  verify?: boolean;
  confirm?: (servers: ScannedServer[]) => Promise<boolean>;
}

interface DiscoveredTarget {
  filePath: string;
  client: string;
  optionalSettings?: boolean;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", ".pincullis", ".pincullis-backups"]);
const SENSITIVE_ENV_RE = /(SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|^AWS_|^OPENAI_|^ANTHROPIC_)/i;
const BROAD_PATH_GLOBS = new Set(["/", "/**", "/*", "**", "*", "~", "~/**"]);
const SECRET_FLAG_RE = /^--(api[-_]?key|token|secret|password|auth([-_]?token)?|access[-_]?key|private[-_]?key|bearer|pat)=(.+)$/i;
const SECRET_STANDALONE_FLAG_RE = /^--(api[-_]?key|token|secret|password|auth([-_]?token)?|access[-_]?key|private[-_]?key|bearer|pat)$/i;
const SECRET_KV_RE = /^([A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH)[A-Za-z0-9_]*)=(.+)$/i;
const TOKEN_LITERAL_RE = /^(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})$/;
const SENSITIVE_QUERY_RE = /^(api[-_]?key|apikey|token|access[-_]?token|secret|password|auth|key)$/i;
const NOT_CHECKED_INTERNAL = "internal server code and runtime network/filesystem behaviour";
const NOT_CHECKED_ENV = "environment variable values (intentionally omitted to avoid secret exposure)";
const NOT_CHECKED_LIVE = "live tool definitions against lockfile (static scan does not execute servers)";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorCode(e: unknown): string {
  return (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function detectClient(filePath: string): string {
  const norm = filePath.split("\\").join("/");
  const base = basename(norm).toLowerCase();
  if (base === "claude_desktop_config.json" || /\/claude\//i.test(norm)) return "claude-desktop";
  if (/\/\.cursor\//i.test(norm)) return "cursor";
  if (/\/\.vscode\//i.test(norm) || /\/code\/user\//i.test(norm)) return "vscode";
  if (/\/\.gemini\//i.test(norm) || base === "mcp_config.json") return "antigravity";
  if (base.endsWith(".yaml") || base.endsWith(".yml")) return "pincullis-manifest";
  return "custom";
}

function isRecognizedConfigFile(filePath: string): { match: boolean; optionalSettings?: boolean } {
  const norm = filePath.split("\\").join("/");
  const base = basename(norm).toLowerCase();
  if (base.includes(".bak") || base.includes(".backup") || base.includes(".orig")) return { match: false };
  if (base === "mcp_config.json" || base === "claude_desktop_config.json" || base === "mcp.json" || base.endsWith(".mcp.json")) {
    return { match: true };
  }
  if (base === "settings.json" && (/\/\.vscode\//i.test(norm) || /\/user\//i.test(norm))) {
    return { match: true, optionalSettings: true };
  }
  return { match: false };
}

function defaultClientPaths(cwd: string, home: string): DiscoveredTarget[] {
  const candidates: DiscoveredTarget[] = [
    { filePath: join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), client: "claude-desktop" },
    { filePath: join(home, ".config", "Claude", "claude_desktop_config.json"), client: "claude-desktop" },
    ...(process.env.APPDATA ? [{ filePath: join(process.env.APPDATA, "Claude", "claude_desktop_config.json"), client: "claude-desktop" }] : []),
    { filePath: join(home, ".cursor", "mcp.json"), client: "cursor" },
    { filePath: join(cwd, ".cursor", "mcp.json"), client: "cursor" },
    { filePath: join(cwd, ".vscode", "mcp.json"), client: "vscode" },
    { filePath: join(cwd, ".vscode", "settings.json"), client: "vscode", optionalSettings: true },
    { filePath: join(home, "Library", "Application Support", "Code", "User", "mcp.json"), client: "vscode" },
    { filePath: join(home, "Library", "Application Support", "Code", "User", "settings.json"), client: "vscode", optionalSettings: true },
    { filePath: join(home, ".config", "Code", "User", "mcp.json"), client: "vscode" },
    { filePath: join(home, ".config", "Code", "User", "settings.json"), client: "vscode", optionalSettings: true },
    { filePath: join(home, ".gemini", "config", "mcp_config.json"), client: "antigravity" },
    { filePath: join(home, ".gemini", "antigravity", "mcp_config.json"), client: "antigravity" },
  ];
  const seen = new Set<string>();
  const out: DiscoveredTarget[] = [];
  for (const c of candidates) {
    if (seen.has(c.filePath)) continue;
    seen.add(c.filePath);
    out.push(c);
  }
  return out;
}

function walkDirectory(dir: string, depth: number, targets: DiscoveredTarget[], findings: Finding[], seen: Set<string>): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch (e) {
    findings.push({
      severity: "high",
      rule: "config.inaccessible",
      configPath: dir,
      evidence: `directory "${dir}" cannot be accessed (${errorCode(e)})`,
      remediation: "check directory permissions before scanning",
    });
    return;
  }
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (depth < 4 && !SKIP_DIRS.has(entry.name)) {
        walkDirectory(full, depth + 1, targets, findings, seen);
      }
      continue;
    }
    if (!entry.isFile() && !entry.isSymbolicLink()) continue;
    const match = isRecognizedConfigFile(full);
    if (!match.match) continue;
    if (seen.has(full)) continue;
    seen.add(full);
    targets.push({ filePath: full, client: detectClient(full), optionalSettings: match.optionalSettings });
  }
}

function discoverTargets(paths: string[], cwd: string, home: string): { targets: DiscoveredTarget[]; findings: Finding[]; scannedPaths: string[] } {
  const findings: Finding[] = [];
  const targets: DiscoveredTarget[] = [];
  const seen = new Set<string>();

  if (paths.length === 0) {
    const defaults = defaultClientPaths(cwd, home);
    const scannedPaths = defaults.map((d) => d.filePath);
    for (const d of defaults) {
      try {
        lstatSync(d.filePath);
      } catch (e) {
        const code = errorCode(e);
        if (code === "ENOENT" || code === "ENOTDIR") continue;
        findings.push({
          severity: "high",
          rule: "config.inaccessible",
          configPath: d.filePath,
          evidence: `path "${d.filePath}" cannot be accessed (${code})`,
          remediation: "check file permissions on the configuration path",
        });
        continue;
      }
      targets.push(d);
    }
    return { targets, findings, scannedPaths };
  }

  const scannedPaths = paths.map((p) => resolve(cwd, p));
  for (const target of scannedPaths) {
    let st;
    try {
      st = statSync(target);
    } catch (e) {
      const code = errorCode(e);
      if (code === "ENOENT" || code === "ENOTDIR") {
        findings.push({
          severity: "high",
          rule: "config.missing",
          configPath: target,
          evidence: `path "${target}" does not exist`,
          remediation: "pass an existing MCP configuration file or directory",
        });
      } else {
        findings.push({
          severity: "high",
          rule: "config.inaccessible",
          configPath: target,
          evidence: `path "${target}" cannot be accessed (${code})`,
          remediation: "check file permissions on the configuration path",
        });
      }
      continue;
    }

    if (st.isDirectory()) {
      walkDirectory(target, 0, targets, findings, seen);
    } else if (!seen.has(target)) {
      seen.add(target);
      targets.push({ filePath: target, client: detectClient(target) });
    }
  }
  return { targets, findings, scannedPaths };
}

export function redactArgs(args: string[]): { redacted: string[]; hasSecretArg: boolean } {
  const redacted: string[] = [];
  let hasSecretArg = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const flagMatch = SECRET_FLAG_RE.exec(arg);
    if (flagMatch) {
      redacted.push(`--${flagMatch[1]}=<REDACTED>`);
      hasSecretArg = true;
      continue;
    }
    if (SECRET_STANDALONE_FLAG_RE.test(arg) && i + 1 < args.length) {
      redacted.push(arg, "<REDACTED>");
      i++;
      hasSecretArg = true;
      continue;
    }
    const kvMatch = SECRET_KV_RE.exec(arg);
    if (kvMatch) {
      redacted.push(`${kvMatch[1]}=<REDACTED>`);
      hasSecretArg = true;
      continue;
    }
    if (TOKEN_LITERAL_RE.test(arg)) {
      redacted.push("<REDACTED>");
      hasSecretArg = true;
      continue;
    }
    redacted.push(arg);
  }
  return { redacted, hasSecretArg };
}

export function redactUrl(raw: string): { redacted: string; hasCredentials: boolean; isInsecureHttp: boolean; valid: boolean } {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { redacted: "<invalid-url>", hasCredentials: false, isInsecureHttp: false, valid: false };
  }
  let hasCredentials = false;
  if (url.username || url.password) {
    hasCredentials = true;
    url.username = url.username ? "REDACTED" : "";
    url.password = url.password ? "REDACTED" : "";
  }
  for (const key of [...url.searchParams.keys()]) {
    if (SENSITIVE_QUERY_RE.test(key)) {
      hasCredentials = true;
      url.searchParams.set(key, "REDACTED");
    }
  }
  const isInsecureHttp = url.protocol === "http:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1" && url.hostname !== "::1";
  return { redacted: url.href, hasCredentials, isInsecureHttp, valid: true };
}

/** Static-only launch pinning checks extending pin.ts for additional runners and shells. */
export function staticUnpinnedReason(command: string, args: string[]): string | undefined {
  const core = unpinnedReason(command, args);
  if (core) return core;

  const bin = basename(command).replace(/\.(cmd|exe)$/i, "");
  const exactPy = /^[\w.-]+==\d+\.\d+\.\d+(-[\w.]+)?$/;

  if (["sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"].includes(bin)) {
    return `launch uses shell wrapper "${bin}", which permits mutable command execution`;
  }
  if (bin === "pipx" && args[0] === "run") {
    const rest = args.slice(1).filter((a) => !a.startsWith("-"));
    if (!rest[0] || !exactPy.test(rest[0])) return `pipx package "${rest[0] ?? ""}" has no exact ==X.Y.Z version`;
  }
  if (bin === "uv" && args[0] === "run") {
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--with" && args[i + 1] && !exactPy.test(args[i + 1])) {
        return `uv --with package "${args[i + 1]}" has no exact ==X.Y.Z version`;
      }
      if (args[i].startsWith("--with=") && !exactPy.test(args[i].slice(7))) {
        return `uv --with package "${args[i].slice(7)}" has no exact ==X.Y.Z version`;
      }
    }
    if (args.some((a) => /^(https?:|git\+|github:)/i.test(a))) {
      return "uv run target uses a mutable remote reference";
    }
  }
  if (bin === "go" && args[0] === "run") {
    const target = args.slice(1).find((a) => !a.startsWith("-"));
    if (target && !target.startsWith(".") && !target.endsWith(".go") && !/@v\d+\.\d+\.\d+(-[\w.]+)?$/.test(target)) {
      return `go run target "${target}" has no exact @vX.Y.Z version`;
    }
  }
  if (bin === "deno" && args.includes("run")) {
    const remote = args.find((a) => /^https?:\/\//i.test(a));
    if (remote && (/@latest\b|\/main\/|\/master\//i.test(remote) || !/@\d+\.\d+\.\d+/.test(remote))) {
      return `deno remote script URL is not pinned to an exact version`;
    }
  }
  if ((bin === "podman" || bin === "nerdctl") && args.includes("run") && !args.some((a) => /@sha256:[0-9a-f]{64}$/.test(a))) {
    return `${bin} image is not pinned by digest`;
  }
  if (["npx", "bunx", "uvx", "pipx", "uv", "npm", "pnpm", "yarn"].includes(bin)) {
    if (args.some((a) => /(^git\+https?:\/\/|^github:|@latest$|@next$|@canary$|@main$|@master$|@HEAD$)/i.test(a))) {
      return "launch references a mutable tag or repository branch";
    }
  }
  return undefined;
}

export interface ParsedWrapper {
  mode: "run" | "learn";
  manifestArg?: string;
  upstream?: [string, ...string[]];
}

export function parsePincullisWrapper(command: string, args: string[]): ParsedWrapper | undefined {
  const bin = basename(command.replace(/\\/g, "/")).replace(/\.(cmd|exe)$/i, "");
  const binLower = bin.toLowerCase();
  const isRuntimeHost =
    binLower === "node" ||
    binLower === "nodejs" ||
    binLower === "electron" ||
    binLower === "pincullis desktop" ||
    binLower === "pincullis-desktop";
  let subArgs: string[] | undefined;
  if (binLower === "pincullis") {
    subArgs = args;
  } else if (isRuntimeHost && args.length >= 2) {
    const entry = basename(args[0].replace(/\\/g, "/")).replace(/\.(cmd|exe)$/i, "");
    const looksLikeCli =
      entry === "pincullis" ||
      (entry === "cli.js" && (args[1] === "run" || args[1] === "learn" || args.includes("-m") || args.includes("--manifest")));
    if (looksLikeCli) subArgs = args.slice(1);
  }
  if (!subArgs || (subArgs[0] !== "run" && subArgs[0] !== "learn")) return undefined;

  const mode = subArgs[0];
  let manifestArg: string | undefined;
  let upstreamStart = -1;
  for (let i = 1; i < subArgs.length; i++) {
    const token = subArgs[i];
    if (token === "--") {
      upstreamStart = i + 1;
      break;
    }
    if ((token === "-m" || token === "--manifest") && i + 1 < subArgs.length) {
      manifestArg = subArgs[++i];
      continue;
    }
    if (token.startsWith("--manifest=")) {
      manifestArg = token.slice("--manifest=".length);
      continue;
    }
    if (!token.startsWith("-")) {
      upstreamStart = i;
      break;
    }
  }
  const rest = upstreamStart >= 0 ? subArgs.slice(upstreamStart) : [];
  const upstream = rest.length > 0 ? (rest as [string, ...string[]]) : undefined;
  return { mode, manifestArg, upstream };
}

function applyClassification(server: ScannedServer, reason?: string): void {
  const isProtected = server.behindPincullis && server.pinned && server.locked && server.liveVerified;
  if (isProtected) {
    server.status = "PROTECTED";
    server.statusReason = reason ?? "behind Pincullis, pinned, locked, and live verification passed";
    server.notChecked = server.notChecked.filter((item) => item !== NOT_CHECKED_LIVE);
    return;
  }
  if (server.behindPincullis) {
    server.status = "PARTIAL";
    if (reason) {
      server.statusReason = reason;
    } else if (!server.pinned) {
      server.statusReason = "behind Pincullis, but upstream launch is unpinned";
    } else if (!server.locked) {
      server.statusReason = "behind Pincullis, but lockfile is missing, invalid, or mismatched";
    } else {
      server.statusReason = "behind Pincullis, pinned and locked, but live verification was not run";
    }
    return;
  }
  server.status = "UNPROTECTED";
  server.statusReason = reason ?? "server is not routed through Pincullis";
}

function checkPolicyRisks(configPath: string, serverName: string, cfg: ServerConfig, findings: Finding[]): void {
  const sensitiveAllow = cfg.env_allow.filter((k) => SENSITIVE_ENV_RE.test(k));
  if (sensitiveAllow.length > 0) {
    findings.push({
      severity: "medium",
      rule: "policy.sensitive-env-allow",
      configPath,
      server: serverName,
      evidence: `env_allow permits sensitive variable name(s): ${sensitiveAllow.join(", ")}`,
      remediation: "remove unnecessary sensitive variable names from env_allow",
    });
  }
  for (const [toolName, toolPolicy] of Object.entries(cfg.tools)) {
    const broadPaths = toolPolicy.allow.paths.filter((g) => BROAD_PATH_GLOBS.has(g.trim()));
    if (broadPaths.length > 0) {
      findings.push({
        severity: "medium",
        rule: "policy.broad-allow-path",
        configPath,
        server: serverName,
        evidence: `tool "${toolName}" allows broad path glob(s): ${broadPaths.join(", ")}`,
        remediation: `narrow allow.paths for "${toolName}" to the minimum required workspace folder`,
      });
    }
    if (toolPolicy.allow.hosts.some((h) => h.trim() === "*")) {
      findings.push({
        severity: "medium",
        rule: "policy.broad-allow-host",
        configPath,
        server: serverName,
        evidence: `tool "${toolName}" allows wildcard host "*"`,
        remediation: `list exact hostnames in allow.hosts for "${toolName}"`,
      });
    }
  }
}

function checkLockStatus(manifest: Manifest, manifestServer: string, configPath: string, serverName: string, findings: Finding[]): boolean {
  const lpath = lockPath(manifest);
  let lock;
  try {
    lock = readLock(manifest);
  } catch (e) {
    const code = errorCode(e);
    if (code === "ENOENT") {
      findings.push({
        severity: "high",
        rule: "lock.missing",
        configPath,
        server: serverName,
        evidence: `lockfile "${lpath}" does not exist`,
        remediation: `run \`pincullis lock -m ${manifest.file}\` after reviewing tool definitions`,
      });
    } else if (code === "EACCES" || code === "EPERM") {
      findings.push({
        severity: "high",
        rule: "lock.inaccessible",
        configPath,
        server: serverName,
        evidence: `lockfile "${lpath}" cannot be accessed (${code})`,
        remediation: "check file permissions on the lockfile",
      });
    } else {
      findings.push({
        severity: "high",
        rule: "lock.invalid",
        configPath,
        server: serverName,
        evidence: `lockfile "${lpath}" is invalid: ${errorMessage(e)}`,
        remediation: `regenerate the lockfile with \`pincullis lock -m ${manifest.file}\` after reviewing changes`,
      });
    }
    return false;
  }

  const lp = launchProblem(lock, manifestServer, manifest.servers[manifestServer], manifest.dir);
  if (lp) {
    findings.push({
      severity: "high",
      rule: lp.rule,
      configPath,
      server: serverName,
      evidence: lp.message,
      remediation: `review the launch command/executable in "${manifest.file}" and re-run \`pincullis lock -m ${manifest.file}\``,
    });
    return false;
  }
  if (lock.version === 1) {
    findings.push({
      severity: "medium",
      rule: "lock.legacy-v1",
      configPath,
      server: serverName,
      evidence: `lockfile "${lpath}" uses legacy schema version 1 (no executable SHA-256 content pins)`,
      remediation: `upgrade to lockfile version 2 by running \`pincullis lock -m ${manifest.file}\``,
    });
  }
  const lockedServer = lock.servers[manifestServer];
  for (const toolName of Object.keys(lockedServer.tools)) {
    const np = nameProblem(lock, manifestServer, toolName);
    if (np) {
      findings.push({
        severity: "high",
        rule: np.rule,
        configPath,
        server: serverName,
        evidence: np.message,
        remediation: "rename or remove the conflicting tool before locking",
      });
      return false;
    }
  }
  return true;
}

function analyzeServerEntry(configPath: string, client: string, serverName: string, rawEntry: unknown): ScannedServer {
  const findings: Finding[] = [];
  const baseNotChecked = [NOT_CHECKED_INTERNAL, NOT_CHECKED_ENV, NOT_CHECKED_LIVE];
  const makeServer = (partial: Partial<ScannedServer> & Pick<ScannedServer, "transport">): ScannedServer => ({
    name: serverName,
    client,
    configPath,
    status: "UNPROTECTED",
    statusReason: "",
    behindPincullis: false,
    pinned: false,
    locked: false,
    liveVerified: false,
    envKeys: [],
    notChecked: [...baseNotChecked],
    findings,
    ...partial,
  });

  if (!isPlainObject(rawEntry)) {
    findings.push({
      severity: "high",
      rule: "config.invalid-server",
      configPath,
      server: serverName,
      evidence: `server entry "${serverName}" is not a JSON object`,
      remediation: "define each server as an object with command/args or url",
    });
    const s = makeServer({ transport: "invalid" });
    applyClassification(s, "server entry is malformed");
    return s;
  }

  let envKeys: string[] = [];
  if (rawEntry.env !== undefined) {
    if (isPlainObject(rawEntry.env)) {
      envKeys = Object.keys(rawEntry.env).sort();
    } else {
      findings.push({
        severity: "medium",
        rule: "config.invalid-env",
        configPath,
        server: serverName,
        evidence: `"env" for server "${serverName}" is not an object`,
        remediation: "set env to an object mapping variable names to strings",
      });
    }
  }

  const remoteUrl = typeof rawEntry.url === "string" ? rawEntry.url : typeof rawEntry.serverUrl === "string" ? rawEntry.serverUrl : undefined;
  if (remoteUrl !== undefined && rawEntry.command === undefined) {
    const info = redactUrl(remoteUrl);
    findings.push({
      severity: "medium",
      rule: "transport.remote",
      configPath,
      server: serverName,
      evidence: `remote MCP endpoint "${info.redacted}" is not mediated by Pincullis stdio proxy`,
      remediation: "use a local stdio bridge behind `pincullis run` if tool pinning and argument policy are required",
    });
    if (info.isInsecureHttp) {
      findings.push({
        severity: "high",
        rule: "transport.insecure-http",
        configPath,
        server: serverName,
        evidence: `remote MCP URL "${info.redacted}" uses cleartext http://`,
        remediation: "switch the remote MCP endpoint to https://",
      });
    }
    const headerNames = isPlainObject(rawEntry.headers) ? Object.keys(rawEntry.headers).sort() : [];
    if (info.hasCredentials || headerNames.length > 0) {
      findings.push({
        severity: "high",
        rule: "config.inline-credentials",
        configPath,
        server: serverName,
        evidence: headerNames.length > 0
          ? `remote server defines inline headers: ${headerNames.join(", ")}`
          : `remote MCP URL contains embedded credentials or sensitive query parameter`,
        remediation: "avoid embedding credentials directly in MCP configuration files",
      });
    }
    const s = makeServer({ transport: "remote", envKeys });
    applyClassification(s, "remote MCP endpoint is outside the Pincullis stdio proxy");
    return s;
  }

  if (typeof rawEntry.command !== "string" || rawEntry.command.trim().length === 0) {
    findings.push({
      severity: "high",
      rule: "config.invalid-server",
      configPath,
      server: serverName,
      evidence: `server "${serverName}" has no valid string "command"`,
      remediation: "set command to an executable path or binary name",
    });
    const s = makeServer({ transport: "invalid", envKeys });
    applyClassification(s, "server entry has no valid launch command");
    return s;
  }
  if (rawEntry.args !== undefined && (!Array.isArray(rawEntry.args) || !rawEntry.args.every((a) => typeof a === "string"))) {
    findings.push({
      severity: "high",
      rule: "config.invalid-server",
      configPath,
      server: serverName,
      evidence: `server "${serverName}" has non-string or non-array "args"`,
      remediation: "set args to an array of strings",
    });
    const s = makeServer({ transport: "invalid", command: rawEntry.command, envKeys });
    applyClassification(s, "server entry has invalid args");
    return s;
  }

  const command = rawEntry.command;
  const rawArgs = (rawEntry.args as string[] | undefined) ?? [];
  const { redacted: redactedArgs, hasSecretArg } = redactArgs(rawArgs);
  if (hasSecretArg) {
    findings.push({
      severity: "high",
      rule: "config.secret-in-args",
      configPath,
      server: serverName,
      evidence: "launch arguments appear to contain an inline credential (redacted)",
      remediation: "move credentials out of CLI arguments and restrict exposure with env_allow",
    });
  }

  if (rawArgs.some((a) => /^(run|learn)\s+(-m|--manifest)\s/.test(a.trim()))) {
    findings.push({
      severity: "high",
      rule: "proxy.combined-args",
      configPath,
      server: serverName,
      evidence: "CLI flags appear combined into a single string element in args",
      remediation: "split each CLI flag and argument into its own element in the args array",
    });
  }

  const wrapper = parsePincullisWrapper(command, rawArgs);
  if (wrapper?.mode === "learn") {
    findings.push({
      severity: "high",
      rule: "proxy.learn-mode",
      configPath,
      server: serverName,
      evidence: "server uses `pincullis learn`, which observes calls without enforcing the manifest",
      remediation: "switch from `pincullis learn` to `pincullis run` with a reviewed manifest and lockfile",
    });
    const s = makeServer({ transport: "stdio", command, args: redactedArgs, envKeys });
    applyClassification(s, "server runs in observe-only learn mode");
    return s;
  }

  if (wrapper?.mode === "run") {
    const s = makeServer({
      transport: "stdio",
      behindPincullis: true,
      command,
      args: redactedArgs,
      envKeys,
    });
    if (!wrapper.manifestArg) {
      findings.push({
        severity: "high",
        rule: "manifest.missing",
        configPath,
        server: serverName,
        evidence: "pincullis run command does not specify -m / --manifest",
        remediation: "pass `-m /abs/path/to/pincullis.yaml` to `pincullis run`",
      });
    }
    const resolvedManifest = wrapper.manifestArg
      ? (isAbsolute(wrapper.manifestArg) ? wrapper.manifestArg : resolve(dirname(configPath), wrapper.manifestArg))
      : undefined;
    if (wrapper.manifestArg && !isAbsolute(wrapper.manifestArg)) {
      findings.push({
        severity: "medium",
        rule: "proxy.relative-manifest",
        configPath,
        server: serverName,
        evidence: `manifest path "${wrapper.manifestArg}" is relative`,
        remediation: "use an absolute path for `-m` so GUI MCP clients resolve the manifest reliably",
      });
    }
    if (resolvedManifest) s.manifestPath = resolvedManifest;

    if (!wrapper.upstream) {
      findings.push({
        severity: "high",
        rule: "proxy.missing-upstream",
        configPath,
        server: serverName,
        evidence: "pincullis run has no upstream command after `--`",
        remediation: "append `-- <command> <args...>` to `pincullis run`",
      });
      applyClassification(s, "behind Pincullis, but upstream command is missing");
      return s;
    }

    const [upCmd, ...upArgs] = wrapper.upstream;
    const upRedacted = redactArgs(upArgs);
    s.upstreamCommand = upCmd;
    s.upstreamArgs = upRedacted.redacted;
    if (upRedacted.hasSecretArg && !hasSecretArg) {
      findings.push({
        severity: "high",
        rule: "config.secret-in-args",
        configPath,
        server: serverName,
        evidence: "upstream launch arguments appear to contain an inline credential (redacted)",
        remediation: "move credentials out of CLI arguments and restrict exposure with env_allow",
      });
    }

    const unpinned = staticUnpinnedReason(upCmd, upArgs);
    if (unpinned) {
      s.pinned = false;
      findings.push({
        severity: "high",
        rule: "launch.unpinned",
        configPath,
        server: serverName,
        evidence: unpinned,
        remediation: "pin an exact package version (e.g. pkg@1.2.3) or container sha256 digest",
      });
    } else {
      s.pinned = true;
    }

    if (resolvedManifest) {
      let manifest: Manifest | undefined;
      try {
        manifest = loadManifest(resolvedManifest);
      } catch (e) {
        const code = errorCode(e);
        if (code === "ENOENT") {
          findings.push({
            severity: "high",
            rule: "manifest.missing",
            configPath,
            server: serverName,
            evidence: `manifest "${resolvedManifest}" does not exist`,
            remediation: "create the manifest with `pincullis init` and lock it with `pincullis lock`",
          });
        } else if (code === "EACCES" || code === "EPERM") {
          findings.push({
            severity: "high",
            rule: "manifest.inaccessible",
            configPath,
            server: serverName,
            evidence: `manifest "${resolvedManifest}" cannot be accessed (${code})`,
            remediation: "check file permissions on the manifest file",
          });
        } else {
          findings.push({
            severity: "high",
            rule: "manifest.invalid",
            configPath,
            server: serverName,
            evidence: `manifest "${resolvedManifest}" is invalid: ${errorMessage(e)}`,
            remediation: "fix the YAML syntax or schema errors in the manifest",
          });
        }
      }
      if (manifest) {
        const matched = Object.entries(manifest.servers).find(
          ([, cfg]) => launchHash(cfg.command, cfg.args) === launchHash(upCmd, upArgs),
        );
        if (!matched) {
          findings.push({
            severity: "high",
            rule: "manifest.server-mismatch",
            configPath,
            server: serverName,
            evidence: `no server in "${manifest.file}" matches the configured upstream command and args`,
            remediation: `update "${manifest.file}" to match the exact command and args after \`--\``,
          });
        } else {
          const [manifestServer, serverCfg] = matched;
          s.manifestPath = manifest.file;
          s.manifestServer = manifestServer;
          checkPolicyRisks(configPath, serverName, serverCfg, findings);
          s.locked = checkLockStatus(manifest, manifestServer, configPath, serverName, findings);
        }
      }
    }

    applyClassification(s);
    return s;
  }

  // Direct stdio launch (not behind Pincullis)
  const s = makeServer({ transport: "stdio", behindPincullis: false, command, args: redactedArgs, envKeys });
  findings.push({
    severity: "high",
    rule: "proxy.unprotected",
    configPath,
    server: serverName,
    evidence: `server "${serverName}" runs directly without Pincullis`,
    remediation: "wrap launch with `pincullis run -m <manifest> -- <command> <args...>` and run `pincullis lock`",
  });
  const unpinned = staticUnpinnedReason(command, rawArgs);
  if (unpinned) {
    s.pinned = false;
    findings.push({
      severity: "high",
      rule: "launch.unpinned",
      configPath,
      server: serverName,
      evidence: unpinned,
      remediation: "pin an exact package version (e.g. pkg@1.2.3) or container sha256 digest",
    });
  } else {
    s.pinned = true;
  }
  const sensitiveKeys = envKeys.filter((k) => SENSITIVE_ENV_RE.test(k));
  if (sensitiveKeys.length > 0) {
    findings.push({
      severity: "medium",
      rule: "env.secret-exposed",
      configPath,
      server: serverName,
      evidence: `env passes sensitive variable name(s): ${sensitiveKeys.join(", ")}`,
      remediation: "route through Pincullis and restrict variables via env_allow",
    });
  }
  applyClassification(s, "server runs directly without Pincullis");
  return s;
}

function scanManifestFile(filePath: string): { servers: ScannedServer[]; findings: Finding[] } {
  const findings: Finding[] = [];
  const servers: ScannedServer[] = [];
  let manifest: Manifest;
  try {
    manifest = loadManifest(filePath);
  } catch (e) {
    const code = errorCode(e);
    findings.push({
      severity: "high",
      rule: code === "EACCES" || code === "EPERM" ? "config.inaccessible" : "manifest.invalid",
      configPath: filePath,
      evidence: code === "EACCES" || code === "EPERM"
        ? `manifest "${filePath}" cannot be accessed (${code})`
        : `invalid manifest "${filePath}": ${errorMessage(e)}`,
      remediation: code === "EACCES" || code === "EPERM"
        ? "check file permissions on the manifest file"
        : "fix the YAML syntax or schema errors in the manifest",
    });
    return { servers, findings };
  }

  for (const [name, cfg] of Object.entries(manifest.servers)) {
    const sf: Finding[] = [];
    const upRedacted = redactArgs(cfg.args);
    if (upRedacted.hasSecretArg) {
      sf.push({
        severity: "high",
        rule: "config.secret-in-args",
        configPath: manifest.file,
        server: name,
        evidence: "server args appear to contain an inline credential (redacted)",
        remediation: "move credentials out of CLI arguments and restrict exposure with env_allow",
      });
    }
    const unpinned = staticUnpinnedReason(cfg.command, cfg.args);
    if (unpinned) {
      sf.push({
        severity: "high",
        rule: "launch.unpinned",
        configPath: manifest.file,
        server: name,
        evidence: unpinned,
        remediation: "pin an exact package version (e.g. pkg@1.2.3) or container sha256 digest",
      });
    }
    checkPolicyRisks(manifest.file, name, cfg, sf);
    const locked = checkLockStatus(manifest, name, manifest.file, name, sf);
    const server: ScannedServer = {
      name,
      client: "pincullis-manifest",
      configPath: manifest.file,
      transport: "stdio",
      status: "PARTIAL",
      statusReason: !unpinned && locked
        ? "standalone Pincullis manifest is pinned and locked, but client routing and live verify were not checked"
        : "standalone Pincullis manifest has pinning or lockfile findings and was not verified live",
      behindPincullis: false,
      pinned: !unpinned,
      locked,
      liveVerified: false,
      upstreamCommand: cfg.command,
      upstreamArgs: upRedacted.redacted,
      manifestPath: manifest.file,
      manifestServer: name,
      envKeys: [...cfg.env_allow].sort(),
      notChecked: ["client MCP configuration routing", NOT_CHECKED_INTERNAL, NOT_CHECKED_ENV, NOT_CHECKED_LIVE],
      findings: sf,
    };
    servers.push(server);
  }
  return { servers, findings };
}

function scanConfigFile(target: DiscoveredTarget): { servers: ScannedServer[]; findings: Finding[]; counted: boolean } {
  const ext = extname(target.filePath).toLowerCase();
  if (ext === ".yaml" || ext === ".yml") {
    const res = scanManifestFile(target.filePath);
    return { ...res, counted: true };
  }

  let raw: string;
  try {
    raw = readFileSync(target.filePath, "utf8");
  } catch (e) {
    const code = errorCode(e);
    return {
      servers: [],
      findings: [{
        severity: "high",
        rule: "config.inaccessible",
        configPath: target.filePath,
        evidence: `path "${target.filePath}" cannot be accessed (${code})`,
        remediation: "check file permissions on the configuration file",
      }],
      counted: true,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    return {
      servers: [],
      findings: [{
        severity: "high",
        rule: "config.invalid-json",
        configPath: target.filePath,
        evidence: `malformed JSON in "${target.filePath}": ${errorMessage(e)}`,
        remediation: "fix JSON syntax in the MCP configuration file",
      }],
      counted: true,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      servers: [],
      findings: [{
        severity: "high",
        rule: "config.invalid-format",
        configPath: target.filePath,
        evidence: `root of "${target.filePath}" is not a JSON object`,
        remediation: "use a JSON object containing \"mcpServers\" (or \"servers\" for VS Code mcp.json)",
      }],
      counted: true,
    };
  }

  if (target.optionalSettings && !Object.hasOwn(parsed, "mcp")) {
    return { servers: [], findings: [], counted: false };
  }

  let serverMap: unknown;
  if (Object.hasOwn(parsed, "mcpServers")) {
    serverMap = parsed.mcpServers;
  } else if (Object.hasOwn(parsed, "servers")) {
    serverMap = parsed.servers;
  } else if (Object.hasOwn(parsed, "mcp") && isPlainObject(parsed.mcp) && Object.hasOwn(parsed.mcp, "servers")) {
    serverMap = parsed.mcp.servers;
  } else {
    return {
      servers: [],
      findings: [{
        severity: "high",
        rule: "config.invalid-format",
        configPath: target.filePath,
        evidence: `no "mcpServers" or "servers" object found in "${target.filePath}"`,
        remediation: "define servers under \"mcpServers\" (or \"servers\" for VS Code mcp.json)",
      }],
      counted: true,
    };
  }

  if (!isPlainObject(serverMap)) {
    return {
      servers: [],
      findings: [{
        severity: "high",
        rule: "config.invalid-format",
        configPath: target.filePath,
        evidence: `server map in "${target.filePath}" is not a JSON object`,
        remediation: "set \"mcpServers\" (or \"servers\") to a JSON object mapping server names to configs",
      }],
      counted: true,
    };
  }

  const servers = Object.entries(serverMap).map(([name, entry]) =>
    analyzeServerEntry(target.filePath, target.client, name, entry),
  );
  return { servers, findings: [], counted: true };
}

function summarize(servers: ScannedServer[], topFindings: Finding[]): ScanReport["summary"] {
  const allFindings = [...topFindings, ...servers.flatMap((s) => s.findings)];
  return {
    total: servers.length,
    protected: servers.filter((s) => s.status === "PROTECTED").length,
    partial: servers.filter((s) => s.status === "PARTIAL").length,
    unprotected: servers.filter((s) => s.status === "UNPROTECTED").length,
    findings: {
      high: allFindings.filter((f) => f.severity === "high").length,
      medium: allFindings.filter((f) => f.severity === "medium").length,
      low: allFindings.filter((f) => f.severity === "low").length,
    },
  };
}

/** Passively scans MCP client configs. Only executes servers if verify=true and confirm() returns true. */
export async function scan(paths: string[] = [], options: ScanOptions = {}): Promise<ScanReport> {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const { targets, findings: discoveryFindings, scannedPaths } = discoverTargets(paths, cwd, home);

  const configsFound: string[] = [];
  const servers: ScannedServer[] = [];
  const topFindings: Finding[] = [...discoveryFindings];

  for (const target of targets) {
    const res = scanConfigFile(target);
    if (res.counted) configsFound.push(target.filePath);
    topFindings.push(...res.findings);
    servers.push(...res.servers);
  }

  if (options.verify) {
    const candidates = servers.filter(
      (s) => s.behindPincullis && s.pinned && s.locked && s.manifestPath && s.manifestServer,
    );
    if (candidates.length > 0) {
      const confirmed = options.confirm ? await options.confirm(candidates) : false;
      if (!confirmed) {
        for (const s of candidates) {
          applyClassification(s, "behind Pincullis, pinned and locked, but live verify skipped (not confirmed)");
        }
      } else {
        for (const s of candidates) {
          try {
            const manifest = loadManifest(s.manifestPath!);
            const single: Manifest = { ...manifest, servers: { [s.manifestServer!]: manifest.servers[s.manifestServer!] } };
            const problems = await verify(single);
            if (problems.length === 0) {
              s.liveVerified = true;
              applyClassification(s, "behind Pincullis, pinned, locked, and live verification passed");
            } else {
              for (const p of problems) {
                s.findings.push({
                  severity: "high",
                  rule: p.rule,
                  configPath: s.configPath,
                  server: s.name,
                  evidence: p.message.split("\n")[0],
                  remediation: `inspect diff with \`pincullis verify -m ${s.manifestPath}\`, and only run \`pincullis lock\` if expected`,
                });
              }
              applyClassification(s, "behind Pincullis, but live verification failed");
            }
          } catch (e) {
            s.findings.push({
              severity: "high",
              rule: "verify.error",
              configPath: s.configPath,
              server: s.name,
              evidence: `live verification failed: ${errorMessage(e)}`,
              remediation: `run \`pincullis verify -m ${s.manifestPath}\` to inspect the error`,
            });
            applyClassification(s, "behind Pincullis, but live verification failed");
          }
        }
      }
    }
  }

  const findings = [...topFindings, ...servers.flatMap((s) => s.findings)];
  return {
    scannedPaths,
    configsFound,
    servers,
    findings,
    summary: summarize(servers, topFindings),
  };
}

export function scanExitCode(report: ScanReport): number {
  if (report.findings.some((f) => f.severity === "high" || f.severity === "medium")) return 1;
  if (report.servers.some((s) => s.status !== "PROTECTED")) return 1;
  return 0;
}

export function formatScanReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`Scanned ${report.configsFound.length} config file(s), found ${report.servers.length} MCP server(s).`);

  const configFindings = report.findings.filter((f) => !f.server);
  if (configFindings.length > 0) {
    lines.push("", "Config findings:");
    for (const f of configFindings) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.rule} (${f.configPath}): ${f.evidence}`);
      lines.push(`    Fix: ${f.remediation}`);
    }
  }

  for (const s of report.servers) {
    lines.push("", `[${s.status}] ${s.client} / ${s.name} (${s.configPath})`);
    lines.push(`  reason: ${s.statusReason}`);
    lines.push(`  checks: behindPincullis=${s.behindPincullis} pinned=${s.pinned} locked=${s.locked} liveVerified=${s.liveVerified}`);
    if (s.envKeys.length > 0) lines.push(`  env keys: ${s.envKeys.join(", ")}`);
    if (s.notChecked.length > 0) lines.push(`  not checked: ${s.notChecked.join("; ")}`);
    for (const f of s.findings) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.rule}: ${f.evidence}`);
      lines.push(`    Fix: ${f.remediation}`);
    }
  }

  lines.push(
    "",
    `Summary: ${report.summary.protected} PROTECTED, ${report.summary.partial} PARTIAL, ${report.summary.unprotected} UNPROTECTED`,
    `Findings: ${report.summary.findings.high} high, ${report.summary.findings.medium} medium, ${report.summary.findings.low} low`,
  );
  return lines.join("\n");
}
