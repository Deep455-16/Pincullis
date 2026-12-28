import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { captureExecutableIntegrity, resolveExecutablePath, type ExecutableIntegrity } from "./integrity.js";
import type { ServerConfig } from "./manifest.js";
import { applyOwnerOnlyPermissions } from "./platform.js";
import { realPathOf } from "./policy.js";

const PINCULLIS_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));

export type SandboxBackend =
  | "darwin-seatbelt"
  | "linux-bwrap"
  | "linux-landlock"
  | "win32-unsupported"
  | "unsupported";

export interface PlatformSandboxProbe {
  platform: NodeJS.Platform;
  backend: SandboxBackend;
  available: boolean;
  isolationLevel: "os-kernel" | "none";
  networkIsolation: boolean;
  reason: string;
}

export interface SandboxActivationState {
  status: "ACTIVE" | "UNAVAILABLE" | "DISABLED";
  backend: SandboxBackend;
  isolationLevel: "os-kernel" | "none";
  networkIsolation: boolean;
  reason: string;
}

export interface SandboxProbeOptions {
  forceRefresh?: boolean;
  simulateUnavailableReason?: string;
}

export interface WrappedSandboxExecution {
  command: string;
  args: string[];
  env: Record<string, string>;
  state: SandboxActivationState;
  cleanup: () => void;
}

export class SandboxUnavailableError extends Error {
  public readonly rule = "sandbox.unavailable";
  constructor(message: string) {
    super(`BLOCKED (sandbox.unavailable): ${message}`);
    this.name = "SandboxUnavailableError";
  }
}

const SENSITIVE_HOME_ITEMS = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".netrc",
  ".npmrc",
  ".pypirc",
  ".docker",
  ".kube",
  ".git-credentials",
  ".zsh_history",
  ".bash_history",
  ".env",
];

const PACKAGE_LAUNCHERS = new Set(["npx", "bunx", "uvx", "pipx"]);
const CONTROL_FILES = [
  "pincullis.yaml",
  "pincullis.yml",
  "pincullis.manifest.draft.yaml",
  "pincullis.lock.json",
  "pincullis.lock.json.sig",
  "pincullis.audit.jsonl",
  ".pincullis",
  ".pincullis-backups",
];

let cachedProbe: PlatformSandboxProbe | undefined;

function probeDarwinSeatbelt(): PlatformSandboxProbe {
  const sbExec = "/usr/bin/sandbox-exec";
  if (!existsSync(sbExec)) {
    return {
      platform: "darwin",
      backend: "darwin-seatbelt",
      available: false,
      isolationLevel: "none",
      networkIsolation: false,
      reason: "/usr/bin/sandbox-exec is not present on this macOS host",
    };
  }
  const test = spawnSync(sbExec, ["-p", "(version 1)(allow default)", "/usr/bin/true"], {
    encoding: "utf8",
    timeout: 5_000,
  });
  if (test.status === 0) {
    return {
      platform: "darwin",
      backend: "darwin-seatbelt",
      available: true,
      isolationLevel: "os-kernel",
      networkIsolation: true,
      reason: "macOS Seatbelt (/usr/bin/sandbox-exec) is available and operational",
    };
  }
  const stderr = (test.stderr ?? "").trim().replace(/\s+/g, " ");
  return {
    platform: "darwin",
    backend: "darwin-seatbelt",
    available: false,
    isolationLevel: "none",
    networkIsolation: false,
    reason: stderr
      ? `macOS sandbox-exec cannot apply nested profile: ${stderr}`
      : `macOS sandbox-exec exited with status ${test.status ?? "unknown"}`,
  };
}

function probeLinuxSandbox(): PlatformSandboxProbe {
  const bwrap = spawnSync("bwrap", ["--ro-bind", "/", "/", "--unshare-net", "/bin/true"], {
    encoding: "utf8",
    timeout: 5_000,
  });
  if (!bwrap.error && bwrap.status === 0) {
    return {
      platform: "linux",
      backend: "linux-bwrap",
      available: true,
      isolationLevel: "os-kernel",
      networkIsolation: true,
      reason: "Linux bubblewrap (bwrap) mount and network namespace isolation is available",
    };
  }

  // Fallback: probe unprivileged Linux Landlock LSM via python3 ctypes (kernel >= 5.13).
  const landlockProbe = `
import ctypes, os, sys
SYS_landlock_create_ruleset = 444
try:
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(SYS_landlock_create_ruleset, None, 0, 1)
    if abi >= 1:
        print(abi)
        sys.exit(0)
    sys.exit(2)
except Exception:
    sys.exit(3)
`;
  const py = spawnSync("python3", ["-c", landlockProbe], { encoding: "utf8", timeout: 5_000 });
  if (!py.error && py.status === 0) {
    const abi = Number((py.stdout ?? "0").trim());
    return {
      platform: "linux",
      backend: "linux-landlock",
      available: true,
      isolationLevel: "os-kernel",
      networkIsolation: Number.isFinite(abi) && abi >= 4,
      reason: `Linux Landlock LSM ABI v${abi || 1} is available (via python3 ctypes launcher)`,
    };
  }

  return {
    platform: "linux",
    backend: "unsupported",
    available: false,
    isolationLevel: "none",
    networkIsolation: false,
    reason: "Neither bubblewrap (bwrap) nor Linux Landlock LSM (kernel >= 5.13 with python3) is available in this environment",
  };
}

/** Probes runtime availability of OS kernel sandboxing without silently downgrading. */
export function probePlatformSandbox(options: SandboxProbeOptions = {}): PlatformSandboxProbe {
  if (options.simulateUnavailableReason) {
    return {
      platform: process.platform,
      backend: process.platform === "darwin" ? "darwin-seatbelt" : process.platform === "win32" ? "win32-unsupported" : "unsupported",
      available: false,
      isolationLevel: "none",
      networkIsolation: false,
      reason: options.simulateUnavailableReason,
    };
  }
  if (!options.forceRefresh && cachedProbe) return cachedProbe;
  let result: PlatformSandboxProbe;
  if (process.platform === "darwin") {
    result = probeDarwinSeatbelt();
  } else if (process.platform === "linux") {
    result = probeLinuxSandbox();
  } else if (process.platform === "win32") {
    result = {
      platform: "win32",
      backend: "win32-unsupported",
      available: false,
      isolationLevel: "none",
      networkIsolation: false,
      reason: "Windows OS-level process sandbox (AppContainer/Job Objects) is not implemented; sandbox.mode=required fails closed",
    };
  } else {
    result = {
      platform: process.platform,
      backend: "unsupported",
      available: false,
      isolationLevel: "none",
      networkIsolation: false,
      reason: `Platform "${process.platform}" has no supported Pincullis OS sandbox backend`,
    };
  }
  cachedProbe = result;
  return result;
}

function safeRealOrNull(p: string): string | undefined {
  try {
    return realPathOf(p);
  } catch {
    return undefined;
  }
}

function staticGlobRoot(pattern: string, cwd: string): string | undefined {
  const expanded = pattern === "~" || pattern.startsWith("~/") ? join(homedir(), pattern.slice(1)) : pattern;
  const normalized = expanded.replace(/^\.\//, "");
  const wildcardIdx = normalized.search(/[*?]/);
  const prefix = wildcardIdx >= 0 ? normalized.slice(0, wildcardIdx) : normalized;
  if (!prefix || prefix === "/") {
    return pattern.trim() === "/" || pattern.trim() === "/**" ? "/" : undefined;
  }
  const abs = isAbsolute(prefix) ? prefix : resolve(cwd, prefix);
  const trimmed = wildcardIdx >= 0 ? abs.replace(/\/+$/, "") : abs;
  const candidate = wildcardIdx >= 0 && !prefix.endsWith("/") ? dirname(trimmed) : trimmed;
  return safeRealOrNull(candidate);
}

function escapeSbpl(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function normSandboxPath(p: string): string {
  const s = p.replace(/\\/g, "/").replace(/\/+$/, "");
  return process.platform === "win32" ? s.toLowerCase() : s;
}

function isInsideOrEqual(candidate: string, root: string): boolean {
  const c = normSandboxPath(candidate);
  const r = normSandboxPath(root);
  return c === r || c.startsWith(`${r}/`);
}

function collectRuntimeDirs(execResolvedPath: string, realCwd: string): string[] {
  const dirs = new Set<string>();
  const homeReal = safeRealOrNull(homedir()) ?? homedir();
  const excludedSubtrees = [realCwd, safeRealOrNull(tmpdir()) ?? tmpdir(), "/tmp", "/private/tmp"];
  // Walk up from /.../versions/node/v24.x/bin/node -> allow .../v24.x prefix read-only.
  const binDir = dirname(execResolvedPath);
  const parent = dirname(binDir);
  const candidate = parent !== "/" && basename(binDir) === "bin" ? parent : binDir;
  if (
    candidate === "/" ||
    candidate === homeReal ||
    candidate === homedir() ||
    excludedSubtrees.some((r) => isInsideOrEqual(candidate, r))
  ) {
    return [];
  }
  dirs.add(candidate);
  return [...dirs];
}

function collectNodeSupportPaths(entrypoint: string, stopDir: string): { files: string[]; dirs: string[] } {
  const files: string[] = [];
  const dirs: string[] = [];
  let cur = dirname(entrypoint);
  const normStop = resolve(stopDir);
  for (let i = 0; i < 6; i++) {
    const pkg = join(cur, "package.json");
    if (existsSync(pkg)) files.push(pkg);
    const nm = join(cur, "node_modules");
    if (existsSync(nm)) dirs.push(nm);
    if (cur === normStop || dirname(cur) === cur) break;
    cur = dirname(cur);
  }
  return { files, dirs };
}

interface SandboxPolicyPaths {
  readDirs: string[];
  readFiles: string[];
  writeDirs: string[];
  writeFiles: string[];
  denyReadDirs: string[];
  denyReadFiles: string[];
  denyWriteFiles: string[];
  symlinkAliases: Array<{ linkPath: string; targetPath: string }>;
  allowNetwork: boolean;
}

function deriveSandboxPaths(
  execCommand: string,
  config: ServerConfig,
  cwd: string,
  env: Record<string, string>,
  sandboxTmp: string,
  integrity?: ExecutableIntegrity,
): SandboxPolicyPaths {
  const readDirs = new Set<string>();
  const readFiles = new Set<string>();
  const writeDirs = new Set<string>([sandboxTmp]);
  const writeFiles = new Set<string>();
  const denyReadDirs = new Set<string>();
  const denyReadFiles = new Set<string>();
  const denyWriteFiles = new Set<string>();
  const symlinkAliases = new Map<string, string>();

  const realCwd = safeRealOrNull(cwd) ?? resolve(cwd);
  readDirs.add(sandboxTmp);

  const addSymlinkAlias = (rawPath: string, resolvedTarget: string) => {
    const lexRealCwd = isAbsolute(rawPath) ? resolve(rawPath) : resolve(realCwd, rawPath);
    if (lexRealCwd !== resolvedTarget) symlinkAliases.set(lexRealCwd, resolvedTarget);
    const lexOrigCwd = isAbsolute(rawPath) ? resolve(rawPath) : resolve(cwd, rawPath);
    if (lexOrigCwd !== resolvedTarget) symlinkAliases.set(lexOrigCwd, resolvedTarget);
  };

  // OS runtime libraries & system paths.
  if (process.platform === "darwin") {
    for (const d of ["/System", "/usr", "/bin", "/sbin", "/Library", "/private/etc", "/private/var/db", "/dev", "/opt/homebrew", "/usr/local/lib", "/usr/local/share"]) {
      if (existsSync(d)) readDirs.add(d);
    }
    writeDirs.add("/dev");
  } else {
    for (const d of ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc/self"]) {
      if (existsSync(d)) readDirs.add(d);
    }
    writeFiles.add("/dev/null");
  }

  // Always allow the actual command passed to spawn (e.g. staged binary copy from prepareVerifiedExecution).
  const execCandidate = (execCommand.includes("/") || execCommand.includes("\\"))
    ? (isAbsolute(execCommand) ? resolve(execCommand) : resolve(realCwd, execCommand))
    : resolveExecutablePath(execCommand, realCwd, env.PATH);
  const realExec = safeRealOrNull(execCandidate);
  if (realExec && existsSync(realExec)) {
    readFiles.add(realExec);
    denyWriteFiles.add(realExec);
    addSymlinkAlias(execCandidate, realExec);
  }

  // Executable, shebang interpreter, and entrypoint pins (best-effort capture when called without lock integrity).
  let effectiveIntegrity = integrity;
  if (!effectiveIntegrity) {
    try {
      effectiveIntegrity = captureExecutableIntegrity(config, realCwd, env);
    } catch {
      // Fallback: resolve command path only without failing connect() when no lockfile was provided.
      const resolvedCmd = resolveExecutablePath(config.command, realCwd, env.PATH);
      const realCmd = safeRealOrNull(resolvedCmd);
      if (realCmd && existsSync(realCmd)) {
        readFiles.add(realCmd);
        denyWriteFiles.add(realCmd);
        addSymlinkAlias(resolvedCmd, realCmd);
        for (const d of collectRuntimeDirs(realCmd, realCwd)) readDirs.add(d);
      }
    }
  }

  const pinnedFiles: string[] = [];
  if (effectiveIntegrity) {
    pinnedFiles.push(effectiveIntegrity.command.resolvedPath);
    addSymlinkAlias(effectiveIntegrity.command.configuredPath, effectiveIntegrity.command.resolvedPath);
    for (const d of collectRuntimeDirs(effectiveIntegrity.command.resolvedPath, realCwd)) readDirs.add(d);
    if (effectiveIntegrity.shebangInterpreter) {
      pinnedFiles.push(effectiveIntegrity.shebangInterpreter.resolvedPath);
      addSymlinkAlias(effectiveIntegrity.shebangInterpreter.configuredPath, effectiveIntegrity.shebangInterpreter.resolvedPath);
      for (const d of collectRuntimeDirs(effectiveIntegrity.shebangInterpreter.resolvedPath, realCwd)) readDirs.add(d);
    }
    for (const ep of effectiveIntegrity.entrypoints) {
      pinnedFiles.push(ep.resolvedPath);
      addSymlinkAlias(ep.configuredPath, ep.resolvedPath);
      const support = collectNodeSupportPaths(ep.resolvedPath, realCwd);
      for (const f of support.files) readFiles.add(f);
      for (const d of support.dirs) readDirs.add(d);
    }
  }
  for (const pf of pinnedFiles) {
    readFiles.add(pf);
    denyWriteFiles.add(pf);
  }

  // Allow Node runtime prefix when PATH is allowed so #!/usr/bin/env node shebangs resolve cleanly.
  if (config.env_allow.includes("PATH")) {
    const execReal = safeRealOrNull(process.execPath);
    if (execReal) {
      readFiles.add(execReal);
      for (const d of collectRuntimeDirs(execReal, realCwd)) readDirs.add(d);
    }
  }

  // Allow Pincullis's own package.json & node_modules read-only for SDK imports in isolated temp scripts.
  const pincullisSupport = collectNodeSupportPaths(join(PINCULLIS_ROOT, "dist", "cli.js"), PINCULLIS_ROOT);
  for (const f of pincullisSupport.files) readFiles.add(f);
  for (const d of pincullisSupport.dirs) readDirs.add(d);

  // Regular non-protected files passed explicitly in server.args (e.g. state.json, rt-server.json).
  const controlSet = new Set(CONTROL_FILES.map((n) => join(realCwd, n).toLowerCase()));
  for (const arg of config.args) {
    if (!arg || arg.startsWith("-")) continue;
    const candidate = isAbsolute(arg) ? resolve(arg) : resolve(realCwd, arg);
    const realCand = safeRealOrNull(candidate);
    if (!realCand) continue;
    if (controlSet.has(realCand.toLowerCase()) || controlSet.has(candidate.toLowerCase())) continue;
    try {
      const st = lstatSync(realCand);
      if (st.isFile()) {
        readFiles.add(realCand);
        addSymlinkAlias(arg, realCand);
      }
    } catch {
      // ignore missing/inaccessible non-file arg tokens
    }
  }

  // Package launcher caches (ONLY when launcher is npx/bunx/uvx/pipx and HOME is in env_allow).
  const cmdBin = basename(config.command).replace(/\.(cmd|exe)$/i, "").toLowerCase();
  if (PACKAGE_LAUNCHERS.has(cmdBin) && config.env_allow.includes("HOME")) {
    const userHome = safeRealOrNull(env.HOME ?? homedir());
    if (userHome) {
      for (const sub of [".npm", ".cache/uv", ".cache/pip", ".bun"]) {
        const p = join(userHome, sub);
        if (existsSync(p)) {
          readDirs.add(p);
          writeDirs.add(p);
        }
      }
    }
  }

  // Declared tool allow.paths roots (never broadens to manifest.dir or os.tmpdir()).
  for (const toolPol of Object.values(config.tools)) {
    for (const pattern of toolPol.allow.paths) {
      const root = staticGlobRoot(pattern, realCwd);
      if (!root) continue;
      if (existsSync(root)) {
        try {
          if (lstatSync(root).isFile()) {
            readFiles.add(root);
            writeFiles.add(root);
          } else {
            readDirs.add(root);
            writeDirs.add(root);
          }
        } catch {
          readDirs.add(root);
        }
      } else {
        readDirs.add(root);
        writeDirs.add(root);
      }
    }
    for (const pattern of toolPol.deny.paths) {
      const root = staticGlobRoot(pattern, realCwd);
      if (root && root !== "/" && existsSync(root) && !pattern.includes("*")) {
        try {
          if (lstatSync(root).isDirectory()) denyReadDirs.add(root);
          else denyReadFiles.add(root);
        } catch {
          // ignore
        }
      }
    }
  }

  // Explicit per-server sandbox overrides.
  if (config.sandbox) {
    for (const p of config.sandbox.allow_read) {
      const r = safeRealOrNull(isAbsolute(p) ? p : resolve(realCwd, p));
      if (!r) continue;
      addSymlinkAlias(p, r);
      try {
        if (existsSync(r) && lstatSync(r).isDirectory()) readDirs.add(r);
        else readFiles.add(r);
      } catch {
        readFiles.add(r);
      }
    }
    for (const p of config.sandbox.allow_write) {
      const r = safeRealOrNull(isAbsolute(p) ? p : resolve(realCwd, p));
      if (!r) continue;
      addSymlinkAlias(p, r);
      try {
        if (existsSync(r) && lstatSync(r).isDirectory()) {
          readDirs.add(r);
          writeDirs.add(r);
        } else {
          readFiles.add(r);
          writeFiles.add(r);
        }
      } catch {
        readFiles.add(r);
        writeFiles.add(r);
      }
    }
    for (const p of config.sandbox.deny_read) {
      const r = safeRealOrNull(isAbsolute(p) ? p : resolve(realCwd, p));
      if (!r) continue;
      try {
        if (existsSync(r) && lstatSync(r).isDirectory()) denyReadDirs.add(r);
        else denyReadFiles.add(r);
      } catch {
        denyReadFiles.add(r);
      }
    }
  }

  // Explicit denies on sensitive HOME directories/files (both os.homedir() and env.HOME).
  const homeRoots = new Set<string>();
  const h1 = safeRealOrNull(homedir());
  if (h1) homeRoots.add(h1);
  if (env.HOME) {
    const h2 = safeRealOrNull(env.HOME);
    if (h2) homeRoots.add(h2);
  }
  for (const h of homeRoots) {
    for (const item of SENSITIVE_HOME_ITEMS) {
      const target = join(h, item);
      denyReadDirs.add(target);
      denyReadFiles.add(target);
    }
  }

  // Explicit denies on Pincullis control/backup files inside manifest dir.
  for (const cf of CONTROL_FILES) {
    const p = join(realCwd, cf);
    denyReadFiles.add(p);
    denyReadDirs.add(p);
    denyWriteFiles.add(p);
  }

  const networkMode = config.sandbox?.network ?? "auto";
  const hasUrlPolicy = Object.values(config.tools).some((t) => t.url_args.length > 0 && t.allow.hosts.length > 0);
  const allowNetwork = networkMode === "allow" || (networkMode === "auto" && hasUrlPolicy);

  return {
    readDirs: [...readDirs],
    readFiles: [...readFiles],
    writeDirs: [...writeDirs],
    writeFiles: [...writeFiles],
    denyReadDirs: [...denyReadDirs],
    denyReadFiles: [...denyReadFiles],
    denyWriteFiles: [...denyWriteFiles],
    symlinkAliases: [...symlinkAliases.entries()].map(([linkPath, targetPath]) => ({ linkPath, targetPath })),
    allowNetwork,
  };
}

function buildDarwinSbplProfile(paths: SandboxPolicyPaths, realCwd: string): string {
  const lines: string[] = [
    "(version 1)",
    "(allow default)",
    "(deny file-read-data)",
    "(deny file-write*)",
    // Allow reading the root directory entry and cwd directory entry itself (required by
    // dyld/libuv process.cwd() on macOS); does NOT grant read access to child files.
    '(allow file-read-data (literal "/"))',
    `(allow file-read-data (literal "${escapeSbpl(realCwd)}"))`,
  ];
  for (const d of paths.readDirs) lines.push(`(allow file-read-data (subpath "${escapeSbpl(d)}"))`);
  for (const f of paths.readFiles) lines.push(`(allow file-read-data (literal "${escapeSbpl(f)}"))`);
  for (const d of paths.writeDirs) lines.push(`(allow file-write* (subpath "${escapeSbpl(d)}"))`);
  for (const f of paths.writeFiles) lines.push(`(allow file-write* (literal "${escapeSbpl(f)}"))`);
  for (const d of paths.denyReadDirs) lines.push(`(deny file-read-data (subpath "${escapeSbpl(d)}"))`);
  for (const f of paths.denyReadFiles) lines.push(`(deny file-read-data (literal "${escapeSbpl(f)}"))`);
  for (const f of paths.denyWriteFiles) lines.push(`(deny file-write* (literal "${escapeSbpl(f)}"))`);
  if (!paths.allowNetwork) lines.push("(deny network*)");
  return lines.join("\n") + "\n";
}

/** Builds bubblewrap CLI arguments preserving verified symlink aliases outside bind-mounted dirs. */
export function buildLinuxBwrapArgs(
  sandboxPaths: Pick<SandboxPolicyPaths, "readDirs" | "readFiles" | "writeDirs" | "writeFiles" | "symlinkAliases" | "allowNetwork">,
  realCwd: string,
  command: string,
  args: string[],
): string[] {
  const bw: string[] = ["--die-with-parent"];
  if (!sandboxPaths.allowNetwork) bw.push("--unshare-net");
  const boundDirs: string[] = ["/dev", "/proc"];
  const boundFiles = new Set<string>();
  for (const d of sandboxPaths.readDirs) {
    if (existsSync(d)) {
      bw.push("--ro-bind", d, d);
      boundDirs.push(d);
    }
  }
  for (const f of sandboxPaths.readFiles) {
    if (existsSync(f)) {
      bw.push("--ro-bind", f, f);
      boundFiles.add(f);
    }
  }
  for (const d of sandboxPaths.writeDirs) {
    if (existsSync(d)) {
      bw.push("--bind", d, d);
      boundDirs.push(d);
    }
  }
  for (const f of sandboxPaths.writeFiles) {
    if (existsSync(f)) {
      bw.push("--bind", f, f);
      boundFiles.add(f);
    }
  }
  for (const { linkPath, targetPath } of sandboxPaths.symlinkAliases) {
    if (!existsSync(targetPath)) continue;
    if (boundFiles.has(linkPath)) continue;
    const aliasParent = dirname(linkPath);
    const realAliasParent = safeRealOrNull(aliasParent);
    const coveredByMount = boundDirs.some((d) => {
      if (!isInsideOrEqual(linkPath, d)) return false;
      const realD = safeRealOrNull(d);
      return Boolean(realAliasParent && realD && normSandboxPath(realAliasParent) === normSandboxPath(resolve(realD, relative(d, aliasParent))));
    });
    if (coveredByMount) continue;
    bw.push("--symlink", targetPath, linkPath);
  }
  bw.push("--dev-bind", "/dev", "/dev", "--proc", "/proc", "--dir", realCwd, "--chdir", realCwd, "--", command, ...args);
  return bw;
}

function buildLinuxLandlockLauncher(paths: SandboxPolicyPaths, targetCmd: string, targetArgs: string[]): string {
  const spec = JSON.stringify({
    readDirs: paths.readDirs,
    readFiles: paths.readFiles,
    writeDirs: paths.writeDirs,
    writeFiles: paths.writeFiles,
    allowNetwork: paths.allowNetwork,
    cmd: targetCmd,
    args: targetArgs,
  });
  return `
import ctypes, json, os, sys
spec = json.loads(${JSON.stringify(spec)})
SYS_landlock_create_ruleset = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38
O_PATH = 0x200000
O_CLOEXEC = 0x80000

ACCESS_FS_EXECUTE = 1 << 0
ACCESS_FS_WRITE_FILE = 1 << 1
ACCESS_FS_READ_FILE = 1 << 2
ACCESS_FS_READ_DIR = 1 << 3
ACCESS_FS_REMOVE_DIR = 1 << 4
ACCESS_FS_REMOVE_FILE = 1 << 5
ACCESS_FS_MAKE_CHAR = 1 << 6
ACCESS_FS_MAKE_DIR = 1 << 7
ACCESS_FS_MAKE_REG = 1 << 8
ACCESS_FS_MAKE_SOCK = 1 << 9
ACCESS_FS_MAKE_FIFO = 1 << 10
ACCESS_FS_MAKE_BLOCK = 1 << 11
ACCESS_FS_MAKE_SYM = 1 << 12
ACCESS_FS_REFER = 1 << 13
ACCESS_FS_TRUNCATE = 1 << 14

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
abi = libc.syscall(ctypes.c_long(SYS_landlock_create_ruleset), ctypes.c_void_p(None), ctypes.c_size_t(0), ctypes.c_uint32(1))
if abi < 1:
    sys.stderr.write("Landlock ABI unavailable\\n")
    sys.exit(126)

handled_fs = (1 << 13) - 1
if abi >= 2: handled_fs |= ACCESS_FS_REFER
if abi >= 3: handled_fs |= ACCESS_FS_TRUNCATE

class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]

class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

handled_net = 0 if (spec["allowNetwork"] or abi < 4) else 3  # BIND_TCP | CONNECT_TCP
attr = RulesetAttr(handled_fs, handled_net)
size = 8 if abi < 4 else ctypes.sizeof(attr)
ruleset_fd = libc.syscall(ctypes.c_long(SYS_landlock_create_ruleset), ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
if ruleset_fd < 0:
    sys.stderr.write(f"landlock_create_ruleset failed: errno={ctypes.get_errno()}\\n")
    sys.exit(126)

read_mask = (ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR) & handled_fs
write_mask = (ACCESS_FS_WRITE_FILE | ACCESS_FS_REMOVE_DIR | ACCESS_FS_REMOVE_FILE | ACCESS_FS_MAKE_DIR | ACCESS_FS_MAKE_REG | ACCESS_FS_MAKE_SYM | ACCESS_FS_TRUNCATE | ACCESS_FS_REFER) & handled_fs

def add_path(path, mask):
    try:
        fd = os.open(path, O_PATH | O_CLOEXEC)
    except OSError:
        return
    try:
        pb = PathBeneathAttr(mask, fd)
        libc.syscall(ctypes.c_long(SYS_landlock_add_rule), ctypes.c_int(ruleset_fd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(pb), ctypes.c_uint32(0))
    finally:
        os.close(fd)

for p in spec["readDirs"]: add_path(p, read_mask)
for p in spec["readFiles"]: add_path(p, (ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE) & handled_fs)
for p in spec["writeDirs"]: add_path(p, read_mask | write_mask)
for p in spec["writeFiles"]: add_path(p, (ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE) & handled_fs)

if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
    sys.stderr.write("PR_SET_NO_NEW_PRIVS failed\\n")
    sys.exit(126)
if libc.syscall(ctypes.c_long(SYS_landlock_restrict_self), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
    sys.stderr.write(f"landlock_restrict_self failed: errno={ctypes.get_errno()}\\n")
    sys.exit(126)
os.close(ruleset_fd)
os.execvpe(spec["cmd"], [spec["cmd"], *spec["args"]], os.environ)
`;
}

/**
 * Wraps an upstream command in the strongest available OS kernel sandbox backend.
 * When sandbox.mode === "required" and no kernel boundary can be established,
 * throws SandboxUnavailableError instead of silently downgrading.
 */
export function wrapWithProcessSandbox(
  command: string,
  args: string[],
  config: ServerConfig,
  cwd: string,
  env: Record<string, string>,
  integrity?: ExecutableIntegrity,
  probeOptions?: SandboxProbeOptions,
): WrappedSandboxExecution {
  const mode = config.sandbox?.mode ?? "auto";
  if (mode === "off") {
    return {
      command,
      args,
      env,
      state: {
        status: "DISABLED",
        backend: probePlatformSandbox(probeOptions).backend,
        isolationLevel: "none",
        networkIsolation: false,
        reason: "sandbox.mode is explicitly set to \"off\" in manifest",
      },
      cleanup: () => {},
    };
  }

  const probe = probePlatformSandbox(probeOptions);
  if (!probe.available) {
    if (mode === "required") {
      throw new SandboxUnavailableError(
        `sandbox.mode is "required" but OS isolation is unavailable on ${probe.platform}: ${probe.reason}`,
      );
    }
    return {
      command,
      args,
      env,
      state: {
        status: "UNAVAILABLE",
        backend: probe.backend,
        isolationLevel: "none",
        networkIsolation: false,
        reason: probe.reason,
      },
      cleanup: () => {},
    };
  }

  const sandboxTmp = realpathSync(mkdtempSync(join(tmpdir(), "pincullis-sb-")));
  applyOwnerOnlyPermissions(sandboxTmp, 0o700, true);
  const cleanup = () => {
    try { rmSync(sandboxTmp, { recursive: true, force: true }); } catch { /* ignore */ }
  };

  const sandboxPaths = deriveSandboxPaths(command, config, cwd, env, sandboxTmp, integrity);
  const childEnv: Record<string, string> = { ...env, TMPDIR: sandboxTmp };
  const cmdBin = basename(config.command).replace(/\.(cmd|exe)$/i, "").toLowerCase();
  if (!sandboxPaths.allowNetwork && cmdBin === "npx" && !childEnv.npm_config_offline) {
    // Prevent npx from stalling against registry.npmjs.org when network isolation is enforced.
    childEnv.npm_config_offline = "true";
  }

  if (probe.backend === "darwin-seatbelt") {
    const profile = buildDarwinSbplProfile(sandboxPaths, safeRealOrNull(cwd) ?? resolve(cwd));
    return {
      command: "/usr/bin/sandbox-exec",
      args: ["-p", profile, command, ...args],
      env: childEnv,
      state: {
        status: "ACTIVE",
        backend: "darwin-seatbelt",
        isolationLevel: "os-kernel",
        networkIsolation: !sandboxPaths.allowNetwork,
        reason: sandboxPaths.allowNetwork
          ? "macOS Seatbelt active (filesystem isolated; network permitted by policy)"
          : "macOS Seatbelt active (filesystem and network isolated)",
      },
      cleanup,
    };
  }

  if (probe.backend === "linux-bwrap") {
    const realCwd = safeRealOrNull(cwd) ?? resolve(cwd);
    const bw = buildLinuxBwrapArgs(sandboxPaths, realCwd, command, args);
    return {
      command: "bwrap",
      args: bw,
      env: childEnv,
      state: {
        status: "ACTIVE",
        backend: "linux-bwrap",
        isolationLevel: "os-kernel",
        networkIsolation: !sandboxPaths.allowNetwork,
        reason: sandboxPaths.allowNetwork
          ? "Linux bubblewrap namespace isolation active (filesystem isolated; network permitted by policy)"
          : "Linux bubblewrap namespace isolation active (filesystem and network isolated)",
      },
      cleanup,
    };
  }

  if (probe.backend === "linux-landlock") {
    const script = buildLinuxLandlockLauncher(sandboxPaths, command, args);
    return {
      command: "python3",
      args: ["-c", script],
      env: childEnv,
      state: {
        status: "ACTIVE",
        backend: "linux-landlock",
        isolationLevel: "os-kernel",
        networkIsolation: probe.networkIsolation && !sandboxPaths.allowNetwork,
        reason: probe.reason,
      },
      cleanup,
    };
  }

  cleanup();
  if (mode === "required") {
    throw new SandboxUnavailableError(probe.reason);
  }
  return {
    command,
    args,
    env,
    state: {
      status: "UNAVAILABLE",
      backend: probe.backend,
      isolationLevel: "none",
      networkIsolation: false,
      reason: probe.reason,
    },
    cleanup: () => {},
  };
}
