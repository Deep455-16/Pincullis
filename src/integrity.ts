import { createHash } from "node:crypto";
import {
  accessSync,
  closeSync,
  constants,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdtempSync,
  openSync,
  realpathSync,
  statSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, extname, join, resolve } from "node:path";
import { z } from "zod";
import type { ServerConfig } from "./manifest.js";
import { applyOwnerOnlyPermissions, removeTempDirSync } from "./platform.js";
import { safeReadFileBufferNoFollow } from "./safefs.js";

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

export const fileArtifactPinSchema = z.strictObject({
  configuredPath: z.string(),
  resolvedPath: z.string(),
  isSymlink: z.boolean(),
  sha256: sha256Hex,
  size: z.number().int().nonnegative(),
});

export const executableIntegritySchema = z.strictObject({
  algorithm: z.literal("sha256"),
  command: fileArtifactPinSchema,
  shebangInterpreter: fileArtifactPinSchema.optional(),
  entrypoints: z.array(fileArtifactPinSchema),
  coverage: z.enum(["top-level-and-entrypoints", "launcher-and-package-spec"]),
  limitations: z.array(z.string()),
});

export type FileArtifactPin = z.infer<typeof fileArtifactPinSchema>;
export type ExecutableIntegrity = z.infer<typeof executableIntegritySchema>;

export interface IntegrityProblem {
  rule: string;
  tool: string;
  message: string;
}

export interface VerifiedExecutionPlan {
  command: string;
  args: string[];
  stagedBinaryPath?: string;
  reverify: () => IntegrityProblem[];
  cleanup: () => void;
}

const MAX_STAGE_BINARY_BYTES = 32 * 1024 * 1024;
const PACKAGE_LAUNCHERS = new Set(["npx", "bunx", "uvx"]);
const KNOWN_INTERPRETERS = new Set([
  "node", "nodejs", "python", "python3", "ruby", "perl", "bun", "deno", "tsx", "ts-node", "sh", "bash", "zsh", "dash", "fish",
]);
const NODE_LIKE_INTERPRETERS = new Set(["node", "nodejs", "bun", "deno", "tsx", "ts-node"]);
const NODE_PRELOAD_FLAGS = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader"]);
const NODE_VALUE_FLAGS = new Set([
  "-C", "--conditions", "--input-type", "--title", "--max-old-space-size", "--inspect", "--inspect-brk", "--env-file",
]);
const NODE_INLINE_EVAL_FLAGS = new Set(["-e", "--eval", "-p", "--print"]);
const PYTHON_VALUE_FLAGS = new Set(["-W", "-X", "-m", "-c"]);
const SCRIPT_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".pl", ".sh"]);

const sha256Buf = (buf: Buffer) => createHash("sha256").update(buf).digest("hex");

/** Builds the exact filtered environment passed to upstream servers (shared by lock, verify, scan, run). */
export function buildEffectiveEnv(config: ServerConfig, cwd: string, reservedEnvNames: ReadonlySet<string> = new Set(["PINCULLIS_IDENTITY", "PINCULLIS_AUTH_TOKEN", "PINCULLIS_P8_AUDIT_KEY"])): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of config.env_allow) {
    if (reservedEnvNames.has(key)) continue;
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  if (config.env_allow.includes("PATH")) {
    const parts: string[] = [];
    if (config.command.includes("/") || config.command.includes("\\")) {
      parts.push(dirname(resolve(cwd, config.command)));
    }
    parts.push(dirname(process.execPath));
    parts.push(...(process.env.PATH ?? "").split(delimiter).filter(Boolean));
    env.PATH = [...new Set(parts)].join(delimiter);
  }
  return env;
}

function isExecutableFile(candidate: string): boolean {
  try {
    const st = statSync(candidate);
    if (!st.isFile()) return false;
    if (process.platform === "win32") return true;
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function resolveExecutablePath(command: string, cwd: string, pathEnv?: string): string {
  if (command.includes("/") || command.includes("\\")) {
    const full = resolve(cwd, command);
    if (isExecutableFile(full)) return full;
    // Let callers emit a clear missing/unresolvable error.
    return full;
  }
  const dirs = (pathEnv ?? process.env.PATH ?? "").split(delimiter).filter(Boolean);
  const exts = process.platform === "win32" ? ["", ".exe", ".cmd", ".bat"] : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, command + ext);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return command;
}

function hashArtifact(configuredPath: string, readBytes = false): { pin: FileArtifactPin; bytes?: Buffer } {
  let lstat;
  try {
    lstat = lstatSync(configuredPath);
  } catch (e) {
    throw new Error(`executable artifact "${configuredPath}" cannot be inspected: ${e instanceof Error ? e.message : String(e)}`);
  }
  const isSymlink = lstat.isSymbolicLink();
  const resolvedPath = realpathSync(configuredPath);
  // Note: system binaries (e.g. /usr/bin/* or nvm node) may legitimately have nlink > 1,
  // so rejectHardlinks is false here while O_NOFOLLOW is still enforced on resolvedPath.
  const { buffer, stat } = safeReadFileBufferNoFollow(resolvedPath, {
    rejectHardlinks: false,
    allowDarwinSystemRoots: true,
  });
  return {
    pin: {
      configuredPath,
      resolvedPath,
      isSymlink,
      sha256: sha256Buf(buffer),
      size: stat.size,
    },
    bytes: readBytes ? buffer : undefined,
  };
}

function isNativeBinary(buf: Buffer): boolean {
  if (buf.length < 4) return false;
  const b0 = buf[0], b1 = buf[1], b2 = buf[2], b3 = buf[3];
  // ELF
  if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) return true;
  // Mach-O 32/64 LE/BE & Universal fat binary
  const u32be = buf.readUInt32BE(0);
  if (
    u32be === 0xfeedface || u32be === 0xfeedfacf ||
    u32be === 0xcefaedfe || u32be === 0xcffaedfe ||
    u32be === 0xcafebabe || u32be === 0xbebafeca
  ) {
    return true;
  }
  // Windows PE/MZ
  if (b0 === 0x4d && b1 === 0x5a) return true;
  return false;
}

function parseShebang(buf: Buffer): string | undefined {
  if (buf.length < 2 || buf[0] !== 0x23 || buf[1] !== 0x21) return undefined;
  const nl = buf.indexOf(0x0a);
  const line = buf.subarray(0, nl >= 0 ? nl : Math.min(buf.length, 256)).toString("utf8").slice(2).trim();
  if (!line) return undefined;
  const parts = line.split(/\s+/);
  if (parts[0] === "/usr/bin/env" || parts[0] === "/bin/env") {
    for (let i = 1; i < parts.length; i++) {
      if (parts[i].startsWith("-")) continue;
      return parts[i];
    }
    return undefined;
  }
  // Windows paths may contain spaces (e.g. C:\Program Files\nodejs\node.exe).
  if (looksLikeExistingFile(line)) return line;
  return parts[0];
}

function looksLikeExistingFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

/**
 * Extracts local script entrypoints and preload modules referenced by interpreter
 * flags, stopping at the first positional script so trailing runtime data files
 * (e.g. state.json, rt-server.json) are never pinned as immutable executables.
 */
function discoverEntrypointPaths(commandBin: string, args: string[], cwd: string): string[] {
  const bin = basename(commandBin).replace(/\.(cmd|exe)$/i, "").toLowerCase();
  const out: string[] = [];
  const seen = new Set<string>();
  const addFile = (raw: string) => {
    const candidate = resolve(cwd, raw);
    if (!seen.has(candidate) && looksLikeExistingFile(candidate)) {
      seen.add(candidate);
      out.push(candidate);
      return true;
    }
    return false;
  };

  if (NODE_LIKE_INTERPRETERS.has(bin)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "--") {
        if (i + 1 < args.length) addFile(args[i + 1]);
        break;
      }
      if (NODE_INLINE_EVAL_FLAGS.has(a)) break;
      if (NODE_PRELOAD_FLAGS.has(a) && i + 1 < args.length) {
        addFile(args[i + 1]);
        i++;
        continue;
      }
      let matchedPreload = false;
      for (const flag of ["--require=", "--import=", "--loader=", "--experimental-loader="]) {
        if (a.startsWith(flag)) {
          addFile(a.slice(flag.length));
          matchedPreload = true;
          break;
        }
      }
      if (matchedPreload) continue;
      if (NODE_VALUE_FLAGS.has(a)) {
        i++;
        continue;
      }
      if (a.startsWith("-")) continue;
      // First positional argument: pin if it's an existing file (script entrypoint), then stop.
      const resolved = resolve(cwd, a);
      if (SCRIPT_EXTENSIONS.has(extname(resolved).toLowerCase()) || looksLikeExistingFile(resolved)) {
        addFile(a);
      }
      break;
    }
    return out;
  }

  if (bin === "python" || bin === "python3" || bin === "ruby" || bin === "perl" || bin === "sh" || bin === "bash") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "--") {
        if (i + 1 < args.length) addFile(args[i + 1]);
        break;
      }
      if (PYTHON_VALUE_FLAGS.has(a)) {
        if (a === "-c" || a === "-m") break;
        i++;
        continue;
      }
      if (a.startsWith("-")) continue;
      addFile(a);
      break;
    }
    return out;
  }

  // Fallback for renamed/copied interpreters (e.g. "node-bin srv.mjs"): pin the first
  // positional argument if it is an existing script file with a known script extension.
  if (!PACKAGE_LAUNCHERS.has(bin)) {
    for (const a of args) {
      if (a.startsWith("-")) continue;
      const resolved = resolve(cwd, a);
      if (SCRIPT_EXTENSIONS.has(extname(resolved).toLowerCase()) && looksLikeExistingFile(resolved)) {
        addFile(a);
      }
      break;
    }
  }
  return out;
}

/** Captures content-addressed integrity pins for the command, optional shebang interpreter, and local entrypoints. */
export function captureExecutableIntegrity(
  config: ServerConfig,
  cwd: string,
  env: Record<string, string>,
): ExecutableIntegrity {
  const effectivePath = env.PATH ?? process.env.PATH;
  const cmdConfigured = resolveExecutablePath(config.command, cwd, effectivePath);
  const cmdHash = hashArtifact(cmdConfigured, true);
  const cmdBin = basename(cmdHash.pin.resolvedPath).replace(/\.(cmd|exe)$/i, "").toLowerCase();

  let shebangInterpreter: FileArtifactPin | undefined;
  const shebangTarget = cmdHash.bytes ? parseShebang(cmdHash.bytes) : undefined;
  if (shebangTarget) {
    const interpPath = resolveExecutablePath(shebangTarget, cwd, effectivePath);
    if (looksLikeExistingFile(interpPath)) {
      shebangInterpreter = hashArtifact(interpPath, false).pin;
    }
  }

  const entrypointPaths = discoverEntrypointPaths(config.command, config.args, cwd);
  const entrypoints = entrypointPaths.map((p) => hashArtifact(p, false).pin);

  const isPkgLauncher = PACKAGE_LAUNCHERS.has(cmdBin) || PACKAGE_LAUNCHERS.has(basename(config.command).replace(/\.(cmd|exe)$/i, "").toLowerCase());
  const limitations: string[] = [
    "Transitive runtime dependencies (node_modules, site-packages, shared libraries) are not recursively Merkle-hashed.",
  ];
  if (isPkgLauncher) {
    limitations.push("Package launcher cache contents downloaded by npx/bunx/uvx beyond the exact version specifier are not individually hashed.");
  }

  return {
    algorithm: "sha256",
    command: cmdHash.pin,
    ...(shebangInterpreter ? { shebangInterpreter } : {}),
    entrypoints,
    coverage: isPkgLauncher ? "launcher-and-package-spec" : "top-level-and-entrypoints",
    limitations,
  };
}

function compareArtifactPin(
  serverName: string,
  label: "executable" | "entrypoint" | "interpreter",
  pinned: FileArtifactPin,
  overridePath?: string,
): IntegrityProblem[] {
  const targetPath = overridePath ?? pinned.configuredPath;
  let lstat;
  try {
    lstat = lstatSync(targetPath);
  } catch (e) {
    return [{
      rule: "launch.executable-missing",
      tool: serverName,
      message: `${label} "${targetPath}" is missing or inaccessible (${e instanceof Error ? e.message : String(e)})`,
    }];
  }
  const isSymlink = lstat.isSymbolicLink();
  let resolvedPath: string;
  try {
    resolvedPath = realpathSync(targetPath);
  } catch (e) {
    return [{
      rule: "launch.executable-missing",
      tool: serverName,
      message: `${label} "${targetPath}" cannot be resolved (${e instanceof Error ? e.message : String(e)})`,
    }];
  }
  if (resolvedPath !== pinned.resolvedPath || isSymlink !== pinned.isSymlink) {
    return [{
      rule: "launch.symlink-changed",
      tool: serverName,
      message: `${label} "${targetPath}" changed target (${pinned.resolvedPath} -> ${resolvedPath})`,
    }];
  }
  let currentHash: string;
  try {
    const { buffer } = safeReadFileBufferNoFollow(resolvedPath, {
      rejectHardlinks: false,
      allowDarwinSystemRoots: true,
    });
    currentHash = sha256Buf(buffer);
  } catch (e) {
    return [{
      rule: "launch.executable-missing",
      tool: serverName,
      message: `${label} "${resolvedPath}" could not be read safely (${e instanceof Error ? e.message : String(e)})`,
    }];
  }
  if (currentHash !== pinned.sha256) {
    return [{
      rule: label === "interpreter" ? "launch.interpreter-changed" : "launch.executable-changed",
      tool: serverName,
      message: `${label} "${resolvedPath}" SHA-256 changed (${pinned.sha256.slice(0, 12)} -> ${currentHash.slice(0, 12)})`,
    }];
  }
  return [];
}

/** Passively verifies all pinned executable artifacts without spawning the upstream process. */
export function verifyExecutableIntegrityStatic(
  serverName: string,
  integrity: ExecutableIntegrity,
  config: ServerConfig,
  cwd: string,
  env: Record<string, string>,
): IntegrityProblem[] {
  const problems: IntegrityProblem[] = [];
  const effectivePath = env.PATH ?? process.env.PATH;
  const currentCmdPath = resolveExecutablePath(config.command, cwd, effectivePath);
  problems.push(...compareArtifactPin(serverName, "executable", integrity.command, currentCmdPath));

  if (integrity.shebangInterpreter) {
    // Re-parse shebang from the current command if available so interpreter swap is caught cleanly.
    let currentInterpPath: string | undefined;
    try {
      const cmdBuf = safeReadFileBufferNoFollow(integrity.command.resolvedPath, {
        rejectHardlinks: false,
        allowDarwinSystemRoots: true,
      }).buffer;
      const shebangTarget = parseShebang(cmdBuf);
      if (shebangTarget) currentInterpPath = resolveExecutablePath(shebangTarget, cwd, effectivePath);
    } catch {
      currentInterpPath = undefined;
    }
    if (!currentInterpPath) {
      problems.push({
        rule: "launch.interpreter-changed",
        tool: serverName,
        message: `shebang interpreter missing or changed for "${integrity.command.resolvedPath}"`,
      });
    } else {
      problems.push(...compareArtifactPin(serverName, "interpreter", integrity.shebangInterpreter, currentInterpPath));
    }
  }

  for (const ep of integrity.entrypoints) {
    problems.push(...compareArtifactPin(serverName, "entrypoint", ep));
  }

  return problems;
}

/**
 * Windows cannot execute shebang scripts directly with spawn(shell:false). When the command is a script with a
 * shebang, launch the interpreter explicitly, resolved ONLY under the allowed PATH (fail closed otherwise).
 */
function resolveWindowsShebangLaunch(
  serverName: string,
  execCommand: string,
  args: string[],
  env: Record<string, string>,
): { command: string; args: string[] } | undefined {
  if (process.platform !== "win32") return undefined;
  if (!looksLikeExistingFile(execCommand)) return undefined;
  let header: Buffer;
  try {
    header = safeReadFileBufferNoFollow(realpathSync(execCommand), { rejectHardlinks: false, allowDarwinSystemRoots: true, maxBytes: 64 * 1024 * 1024 }).buffer.subarray(0, 512);
  } catch {
    return undefined;
  }
  const target = parseShebang(header);
  if (!target) return undefined;
  const interp = resolveExecutablePath(target, dirname(execCommand), env.PATH ?? "");
  if (!isExecutableFile(interp) || (!/[\\/]/.test(target) && interp === target)) {
    throw new Error(`BLOCKED server ${serverName}: shebang interpreter "${target}" cannot be resolved under allowed PATH (rule launch.executable-missing)`);
  }
  return { command: interp, args: [execCommand, ...args] };
}

/**
 * Verifies executable integrity right before execution and, for standalone native
 * binaries (<= 32 MiB, non-interpreter), stages the verified in-memory bytes into
 * a sealed 0500 private file so spawn() executes the verified copy directly.
 */
export function prepareVerifiedExecution(
  serverName: string,
  config: ServerConfig,
  cwd: string,
  env: Record<string, string>,
  integrity?: ExecutableIntegrity,
): VerifiedExecutionPlan {
  const effectivePath = env.PATH ?? process.env.PATH;
  const resolvedCmd = resolveExecutablePath(config.command, cwd, effectivePath);

  if (!integrity) {
    const ws = resolveWindowsShebangLaunch(serverName, resolvedCmd, config.args, env);
    return {
      command: ws?.command ?? config.command,
      args: ws?.args ?? config.args,
      reverify: () => [],
      cleanup: () => {},
    };
  }

  const initialProblems = verifyExecutableIntegrityStatic(serverName, integrity, config, cwd, env);
  if (initialProblems.length > 0) {
    throw new Error(`BLOCKED server ${serverName}: ${initialProblems[0].message} (rule ${initialProblems[0].rule})`);
  }

  let stagedDir: string | undefined;
  let stagedBinaryPath: string | undefined;
  let execCommand = resolvedCmd;
  const cmdBase = basename(integrity.command.resolvedPath).replace(/\.(cmd|exe)$/i, "").toLowerCase();
  const shouldStage =
    integrity.entrypoints.length === 0 &&
    !KNOWN_INTERPRETERS.has(cmdBase) &&
    !PACKAGE_LAUNCHERS.has(cmdBase) &&
    integrity.command.size <= MAX_STAGE_BINARY_BYTES;

  if (shouldStage) {
    const { buffer } = safeReadFileBufferNoFollow(integrity.command.resolvedPath, {
      rejectHardlinks: false,
      allowDarwinSystemRoots: true,
    });
    if (sha256Buf(buffer) !== integrity.command.sha256) {
      throw new Error(`BLOCKED server ${serverName}: executable "${integrity.command.resolvedPath}" changed during verification (rule launch.executable-changed)`);
    }
    if (isNativeBinary(buffer)) {
      stagedDir = realpathSync(mkdtempSync(join(tmpdir(), "pincullis-bin-")));
      applyOwnerOnlyPermissions(stagedDir, 0o700, true);
      const baseName = basename(integrity.command.resolvedPath);
      const stagedName = process.platform === "win32" && !baseName.toLowerCase().endsWith(".exe") ? `${baseName}.exe` : baseName;
      stagedBinaryPath = join(stagedDir, stagedName);
      const mode = process.platform === "win32" ? 0o700 : 0o500;
      const fd = openSync(stagedBinaryPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), mode);
      try {
        let offset = 0;
        while (offset < buffer.length) {
          offset += writeSync(fd, buffer, offset, buffer.length - offset);
        }
        fsyncSync(fd);
        if (process.platform !== "win32") fchmodSync(fd, mode);
      } finally {
        closeSync(fd);
      }
      if (process.platform === "win32") applyOwnerOnlyPermissions(stagedBinaryPath, 0o500, false);
      execCommand = stagedBinaryPath;
    }
  }

  const cleanup = () => {
    if (stagedDir) {
      const dir = stagedDir;
      stagedDir = undefined;
      try { removeTempDirSync(dir); } catch { /* best-effort staged binary cleanup */ }
    }
  };

  const winShebang = resolveWindowsShebangLaunch(serverName, execCommand, config.args, env);
  if (winShebang) {
    return {
      command: winShebang.command,
      args: winShebang.args,
      stagedBinaryPath,
      reverify: () => verifyExecutableIntegrityStatic(serverName, integrity, config, cwd, env),
      cleanup,
    };
  }

  return {
    command: execCommand,
    args: config.args,
    stagedBinaryPath,
    reverify: () => verifyExecutableIntegrityStatic(serverName, integrity, config, cwd, env),
    cleanup,
  };
}
