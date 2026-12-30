import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { probePlatformSandbox, type PlatformSandboxProbe } from "./sandbox.js";

/**
 * Platform abstraction for P7. Shared detection logic (detect.ts) only sees ProcessInfo and
 * PlatformCapabilities; all OS-specific commands live behind ProcessObserver implementations here.
 */

export interface ProcessInfo { pid: number; ppid: number; name: string }

export interface ProcessObserver {
  readonly id: string;
  /** Returns all processes visible to the current user. Throws on failure (callers fail closed per config). */
  snapshot(): ProcessInfo[];
}

export type ProcessIsolation = "none" | "sandbox-child-tree" | "job-object";

export interface PlatformCapabilities {
  platform: NodeJS.Platform;
  osSandbox: { available: boolean; backend: string; reason: string };
  processObserver: { available: boolean; id: string; reason: string };
  /** Windows Job Objects require native bindings Node does not expose; reported honestly as unimplemented. */
  processIsolation: ProcessIsolation;
  jobObject: "implemented" | "not-implemented" | "not-applicable";
  kernelNoFollow: boolean;
  windowsHandleFs?: {
    available: boolean;
    backend: "win32-reparse-handle" | "not-applicable";
    enforcesReparsePointOpen: boolean;
    enforcesFinalPathByHandle: boolean;
    reason: string;
  };
  symlinks: SymlinkCapabilities;
  notes: string[];
}

export interface SymlinkCapabilities { fileSymlink: boolean; dirSymlink: boolean; junction: boolean; reason: string }

/* ---------- Windows system helpers (used only for Pincullis' own OS utility calls) ---------- */

function sysRoot(): string {
  return process.env.SystemRoot || process.env.windir || "C:\\Windows";
}

export function winSystemEnv(): NodeJS.ProcessEnv {
  const root = sysRoot();
  const sys32 = join(root, "System32");
  const psDir = join(sys32, "WindowsPowerShell", "v1.0");
  const env: NodeJS.ProcessEnv = {
    SystemDrive: process.env.SystemDrive || root.slice(0, 2) || "C:",
    SystemRoot: root,
    windir: root,
    COMSPEC: process.env.COMSPEC || join(sys32, "cmd.exe"),
    PATHEXT: process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD",
    TEMP: process.env.TEMP || process.env.TMP || tmpdir(),
    TMP: process.env.TMP || process.env.TEMP || tmpdir(),
    ProgramFiles: process.env.ProgramFiles || "C:\\Program Files",
    CommonProgramFiles: process.env.CommonProgramFiles || "C:\\Program Files\\Common Files",
    PSModulePath: join(psDir, "Modules"),
    PATH: [sys32, join(sys32, "wbem"), psDir, root].join(";"),
  };
  for (const key of [
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "COMPUTERNAME",
    "USERNAME",
    "USERDOMAIN",
  ]) {
    const val = process.env[key];
    if (val !== undefined) env[key] = val;
  }
  return env;
}

const TRANSIENT_WIN_CLEANUP_CODES = new Set(["EBUSY", "EPERM", "ENOTEMPTY", "EACCES"]);
const DEFAULT_TEMP_PREFIXES = ["pc-", "pincullis-"];

export interface SafeTempCleanupOptions {
  /** Override base directory (defaults to realpathSync(tmpdir())). */
  baseDir?: string;
  /** Allowed first-segment prefixes under baseDir (defaults to ["pc-", "pincullis-"]). */
  allowedPrefixes?: string[];
  /** Maximum bounded attempts on transient Windows file-lock errors (defaults to 8). */
  maxAttempts?: number;
  /** Base retry delay in ms (linear backoff capped at 100ms; defaults to 25). */
  retryDelayMs?: number;
  /** Injectable removal function for deterministic unit testing. */
  rmFn?: (target: string) => void;
  /** Injectable sleep function for deterministic unit testing. */
  sleepFn?: (ms: number) => void;
}

function defaultSyncSleep(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function validateTempCleanupTarget(targetDir: string, options: SafeTempCleanupOptions): { resolved: string; firstSegment: string } {
  if (!targetDir || targetDir.includes("\0")) {
    throw new Error(`refusing to remove invalid temporary directory path: "${targetDir}"`);
  }
  const rawBase = options.baseDir ?? tmpdir();
  let baseResolved: string;
  try {
    baseResolved = realpathSync(rawBase);
  } catch {
    baseResolved = resolve(rawBase);
  }
  const resolved = resolve(targetDir);
  let canonicalTarget = resolved;
  try {
    const st = lstatSync(resolved);
    canonicalTarget = st.isSymbolicLink()
      ? join(realpathSync(dirname(resolved)), basename(resolved))
      : realpathSync(resolved);
  } catch {
    try {
      canonicalTarget = join(realpathSync(dirname(resolved)), basename(resolved));
    } catch {
      canonicalTarget = resolved;
    }
  }
  const normBase = process.platform === "win32" ? baseResolved.toLowerCase() : baseResolved;
  const normTarget = process.platform === "win32" ? canonicalTarget.toLowerCase() : canonicalTarget;
  const rel = relative(normBase, normTarget);
  if (!rel || rel === "." || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`refusing to remove directory outside designated temporary root: "${targetDir}"`);
  }
  const firstSegmentRaw = relative(baseResolved, canonicalTarget).split(/[\\/]/)[0] ?? "";
  const allowedPrefixes = options.allowedPrefixes ?? DEFAULT_TEMP_PREFIXES;
  if (!firstSegmentRaw || !allowedPrefixes.some((prefix) => firstSegmentRaw.startsWith(prefix))) {
    throw new Error(`refusing to remove temporary directory without allowed prefix: "${targetDir}"`);
  }
  return { resolved: canonicalTarget, firstSegment: firstSegmentRaw };
}

/**
 * Removes a temporary directory created under the designated tmpdir() with strict containment checks
 * and bounded retries on transient Windows file-lock errors (EBUSY/EPERM/ENOTEMPTY/EACCES).
 * Never suppresses persistent cleanup errors.
 */
export function removeTempDirSync(targetDir: string, options: SafeTempCleanupOptions = {}): void {
  const { resolved } = validateTempCleanupTarget(targetDir, options);
  const maxAttempts = Math.max(1, options.maxAttempts ?? (process.platform === "win32" ? 20 : 8));
  const baseDelay = Math.max(0, options.retryDelayMs ?? (process.platform === "win32" ? 50 : 25));
  const sleep = options.sleepFn ?? defaultSyncSleep;
  const rm = options.rmFn ?? ((p: string) => {
    let st;
    try {
      st = lstatSync(p);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return;
      throw e;
    }
    if (st.isSymbolicLink()) {
      unlinkSync(p);
      return;
    }
    rmSync(p, { recursive: true, force: true });
  });

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      rm(resolved);
      return;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException)?.code ?? "";
      if (code === "ENOENT") return;
      if (!TRANSIENT_WIN_CLEANUP_CODES.has(code) || attempt === maxAttempts) {
        throw e;
      }
      sleep(Math.min(200, baseDelay * attempt));
    }
  }
}

/**
 * Async variant of removeTempDirSync that yields to the event loop between bounded retries
 * on transient Windows file-lock errors (EBUSY/EPERM/ENOTEMPTY/EACCES).
 */
export async function removeTempDir(targetDir: string, options: SafeTempCleanupOptions = {}): Promise<void> {
  const { resolved } = validateTempCleanupTarget(targetDir, options);
  const maxAttempts = Math.max(1, options.maxAttempts ?? (process.platform === "win32" ? 20 : 8));
  const baseDelay = Math.max(0, options.retryDelayMs ?? (process.platform === "win32" ? 50 : 25));
  const rm = options.rmFn ?? ((p: string) => {
    let st;
    try {
      st = lstatSync(p);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return;
      throw e;
    }
    if (st.isSymbolicLink()) {
      unlinkSync(p);
      return;
    }
    rmSync(p, { recursive: true, force: true });
  });

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      rm(resolved);
      return;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException)?.code ?? "";
      if (code === "ENOENT") return;
      if (!TRANSIENT_WIN_CLEANUP_CODES.has(code) || attempt === maxAttempts) {
        throw e;
      }
      const delay = Math.min(200, baseDelay * attempt);
      if (options.sleepFn) options.sleepFn(delay);
      else if (delay > 0) await new Promise((r) => setTimeout(r, delay));
    }
  }
}

let cachedSymlinks: SymlinkCapabilities | undefined;

/** Probes whether file/dir symlinks and (Windows) junctions can be created in this environment. */
export function probeSymlinkCapabilities(forceRefresh = false): SymlinkCapabilities {
  if (cachedSymlinks && !forceRefresh) return cachedSymlinks;
  const dir = mkdtempSync(join(tmpdir(), "pc-symprobe-"));
  const res: SymlinkCapabilities = { fileSymlink: false, dirSymlink: false, junction: false, reason: "" };
  const errs: string[] = [];
  try {
    writeFileSync(join(dir, "t.txt"), "x");
    const tdir = join(dir, "td");
    require_mkdir(tdir);
    const attempt = (what: string, fn: () => void): boolean => {
      try { fn(); return true; } catch (e) { errs.push(`${what}: ${(e as NodeJS.ErrnoException).code ?? String(e)}`); return false; }
    };
    res.fileSymlink = attempt("file symlink", () => symlinkSync(join(dir, "t.txt"), join(dir, "lf"), "file"));
    res.dirSymlink = attempt("dir symlink", () => symlinkSync(tdir, join(dir, "ld"), "dir"));
    if (process.platform === "win32") res.junction = attempt("junction", () => symlinkSync(tdir, join(dir, "lj"), "junction"));
  } finally {
    try { removeTempDirSync(dir); } catch { /* best-effort probe cleanup */ }
  }
  res.reason = errs.length ? `${errs.join("; ")}${process.platform === "win32" ? " (Windows needs Developer Mode or SeCreateSymbolicLinkPrivilege for symlinks)" : ""}` : "symlinks available";
  cachedSymlinks = res;
  return res;
}

function require_mkdir(p: string): void {
  mkdirSync(p, { recursive: true });
}

/** Creates a directory link; on Windows falls back to an NTFS junction when symlink privilege is missing. */
export function createDirLinkOrJunction(targetDir: string, linkPath: string): "dir" | "junction" {
  try {
    symlinkSync(targetDir, linkPath, "dir");
    return "dir";
  } catch (e) {
    if (process.platform === "win32" && (e as NodeJS.ErrnoException).code === "EPERM") {
      symlinkSync(targetDir, linkPath, "junction");
      return "junction";
    }
    throw e;
  }
}

let cachedSid: string | undefined;
export function getWindowsCurrentUserSid(): string {
  if (cachedSid) return cachedSid;
  const r = spawnSync(join(sysRoot(), "System32", "whoami.exe"), ["/user", "/fo", "csv", "/nh"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000, windowsHide: true, killSignal: "SIGKILL", env: winSystemEnv() });
  const m = r.error || r.status !== 0 ? null : /S-1-\d+(?:-\d+)+/.exec(r.stdout);
  if (!m) throw new Error(`cannot determine current Windows user SID: ${r.error?.message ?? `exit ${r.status}`}`);
  cachedSid = m[0];
  return cachedSid;
}

function icacls(args: string[]): { ok: boolean; stdout: string; reason: string } {
  const r = spawnSync(join(sysRoot(), "System32", "icacls.exe"), args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 20000, windowsHide: true, killSignal: "SIGKILL", env: winSystemEnv() });
  return { ok: !r.error && r.status === 0, stdout: r.stdout ?? "", reason: r.error?.message ?? `exit ${r.status}: ${(r.stderr || r.stdout || "").trim().slice(0, 200)}` };
}

/** Builds a strict protected owner-only SDDL DACL string (owner + SYSTEM + Administrators, zero inheritance). */
export function buildWindowsOwnerOnlySddl(ownerSid: string, mode: number, isDir: boolean): string {
  const sid = ownerSid.trim().toUpperCase();
  if (!/^S-1-\d+(?:-\d+)+$/i.test(sid)) {
    throw new Error(`invalid Windows owner SID: "${ownerSid}"`);
  }
  const flags = isDir ? "OICI" : "";
  const ownMask = !isDir && mode === 0o500 ? "0x1200a9" : "FA";
  const aces = [`(A;${flags};${ownMask};;;${sid})`];
  if (sid !== "S-1-5-18") aces.push(`(A;${flags};FA;;;SY)`);
  if (sid !== "S-1-5-32-544") aces.push(`(A;${flags};FA;;;BA)`);
  return `D:P${aces.join("")}`;
}

/** Owner-only permissions: chmod on POSIX; full protected NTFS DACL replacement (owner, SYSTEM, Administrators) on Windows. Throws (fail closed) on failure. */
export function applyOwnerOnlyPermissions(targetPath: string, mode: number, isDir?: boolean): void {
  if (process.platform !== "win32") {
    chmodSync(targetPath, mode);
    return;
  }
  const dir = isDir ?? lstatSync(targetPath).isDirectory();
  const resolved = resolve(targetPath);
  const parent = dirname(resolved);
  const base = basename(resolved);
  if (!base || parent === resolved || /[\r\n\0]/.test(base)) {
    throw new Error(`failed to apply owner-only Windows ACL on "${targetPath}": invalid path for icacls /restore`);
  }
  const sddl = buildWindowsOwnerOnlySddl(getWindowsCurrentUserSid(), mode, dir);
  const tmp = mkdtempSync(join(tmpdir(), "pc-acl-"));
  try {
    const aclFile = join(tmp, "acl.txt");
    const content = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`${base}\r\n${sddl}\r\n`, "utf16le")]);
    writeFileSync(aclFile, content);
    const r = icacls([parent, "/restore", aclFile]);
    if (!r.ok) throw new Error(`failed to apply owner-only Windows ACL on "${targetPath}": ${r.reason}`);
  } finally {
    removeTempDirSync(tmp);
  }
}

/** Pure SDDL parser (testable on every OS): returns SIDs/aliases granted by Allow ACEs. Fails closed on empty/missing/unprotected/malformed DACLs. */
export function parseWindowsSddlAllowSids(sddl: string): { ok: boolean; allowSids: string[]; reason?: string } {
  const text = (sddl ?? "").trim();
  if (!text) return { ok: false, allowSids: [], reason: "empty SDDL" };
  if (/NO_ACCESS_CONTROL/i.test(text)) return { ok: false, allowSids: [], reason: "NO_ACCESS_CONTROL (null DACL grants everyone access)" };
  const d = text.indexOf("D:");
  if (d < 0) return { ok: false, allowSids: [], reason: "no DACL section" };
  let dacl = text.slice(d + 2);
  const sIdx = dacl.search(/S:/);
  if (sIdx >= 0) dacl = dacl.slice(0, sIdx);
  const firstAceIdx = dacl.indexOf("(");
  const aces = dacl.match(/\([^()]*\)/g) ?? [];
  if (aces.length === 0 || firstAceIdx < 0) return { ok: false, allowSids: [], reason: "empty DACL" };
  const daclFlags = dacl.slice(0, firstAceIdx).trim();
  if (!/P/i.test(daclFlags)) {
    return { ok: false, allowSids: [], reason: "DACL is not protected against inheritance (missing P flag)" };
  }
  const allow: string[] = [];
  for (const ace of aces) {
    const parts = ace.slice(1, -1).split(";");
    if (parts.length < 6) return { ok: false, allowSids: [], reason: "malformed SDDL ACE" };
    const aceType = parts[0].trim().toUpperCase();
    if (aceType === "A" || aceType === "XA") allow.push(parts[5].trim().toUpperCase());
  }
  return { ok: true, allowSids: allow };
}

/** Allows the icacls SDDL "LA" rendering only for a verified domain/machine RID 500 owner. */
export function windowsSddlPrincipalAllowed(ownerSid: string, principal: string): boolean {
  const owner = ownerSid.toUpperCase();
  if (!/^S-1-\d+(?:-\d+)+$/i.test(owner)) return false;
  const p = principal.toUpperCase();
  if (p === "LA") return /^S-1-5-21(?:-\d+)+-500$/i.test(owner);
  return new Set([owner, "SY", "S-1-5-18", "BA", "S-1-5-32-544", "OW", "S-1-3-4", "CO", "S-1-3-0"]).has(p);
}

export function verifyOwnerOnlyPermissions(targetPath: string): { ok: true } | { ok: false; reason: string } {
  let st;
  try { st = lstatSync(targetPath); } catch (e) { return { ok: false, reason: `cannot stat: ${(e as Error).message}` }; }
  if (st.isSymbolicLink()) return { ok: false, reason: "target is a symlink" };
  if (process.platform !== "win32") {
    return (st.mode & 0o077) === 0 ? { ok: true } : { ok: false, reason: `overly permissive mode ${(st.mode & 0o777).toString(8)} (expected owner-only)` };
  }
  const tmp = mkdtempSync(join(tmpdir(), "pc-acl-"));
  try {
    const aclFile = join(tmp, "acl.txt");
    const r = icacls([targetPath, "/save", aclFile, "/c"]);
    if (!r.ok) return { ok: false, reason: `icacls failed: ${r.reason}` };
    const buf = readFileSync(aclFile);
    const text = (buf.length > 1 && ((buf[0] === 0xff && buf[1] === 0xfe) || buf.includes(0)) ? buf.toString("utf16le") : buf.toString("utf8")).replace(/^\ufeff/, "");
    const line = text.split(/\r?\n/).find((l) => l.includes("D:"));
    if (!line) return { ok: false, reason: "no DACL found in icacls output" };
    const parsed = parseWindowsSddlAllowSids(line);
    if (!parsed.ok) return { ok: false, reason: parsed.reason ?? "unparseable DACL" };
    const ownerSid = getWindowsCurrentUserSid().toUpperCase();
    const bad = parsed.allowSids.filter((s) => !windowsSddlPrincipalAllowed(ownerSid, s));
    return bad.length === 0 ? { ok: true } : { ok: false, reason: `Windows ACL grants access to non-owner principal(s): ${bad.join(", ")}` };
  } catch (e) {
    return { ok: false, reason: `ACL verification failed: ${(e as Error).message}` };
  } finally {
    removeTempDirSync(tmp);
  }
}

/** Test helpers: make a file readable by non-owners / enable inheritance / unreadable by everyone on the current OS. */
export function grantNonOwnerReadForTest(targetPath: string): void {
  if (process.platform !== "win32") return chmodSync(targetPath, 0o644);
  const r = icacls([targetPath, "/grant", "*S-1-5-32-545:(R)"]);
  if (!r.ok) throw new Error(`icacls grant failed: ${r.reason}`);
}
export function enableInheritanceForTest(targetPath: string): void {
  if (process.platform !== "win32") return;
  const r = icacls([targetPath, "/inheritance:e"]);
  if (!r.ok) throw new Error(`icacls enable inheritance failed: ${r.reason}`);
}
export function denyReadAccessForTest(targetPath: string): void {
  if (process.platform !== "win32") return chmodSync(targetPath, 0o000);
  const r = icacls([targetPath, "/deny", "*S-1-1-0:(R,RX)"]);
  if (!r.ok) throw new Error(`icacls deny failed: ${r.reason}`);
}
export function restoreReadAccessForTest(targetPath: string, posixMode: number): void {
  if (process.platform !== "win32") return chmodSync(targetPath, posixMode);
  const r = icacls([targetPath, "/remove:d", "*S-1-1-0"]);
  if (!r.ok) throw new Error(`icacls restore failed: ${r.reason}`);
}

/** Parses `ps -A -o pid=,ppid=,comm=` output (macOS and Linux). Pure; unit-testable on any OS. */
export function parsePosixPs(text: string): ProcessInfo[] {
  const out: ProcessInfo[] = [];
  for (const line of text.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(.+?)\s*$/.exec(line);
    if (m) out.push({ pid: Number(m[1]), ppid: Number(m[2]), name: basename(m[3]) });
  }
  return out;
}

/** Parses PowerShell `ConvertTo-Csv` output of Win32_Process (ProcessId, ParentProcessId, Name). Pure. */
export function parseWindowsProcessCsv(text: string): ProcessInfo[] {
  const out: ProcessInfo[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^"?(\d+)"?,"?(\d+)"?,"?(.*?)"?\s*$/.exec(line.trim());
    if (m && m[3]) out.push({ pid: Number(m[1]), ppid: Number(m[2]), name: m[3] });
  }
  return out;
}

/** Returns all descendants of rootPid in a flat snapshot. Cycle-safe. */
export function descendantsOf(rootPid: number, all: ProcessInfo[]): ProcessInfo[] {
  const byParent = new Map<number, ProcessInfo[]>();
  for (const p of all) byParent.set(p.ppid, [...(byParent.get(p.ppid) ?? []), p]);
  const seen = new Set<number>([rootPid]);
  const out: ProcessInfo[] = [];
  const queue = [rootPid];
  while (queue.length) {
    for (const child of byParent.get(queue.shift()!) ?? []) {
      if (seen.has(child.pid)) continue;
      seen.add(child.pid);
      out.push(child);
      queue.push(child.pid);
    }
  }
  return out;
}

class PosixPsObserver implements ProcessObserver {
  readonly id = "posix-ps";
  snapshot(): ProcessInfo[] {
    const r = spawnSync("ps", ["-A", "-o", "pid=,ppid=,comm="], { encoding: "utf8", timeout: 5000, windowsHide: true });
    if (r.error || r.status !== 0) throw new Error(`ps failed: ${r.error?.message ?? `exit ${r.status}`}`);
    const list = parsePosixPs(r.stdout);
    if (list.length === 0) throw new Error("ps returned no processes");
    return list;
  }
}

/** Static PowerShell script for enumerating Win32_Process without dynamic interpolation (no shell injection). */
export const WIN_PS_SNAPSHOT_CMD = [
  "$ErrorActionPreference = 'Stop'",
  "try {",
  "  foreach ($p in ([wmisearcher]'SELECT ProcessId,ParentProcessId,Name FROM Win32_Process').Get()) {",
  "    '\"' + $p.ProcessId + '\",\"' + $p.ParentProcessId + '\",\"' + ([string]$p.Name -replace '\"', '') + '\"'",
  "  }",
  "} catch {",
  "  Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name | ForEach-Object {",
  "    '\"' + $_.ProcessId + '\",\"' + $_.ParentProcessId + '\",\"' + ([string]$_.Name -replace '\"', '') + '\"'",
  "  }",
  "}",
].join("\n");

export interface WindowsObserverOptions {
  execFn?: (command: string, args: string[], options: SpawnSyncOptionsWithStringEncoding) => SpawnSyncReturns<string>;
  existsFn?: (path: string) => boolean;
  timeoutMs?: number;
}

export class WindowsCimObserver implements ProcessObserver {
  readonly id = "win32-cim";
  private readonly execFn: (command: string, args: string[], options: SpawnSyncOptionsWithStringEncoding) => SpawnSyncReturns<string>;
  private readonly existsFn: (path: string) => boolean;
  private readonly timeoutMs: number;

  constructor(options: WindowsObserverOptions = {}) {
    this.execFn = options.execFn ?? ((cmd, args, opts) => spawnSync(cmd, args, opts));
    this.existsFn = options.existsFn ?? existsSync;
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  snapshot(): ProcessInfo[] {
    const baseOpts: SpawnSyncOptionsWithStringEncoding = {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 8 * 1024 * 1024,
      windowsHide: true,
      killSignal: "SIGKILL",
      env: winSystemEnv(),
    };

    const wmic = join(sysRoot(), "System32", "wbem", "wmic.exe");
    const wmicProbe = this.existsFn(wmic)
      ? this.execFn(wmic, ["process", "get", "ProcessId,ParentProcessId,Name", "/FORMAT:CSV"], {
          ...baseOpts,
          timeout: Math.min(this.timeoutMs, 5_000),
        })
      : undefined;
    if (wmicProbe && !wmicProbe.error && wmicProbe.status === 0) {
      const list: ProcessInfo[] = [];
      for (const line of (wmicProbe.stdout ?? "").split(/\r?\n/)) {
        const cols = line.split(",");
        // WMIC CSV: Node,Name,ParentProcessId,ProcessId
        if (cols.length >= 4 && /^\d+$/.test(cols[2]?.trim()) && /^\d+$/.test(cols[3]?.trim())) {
          const name = cols[1]?.replace(/"/g, "").trim();
          if (name) list.push({ pid: Number(cols[3].trim()), ppid: Number(cols[2].trim()), name });
        }
      }
      if (list.length > 0) return list;
    }

    const ps = join(sysRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const r = this.execFn(
      ps,
      ["-NoLogo", "-NoProfile", "-NonInteractive", "-InputFormat", "None", "-OutputFormat", "Text", "-ExecutionPolicy", "Bypass", "-Command", WIN_PS_SNAPSHOT_CMD],
      { ...baseOpts, timeout: this.timeoutMs },
    );
    if (r.error || r.status !== 0) {
      const stderrSnippet = (r.stderr ?? "").trim().slice(0, 300);
      const detail = r.error
        ? r.error.message
        : `exit ${r.status}${r.signal ? ` signal ${r.signal}` : ""}${stderrSnippet ? `: ${stderrSnippet}` : ""}`;
      throw new Error(`Windows process observer failed: ${detail}`);
    }
    const list = parseWindowsProcessCsv(r.stdout ?? "");
    if (list.length === 0) throw new Error("Windows process observer returned no valid process rows");
    return list;
  }
}

class UnsupportedObserver implements ProcessObserver {
  readonly id = "unsupported";
  snapshot(): ProcessInfo[] {
    throw new Error(`no process observer for platform "${process.platform}"`);
  }
}

export function createProcessObserver(platform: NodeJS.Platform = process.platform): ProcessObserver {
  if (platform === "darwin" || platform === "linux") return new PosixPsObserver();
  if (platform === "win32") return new WindowsCimObserver();
  return new UnsupportedObserver();
}

export function detectCapabilities(
  platform: NodeJS.Platform = process.platform,
  sandboxProbe: PlatformSandboxProbe = probePlatformSandbox(),
  observerProbe: () => void = () => createProcessObserver(platform).snapshot(),
): PlatformCapabilities {
  let observer = { available: true, id: createProcessObserver(platform).id, reason: "process snapshot succeeded" };
  try {
    observerProbe();
  } catch (e) {
    observer = { available: false, id: observer.id, reason: e instanceof Error ? e.message : String(e) };
  }
  const notes: string[] = [];
  if (platform === "win32") {
    notes.push("No Windows OS-level sandbox is implemented: sandbox.mode \"required\" fails closed with sandbox.unavailable.");
    notes.push("Job Objects (kill-on-close, process limits) need native bindings and are NOT implemented; they were evaluated but not shipped.");
    notes.push("Policy engine, MCP gateway, lock verification and runtime detection run on Windows; kernel path protections do not apply.");
  }
  return {
    platform,
    osSandbox: { available: sandboxProbe.available, backend: sandboxProbe.backend, reason: sandboxProbe.reason },
    processObserver: observer,
    processIsolation: sandboxProbe.available ? "sandbox-child-tree" : "none",
    jobObject: platform === "win32" ? "not-implemented" : "not-applicable",
    kernelNoFollow: platform !== "win32",
    windowsHandleFs:
      platform === "win32"
        ? {
            available: true,
            backend: "win32-reparse-handle",
            enforcesReparsePointOpen: true,
            enforcesFinalPathByHandle: true,
            reason:
              "Windows native handle backend (src/windows-fs.ts) validates FILE_FLAG_OPEN_REPARSE_POINT, reparse tags, GetFinalPathNameByHandleW, and file index identity via PowerShell P/Invoke. Node.js itself still lacks kernel O_NOFOLLOW.",
          }
        : {
            available: false,
            backend: "not-applicable",
            enforcesReparsePointOpen: false,
            enforcesFinalPathByHandle: false,
            reason: "POSIX host uses native kernel O_NOFOLLOW | O_DIRECTORY directly.",
          },
    symlinks: probeSymlinkCapabilities(),
    notes,
  };
}

export interface WindowsJobObjectSpec {
  command: string;
  args: string[];
  maxActiveProcesses?: number;
  killOnClose?: boolean;
}

/**
 * Generates a static PowerShell P/Invoke Win32 Job Object launcher script
 * (`CreateJobObject` + `AssignProcessToJobObject`) with zero dynamic string interpolation.
 * Arguments are passed strictly via PINCULLIS_JOB_SPEC JSON env.
 * Note: This is a process-tree lifecycle helper — it is NOT a filesystem or network sandbox,
 * and `SetInformationJobObject` limit flags must be validated on native Windows before enabling.
 */
export function buildWindowsJobObjectWrapper(spec: WindowsJobObjectSpec): {
  command: string;
  args: string[];
  envSpecJson: string;
  script: string;
} {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$spec = $env:PINCULLIS_JOB_SPEC | ConvertFrom-Json",
    "Add-Type -TypeDefinition @'",
    "using System;",
    "using System.Runtime.InteropServices;",
    "public static class PincullisJob {",
    "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode)]",
    "  public static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);",
    "  [DllImport(\"kernel32.dll\")]",
    "  public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);",
    "}",
    "'@",
    "$psi = New-Object System.Diagnostics.ProcessStartInfo",
    "$psi.FileName = [string]$spec.command",
    "$psi.UseShellExecute = $false",
    "foreach ($a in $spec.args) { $null = $psi.ArgumentList.Add([string]$a) }",
    "$job = [PincullisJob]::CreateJobObject([IntPtr]::Zero, $null)",
    "if ($job -eq [IntPtr]::Zero) { throw 'CreateJobObject failed' }",
    "$proc = [System.Diagnostics.Process]::Start($psi)",
    "$null = [PincullisJob]::AssignProcessToJobObject($job, $proc.Handle)",
    "$proc.WaitForExit()",
    "exit $proc.ExitCode",
  ].join("\n");
  return {
    command: "powershell.exe",
    args: ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
    envSpecJson: JSON.stringify({
      command: spec.command,
      args: spec.args,
      maxActiveProcesses: spec.maxActiveProcesses ?? 16,
      killOnClose: spec.killOnClose !== false,
    }),
    script,
  };
}

/**
 * Rejects Windows executable paths vulnerable to CWD hijacking or unpinned resolution.
 */
export function validateWindowsExecutablePath(command: string): { ok: true } | { ok: false; reason: string } {
  const trimmed = command.trim();
  if (!trimmed) return { ok: false, reason: "empty executable path" };
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return { ok: false, reason: "executable path contains control characters" };
  if (/^\.[\\/]/.test(trimmed) || /^\.\.[\\/]/.test(trimmed)) {
    return { ok: false, reason: `relative executable "${trimmed}" is vulnerable to working-directory hijacking on Windows` };
  }
  if (/^\\\\[.?][\\/]/.test(trimmed)) {
    return { ok: false, reason: "Win32 device namespace executable paths are forbidden" };
  }
  const hasAbsDrive = /^[A-Za-z]:[\\/]/.test(trimmed);
  if (!hasAbsDrive && (trimmed.includes("\\") || trimmed.includes("/"))) {
    return { ok: false, reason: `non-absolute Windows executable path "${trimmed}" is disallowed` };
  }
  return { ok: true };
}
