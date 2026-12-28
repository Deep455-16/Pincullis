import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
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
  symlinks: SymlinkCapabilities;
  notes: string[];
}

export interface SymlinkCapabilities { fileSymlink: boolean; dirSymlink: boolean; junction: boolean; reason: string }

/* ---------- Windows system helpers (used only for Pincullis' own OS utility calls) ---------- */

function sysRoot(): string {
  return process.env.SystemRoot || process.env.windir || "C:\\Windows";
}

function winSystemEnv(): NodeJS.ProcessEnv {
  const root = sysRoot();
  const sys32 = join(root, "System32");
  return {
    SystemRoot: root,
    windir: root,
    COMSPEC: process.env.COMSPEC || join(sys32, "cmd.exe"),
    PATHEXT: process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD",
    TEMP: process.env.TEMP || process.env.TMP || tmpdir(),
    TMP: process.env.TMP || process.env.TEMP || tmpdir(),
    PATH: [sys32, join(sys32, "wbem"), join(sys32, "WindowsPowerShell", "v1.0"), root].join(";"),
  };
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
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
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
  const r = spawnSync(join(sysRoot(), "System32", "whoami.exe"), ["/user", "/fo", "csv", "/nh"], { encoding: "utf8", timeout: 15000, windowsHide: true, env: winSystemEnv() });
  const m = r.error || r.status !== 0 ? null : /S-1-\d+(?:-\d+)+/.exec(r.stdout);
  if (!m) throw new Error(`cannot determine current Windows user SID: ${r.error?.message ?? `exit ${r.status}`}`);
  cachedSid = m[0];
  return cachedSid;
}

function icacls(args: string[]): { ok: boolean; stdout: string; reason: string } {
  const r = spawnSync(join(sysRoot(), "System32", "icacls.exe"), args, { encoding: "utf8", timeout: 20000, windowsHide: true, env: winSystemEnv() });
  return { ok: !r.error && r.status === 0, stdout: r.stdout ?? "", reason: r.error?.message ?? `exit ${r.status}: ${(r.stderr || r.stdout || "").trim().slice(0, 200)}` };
}

/** Owner-only permissions: chmod on POSIX; protected NTFS DACL (owner, SYSTEM, Administrators) on Windows. Throws (fail closed) on failure. */
export function applyOwnerOnlyPermissions(targetPath: string, mode: number, isDir?: boolean): void {
  if (process.platform !== "win32") {
    chmodSync(targetPath, mode);
    return;
  }
  const dir = isDir ?? lstatSync(targetPath).isDirectory();
  const sid = getWindowsCurrentUserSid();
  const own = dir ? "(OI)(CI)(F)" : mode === 0o500 ? "(RX)" : "(F)";
  const full = dir ? "(OI)(CI)(F)" : "(F)";
  const r = icacls([targetPath, "/inheritance:r", "/grant:r", `*${sid}:${own}`, `*S-1-5-18:${full}`, `*S-1-5-32-544:${full}`]);
  if (!r.ok) throw new Error(`failed to apply owner-only Windows ACL on "${targetPath}": ${r.reason}`);
}

/** Pure SDDL parser (testable on every OS): returns SIDs/aliases granted by Allow ACEs. Fails closed on empty/missing/malformed DACLs. */
export function parseWindowsSddlAllowSids(sddl: string): { ok: boolean; allowSids: string[]; reason?: string } {
  const text = (sddl ?? "").trim();
  if (!text) return { ok: false, allowSids: [], reason: "empty SDDL" };
  if (/NO_ACCESS_CONTROL/i.test(text)) return { ok: false, allowSids: [], reason: "NO_ACCESS_CONTROL (null DACL grants everyone access)" };
  const d = text.indexOf("D:");
  if (d < 0) return { ok: false, allowSids: [], reason: "no DACL section" };
  let dacl = text.slice(d + 2);
  const sIdx = dacl.search(/S:/);
  if (sIdx >= 0) dacl = dacl.slice(0, sIdx);
  const aces = dacl.match(/\([^()]*\)/g) ?? [];
  if (aces.length === 0) return { ok: false, allowSids: [], reason: "empty DACL" };
  const allow: string[] = [];
  for (const ace of aces) {
    const parts = ace.slice(1, -1).split(";");
    if (parts.length < 6) return { ok: false, allowSids: [], reason: "malformed SDDL ACE" };
    if (parts[0].trim().toUpperCase() === "A") allow.push(parts[5].trim().toUpperCase());
  }
  return { ok: true, allowSids: allow };
}

/** Allows the icacls SDDL "LA" rendering only for a verified RID 500 owner. */
export function windowsSddlPrincipalAllowed(ownerSid: string, principal: string): boolean {
  const owner = ownerSid.toUpperCase();
  const p = principal.toUpperCase();
  if (p === "LA") return /-(500)$/i.test(owner);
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
    rmSync(tmp, { recursive: true, force: true });
  }
}

/** Test helpers: make a file readable by non-owners / unreadable by everyone on the current OS. */
export function grantNonOwnerReadForTest(targetPath: string): void {
  if (process.platform !== "win32") return chmodSync(targetPath, 0o644);
  const r = icacls([targetPath, "/grant", "*S-1-5-32-545:(R)"]);
  if (!r.ok) throw new Error(`icacls grant failed: ${r.reason}`);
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

class WindowsCimObserver implements ProcessObserver {
  readonly id = "win32-cim";
  snapshot(): ProcessInfo[] {
    const wmic = join(sysRoot(), "System32", "wbem", "wmic.exe");
    const wmicProbe = existsSync(wmic) ? spawnSync(wmic, ["process", "get", "ProcessId,ParentProcessId,Name", "/FORMAT:CSV"], { encoding: "utf8", timeout: 30000, windowsHide: true, env: winSystemEnv() }) : undefined;
    if (wmicProbe && !wmicProbe.error && wmicProbe.status === 0) {
      const list: ProcessInfo[] = [];
      for (const line of (wmicProbe.stdout ?? "").split(/\r?\n/)) {
        const cols = line.split(",");
        // WMIC CSV: Node,Name,ParentProcessId,ProcessId
        if (cols.length >= 4 && /^\d+$/.test(cols[2]?.trim()) && /^\d+$/.test(cols[3]?.trim())) {
          list.push({ pid: Number(cols[3].trim()), ppid: Number(cols[2].trim()), name: cols[1]?.replace(/"/g, "").trim() });
        }
      }
      if (list.length > 0) return list;
    }
    const cmd = "Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name | Select-Object ProcessId,ParentProcessId,Name | ConvertTo-Csv -NoTypeInformation";
    const ps = join(sysRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const r = spawnSync(ps, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmd], { encoding: "utf8", timeout: 30000, windowsHide: true, env: winSystemEnv() });
    if (r.error || r.status !== 0) throw new Error(`powershell failed: ${r.error?.message ?? `exit ${r.status}`}`);
    const list = parseWindowsProcessCsv(r.stdout);
    if (list.length === 0) throw new Error("Win32_Process returned no processes");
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
    symlinks: probeSymlinkCapabilities(),
    notes,
  };
}
