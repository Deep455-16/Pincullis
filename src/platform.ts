import { spawnSync } from "node:child_process";
import { basename } from "node:path";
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
  notes: string[];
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
    const cmd = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name | ConvertTo-Csv -NoTypeInformation";
    const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", cmd], { encoding: "utf8", timeout: 15000, windowsHide: true });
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
    notes,
  };
}
