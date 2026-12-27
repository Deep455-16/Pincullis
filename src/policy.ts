import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import type { ToolPolicy } from "./manifest.js";

export interface Block { rule: string; what: string; fix: string }
export type Decision = { args: Record<string, unknown> } | { block: Block };

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Supports **, * and ?. Relative patterns start at base. A trailing /** also matches the folder itself. */
export function globToRegExp(pattern: string, base: string, flags = ""): RegExp {
  let glob = pattern.normalize("NFC").replace(/^\.\//, "");
  if (glob.startsWith("~/")) glob = join(homedir(), glob.slice(2)).normalize("NFC");
  const normBase = base.normalize("NFC");
  const prefix = glob.startsWith("/") || glob.startsWith("**") ? "" : `${escape(normBase)}/`;
  const body = glob.split(/(\*\*\/|\/\*\*$|\*\*|\*|\?)/).map((part) =>
    part === "**/" ? "(?:.*/)?" : part === "/**" ? "(?:/.*)?" : part === "**" ? ".*" : part === "*" ? "[^/]*" : part === "?" ? "[^/]" : escape(part)).join("");
  return new RegExp(`^${prefix}${body}$`, flags);
}

const exists = (p: string) => {
  try { lstatSync(p); return true; } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
};

/** realpath that also works for files not yet created. Throws on dangling symlinks. */
export function realPathOf(path: string): string {
  if (exists(path)) return realpathSync(path);
  return dirname(path) === path ? path : join(realPathOf(dirname(path)), basename(path));
}

const PROTECTED_DIRS = new Set([".pincullis", ".pincullis-backups"]);
const CONTROL_FILES = ["pincullis.yaml", "pincullis.yml", "pincullis.manifest.draft.yaml", "pincullis.lock.json", "pincullis.lock.json.sig", "pincullis.audit.jsonl"];

function isSameOrAncestor(ancestor: string, descendant: string): boolean {
  const a = ancestor.replace(/\/+$/, "").toLowerCase();
  const d = descendant.replace(/\/+$/, "").toLowerCase();
  return a === "" || a === d || d.startsWith(a + "/");
}

function isProtectedFileName(name: string): boolean {
  const lower = name.toLowerCase();
  if (CONTROL_FILES.includes(lower) || lower.endsWith(".audit.jsonl")) return true;
  if (lower.endsWith(".pincullis.restored.json") || lower.includes(".pincullis-tmp-")) return true;
  if (/\.pincullis\.(bak|backup|orig)(\..+)?$/.test(lower)) return true;
  if (lower.includes(".pincullis-backup")) return true;
  return /^(pincullis|mcp_config|claude_desktop_config|mcp|config|settings)(\.[a-z0-9_-]+)*\.(bak|backup|orig)(\..+)?$/.test(lower);
}

function hasProtectedEntry(dir: string, exactFilesLower: Set<string>, depth = 0, budget = { left: 200 }): boolean {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return true; }
  const normDir = dir.split(sep).join("/").replace(/\/+$/, "");
  for (const entry of entries) {
    budget.left--;
    const lower = entry.name.toLowerCase();
    const child = `${normDir}/${entry.name}`;
    if (PROTECTED_DIRS.has(lower) || isProtectedFileName(entry.name) || exactFilesLower.has(child.toLowerCase())) return true;
    if (budget.left >= 0 && depth < 1 && entry.isDirectory() && entry.name !== "node_modules" && entry.name !== ".git") {
      if (hasProtectedEntry(join(dir, entry.name), exactFilesLower, depth + 1, budget)) return true;
    }
  }
  return false;
}

function checkPath(value: string, policy: ToolPolicy, rule: string, base: string, protectedPaths: string[] = []): { path: string } | { block: Block } {
  const blocked = (id: string, fix: string) => ({ block: { rule: `${rule}.${id}`, what: `path "${value}"`, fix } });
  if (value.includes("\0") || value.split(/[\\/]/).includes("..")) return blocked("path.traversal", `none; send a path without ".."`);
  const lexical = resolve(base, value === "~" || value.startsWith("~/") ? homedir() + value.slice(1) : value);
  let real: string;
  let realBase: string;
  try {
    real = realPathOf(lexical);
    realBase = realPathOf(resolve(base));
  } catch { return blocked("path.unresolvable", "none; the path cannot be resolved safely"); }
  const forms = [...new Set([lexical, real].map((p) => p.split(sep).join("/")).flatMap((p) => [p, p.normalize("NFC")]))];
  const lexicalBase = resolve(base).split(sep).join("/");
  const normRealBase = realBase.split(sep).join("/");
  const protectedAncestors = [lexicalBase, normRealBase];
  const exactFilesLower = new Set<string>();
  for (const dir of [lexicalBase, normRealBase]) {
    for (const name of ["pincullis.yaml", "pincullis.lock.json", "pincullis.audit.jsonl"]) {
      exactFilesLower.add(`${dir.replace(/\/+$/, "")}/${name}`);
    }
  }
  for (const p of protectedPaths) {
    const lp = resolve(base, p);
    const lpNorm = lp.split(sep).join("/");
    exactFilesLower.add(lpNorm.toLowerCase());
    protectedAncestors.push(dirname(lp).split(sep).join("/"));
    try {
      const rp = realPathOf(lp);
      exactFilesLower.add(rp.split(sep).join("/").toLowerCase());
      protectedAncestors.push(dirname(rp).split(sep).join("/"));
    } catch { /* keep lexical protected entry */ }
  }
  const protectedBlock = () => blocked("path.protected", "none; Pincullis control files, logs and backups cannot be accessed by tools");
  for (const f of forms) {
    if (exactFilesLower.has(f.toLowerCase())) return protectedBlock();
    if (isProtectedFileName(basename(f)) || f.split("/").some((seg) => PROTECTED_DIRS.has(seg.toLowerCase()))) return protectedBlock();
    if (protectedAncestors.some((anc) => isSameOrAncestor(f, anc))) return protectedBlock();
  }
  if (exists(real)) {
    try {
      if (lstatSync(real).isDirectory() && hasProtectedEntry(real, exactFilesLower)) return protectedBlock();
    } catch { return protectedBlock(); }
  }
  for (const [i, glob] of policy.deny.paths.entries())
    if (forms.some((p) => globToRegExp(glob, base, "i").test(p)))
      return blocked(`deny.paths[${i}]`, `remove "${glob}" from ${rule}.deny.paths`);
  const realNorm = real.split(sep).join("/").normalize("NFC");
  if (!policy.allow.paths.some((g) => globToRegExp(g, base).test(realNorm)))
    return blocked("allow.paths", `add "${realNorm}" to ${rule}.allow.paths`);
  return { path: real };
}

function parseHostRule(entry: string): { hostname: string; port?: string } {
  const trimmed = entry.trim().toLowerCase();
  const ipv6WithPort = /^\[([^\]]+)\]:(\d+)$/.exec(trimmed);
  if (ipv6WithPort) return { hostname: `[${ipv6WithPort[1]}]`, port: ipv6WithPort[2] };
  const ipv6Only = /^\[([^\]]+)\]$/.exec(trimmed);
  if (ipv6Only) return { hostname: `[${ipv6Only[1]}]` };
  const hostPort = /^([^:]+):(\d+)$/.exec(trimmed);
  if (hostPort) return { hostname: hostPort[1].replace(/\.+$/, ""), port: hostPort[2] };
  return { hostname: trimmed.replace(/\.+$/, "") };
}

function checkUrl(value: string, policy: ToolPolicy, rule: string): { url: string } | { block: Block } {
  const blocked = (id: string, fix: string) => ({ block: { rule: `${rule}.${id}`, what: `URL "${value}"`, fix } });
  if (/[\x00-\x1f\x7f]/.test(value) || /%0[0da]/i.test(value)) {
    return blocked("url.invalid", "none; URL contains forbidden control characters");
  }
  let url: URL;
  try { url = new URL(value); } catch { return blocked("url.invalid", "none; send an absolute URL"); }
  if (url.protocol !== "https:" && url.protocol !== "http:") return blocked("url.scheme", "none; only http and https are supported");
  if (url.username || url.password) return blocked("url.credentials", "none; remove credentials from the URL");
  const normHost = url.hostname.toLowerCase().replace(/\.+$/, "");
  const matchDeny = (h: string) => {
    const parsed = parseHostRule(h);
    if (parsed.hostname !== normHost) return false;
    return parsed.port === undefined || parsed.port === url.port;
  };
  const matchAllow = (h: string) => {
    const parsed = parseHostRule(h);
    if (parsed.hostname !== normHost) return false;
    return parsed.port === undefined ? url.port === "" : parsed.port === url.port;
  };
  const denied = policy.deny.hosts.findIndex(matchDeny);
  if (denied >= 0) return blocked(`deny.hosts[${denied}]`, `remove "${policy.deny.hosts[denied]}" from ${rule}.deny.hosts`);
  if (!policy.allow.hosts.some(matchAllow)) return blocked("allow.hosts", `add "${url.host}" to ${rule}.allow.hosts`);
  return { url: url.href };
}

/** Deny by default. Paths and URLs are forwarded in the exact form that was checked. */
export function decide(policy: ToolPolicy, rule: string, args: Record<string, unknown>, base: string, protectedPaths: string[] = []): Decision {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return { block: { rule: `${rule}.type`, what: "arguments must be an object", fix: "none; send a JSON object" } };
  }
  const out: [string, unknown][] = [];
  for (const [key, value] of Object.entries(args)) {
    if (key === "__proto__") {
      return { block: { rule: `${rule}.args`, what: `undeclared argument "${key}"`, fix: "none; remove __proto__" } };
    }
    const isPath = policy.path_args.includes(key);
    const isUrl = policy.url_args.includes(key);
    if (!isPath && !isUrl) {
      if (!policy.args.includes(key))
        return { block: { rule: `${rule}.args`, what: `undeclared argument "${key}"`, fix: `add "${key}" to ${rule}.args` } };
      out.push([key, value]);
      continue;
    }
    if (Array.isArray(value) && value.length === 0)
      return { block: { rule: `${rule}.type`, what: `argument "${key}" is empty`, fix: "none; send at least one string" } };
    const checked: string[] = [];
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item !== "string")
        return { block: { rule: `${rule}.type`, what: `argument "${key}" is not a string`, fix: "none; send strings" } };
      const result = isPath ? checkPath(item, policy, rule, base, protectedPaths) : checkUrl(item, policy, rule);
      if ("block" in result) return result;
      checked.push("path" in result ? result.path : result.url);
    }
    out.push([key, Array.isArray(value) ? checked : checked[0]]);
  }
  return { args: Object.fromEntries(out) };
}
