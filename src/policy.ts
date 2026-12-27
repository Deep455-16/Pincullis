import { lstatSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import type { ToolPolicy } from "./manifest.js";

export interface Block { rule: string; what: string; fix: string }
export type Decision = { args: Record<string, unknown> } | { block: Block };

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Supports **, * and ?. Relative patterns start at base. A trailing /** also matches the folder itself. */
export function globToRegExp(pattern: string, base: string, flags = ""): RegExp {
  let glob = pattern.replace(/^\.\//, "");
  if (glob.startsWith("~/")) glob = join(homedir(), glob.slice(2));
  const prefix = glob.startsWith("/") || glob.startsWith("**") ? "" : `${escape(base)}/`;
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

function checkPath(value: string, policy: ToolPolicy, rule: string, base: string): { path: string } | { block: Block } {
  const blocked = (id: string, fix: string) => ({ block: { rule: `${rule}.${id}`, what: `path "${value}"`, fix } });
  if (value.includes("\0") || value.split(/[\\/]/).includes("..")) return blocked("path.traversal", `none; send a path without ".."`);
  const lexical = resolve(base, value === "~" || value.startsWith("~/") ? homedir() + value.slice(1) : value);
  let real: string;
  try { real = realPathOf(lexical); } catch { return blocked("path.unresolvable", "none; the path cannot be resolved safely"); }
  const forms = [lexical, real].map((p) => p.split(sep).join("/"));
  for (const [i, glob] of policy.deny.paths.entries())
    if (forms.some((p) => globToRegExp(glob, base, "i").test(p)))
      return blocked(`deny.paths[${i}]`, `remove "${glob}" from ${rule}.deny.paths`);
  if (!policy.allow.paths.some((g) => globToRegExp(g, base).test(forms[1])))
    return blocked("allow.paths", `add "${forms[1]}" to ${rule}.allow.paths`);
  return { path: real };
}

function checkUrl(value: string, policy: ToolPolicy, rule: string): { url: string } | { block: Block } {
  const blocked = (id: string, fix: string) => ({ block: { rule: `${rule}.${id}`, what: `URL "${value}"`, fix } });
  let url: URL;
  try { url = new URL(value); } catch { return blocked("url.invalid", "none; send an absolute URL"); }
  if (url.protocol !== "https:" && url.protocol !== "http:") return blocked("url.scheme", "none; only http and https are supported");
  if (url.username || url.password) return blocked("url.credentials", "none; remove credentials from the URL");
  const matches = (h: string) => h.toLowerCase() === url.host || h.toLowerCase() === url.hostname;
  const denied = policy.deny.hosts.findIndex(matches);
  if (denied >= 0) return blocked(`deny.hosts[${denied}]`, `remove "${policy.deny.hosts[denied]}" from ${rule}.deny.hosts`);
  if (!policy.allow.hosts.some(matches)) return blocked("allow.hosts", `add "${url.host}" to ${rule}.allow.hosts`);
  return { url: url.href };
}

/** Deny by default. Paths and URLs are forwarded in the exact form that was checked. */
export function decide(policy: ToolPolicy, rule: string, args: Record<string, unknown>, base: string): Decision {
  const out: [string, unknown][] = [];
  for (const [key, value] of Object.entries(args)) {
    const isPath = policy.path_args.includes(key);
    const isUrl = policy.url_args.includes(key);
    if (!isPath && !isUrl) {
      if (!policy.args.includes(key))
        return { block: { rule: `${rule}.args`, what: `undeclared argument "${key}"`, fix: `add "${key}" to ${rule}.args` } };
      out.push([key, value]);
      continue;
    }
    const checked: string[] = [];
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item !== "string")
        return { block: { rule: `${rule}.type`, what: `argument "${key}" is not a string`, fix: "none; send strings" } };
      const result = isPath ? checkPath(item, policy, rule, base) : checkUrl(item, policy, rule);
      if ("block" in result) return result;
      checked.push("path" in result ? result.path : result.url);
    }
    out.push([key, Array.isArray(value) ? checked : checked[0]]);
  }
  return { args: Object.fromEntries(out) };
}
