import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import type { ArgRule, ToolPolicy } from "./manifest.js";
import { evaluateSemanticPolicy } from "./p12/semantic.js";
import { collectProtectedInodes, SafeFsError, type SafeFsHooks } from "./safefs.js";

export interface Block { rule: string; what: string; fix: string }
export type Decision = { args: Record<string, unknown> } | { block: Block };

export interface DecideOptions {
  /** Secret values withheld from the upstream via env_allow filtering. */
  withheldSecrets?: string[];
  /** Deterministic hooks for TOCTOU testing. */
  safeFsHooks?: SafeFsHooks;
}

const DEFAULT_MAX_DEPTH = 8;
const DEFAULT_MAX_KEYS = 64;
const DEFAULT_MAX_ARRAY_ITEMS = 256;
const DEFAULT_MAX_STRING_BYTES = 65_536;
const UNSAFE_ARG_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
// Reject NUL, C0 controls except \t (0x09), \n (0x0a), \r (0x0d), DEL (0x7f), and C1 controls (0x80-0x9f).
const DISALLOWED_CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/;
// BiDi override and isolate controls commonly used for visual spoofing / Trojan Source attacks.
const BIDI_CONTROL_RE = /[\u202a-\u202e\u2066-\u2069]/;
// Lone UTF-16 surrogates (unpaired high or low surrogate).
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
// Zero-width and format characters stripped during normalized payload inspection.
const ZERO_WIDTH_RE = /[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]/g;

const SENSITIVE_ENV_KEY_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_SECRET|CREDENTIAL|AUTH|BEARER|PAT|COOKIE|SESSION|CANARY|^AWS_|^OPENAI_|^ANTHROPIC_|^GITHUB_|^GITLAB_|^SLACK_|^STRIPE_|^GOOGLE_|^GEMINI_|^AZURE_|^GCP_|^HF_|^NPM_)/i;
const IGNORED_ENV_KEY_RE = /^(PATH|HOME|USER|LOGNAME|SHELL|TERM.*|LANG|LC_.*|PWD|OLDPWD|TMPDIR|TEMP|TMP|SHLVL|_|COLORTERM|DISPLAY|EDITOR|VISUAL|PAGER|MANPATH|INFOPATH|XDG_.*|NVM_.*|NPM_CONFIG_.*|npm_.*|NODE_.*|VITEST.*|CI|HOSTNAME|HOST|PORT|TZ|__CF_.*|SSH_AUTH_SOCK|LAUNCH_.*|COMMAND_MODE|OSLogRateLimit|MallocNanoZone|HOMEBREW_.*|ANDROID_.*|JAVA_HOME|GOPATH|GOROOT|CARGO_HOME|RUSTUP_HOME|PYENV_.*|VIRTUAL_ENV|SYSTEMROOT|WINDIR|COMSPEC|PATHEXT|APPDATA|LOCALAPPDATA|USERPROFILE|HOMEDRIVE|HOMEPATH|PROGRAMDATA|PROGRAMFILES.*|COMMONPROGRAMFILES.*|PROCESSOR_.*|NUMBER_OF_PROCESSORS|OS|COMPUTERNAME|USERDOMAIN.*|USERNAME|PUBLIC|PSMODULEPATH|SYSTEMDRIVE|ALLUSERSPROFILE|DRIVERDATA|RUNNER_.*|GITHUB_.*)$/i;

/** Deterministic, high-precision structured credential detectors (avoids naive keyword blocking). */
const STRUCTURED_SECRET_PATTERNS: { id: string; re: RegExp }[] = [
  { id: "private-key-block", re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { id: "openai-sk-key", re: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
  { id: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { id: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { id: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "hf-token", re: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { id: "npm-token", re: /\bnpm_[A-Za-z0-9]{20,}\b/ },
  { id: "pypi-token", re: /\bpypi-[A-Za-z0-9_-]{20,}\b/ },
  { id: "jwt-token", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: "auth-header", re: /\b(?:Authorization\s*[:=]\s*)?(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}/i },
  { id: "url-embedded-creds", re: /https?:\/\/[^:@/\s]{1,128}:[^@/\s]{3,256}@[^\s/]+/i },
  { id: "secret-assignment", re: /\b(?:API_?KEY|SECRET(?:_KEY)?|ACCESS_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD|CLIENT_SECRET|TOKEN)\s*[:=]\s*["']?[^\s"']{6,}/i },
  { id: "cli-secret-flag", re: /--(?:api[-_]?key|token|secret|password|auth(?:[-_]?token)?|access[-_]?key|private[-_]?key|bearer|pat)(?:=|\s+)["']?[^\s"']{6,}/i },
];

const BASE64_CHUNK_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const HEX_CHUNK_RE = /\b(?:[0-9a-fA-F]{2}){8,}\b/g;

function shannonEntropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  const len = value.length;
  for (const c of counts.values()) {
    const p = c / len;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Extracts secret values from process.env that are NOT permitted by env_allow.
 * Prevents free-text tool arguments from smuggling withheld environment secrets
 * (raw or encoded) past env_allow isolation.
 */
export function extractWithheldEnvSecrets(env: NodeJS.ProcessEnv, envAllow: string[]): string[] {
  const allowed = new Set(envAllow);
  const secrets = new Set<string>();
  for (const [key, rawVal] of Object.entries(env)) {
    if (allowed.has(key) || rawVal === undefined) continue;
    const val = rawVal.trim();
    if (val.length < 6) continue;
    if (SENSITIVE_ENV_KEY_RE.test(key)) {
      secrets.add(val);
      continue;
    }
    if (IGNORED_ENV_KEY_RE.test(key)) continue;
    if (val.length >= 24 && !/\s/.test(val) && !val.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(val) && !val.startsWith("\\\\") && shannonEntropy(val) >= 3.8) {
      secrets.add(val);
    }
  }
  return [...secrets];
}

function safeDecodeURIComponent(value: string): string | undefined {
  try {
    return decodeURIComponent(value);
  } catch {
    return undefined;
  }
}

function tryDecodeBase64Utf8(candidate: string): string | undefined {
  if (candidate.length < 16 || candidate.length > 8192) return undefined;
  const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.length % 4 === 0 ? normalized : normalized + "=".repeat(4 - (normalized.length % 4));
  if (!/^[A-Za-z0-9+/]+=*$/.test(padded)) return undefined;
  try {
    const buf = Buffer.from(padded, "base64");
    if (buf.length < 6) return undefined;
    // Reject obvious random binary noise; inspect mostly printable text projections.
    const text = buf.toString("utf8");
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) printable++;
    }
    if (printable / Math.max(1, text.length) < 0.85) return undefined;
    return text;
  } catch {
    return undefined;
  }
}

function tryDecodeHexUtf8(candidate: string): string | undefined {
  if (candidate.length < 16 || candidate.length > 8192 || candidate.length % 2 !== 0) return undefined;
  try {
    const buf = Buffer.from(candidate, "hex");
    if (buf.length < 6) return undefined;
    const text = buf.toString("utf8");
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) printable++;
    }
    if (printable / Math.max(1, text.length) < 0.85) return undefined;
    return text;
  } catch {
    return undefined;
  }
}

/**
 * Generates normalized and decoded string projections for secret inspection
 * without mutating the validated value returned to the upstream tool.
 */
function buildInspectionProjections(raw: string): string[] {
  const seen = new Set<string>();
  const add = (s: string | undefined) => {
    if (s && s.length > 0 && seen.size < 32) seen.add(s);
  };
  add(raw);
  const nfkc = raw.normalize("NFKC").replace(ZERO_WIDTH_RE, "");
  add(nfkc);

  // Up to 2 passes of URL percent-decoding.
  let urlCur = nfkc;
  for (let pass = 0; pass < 2; pass++) {
    if (!urlCur.includes("%")) break;
    const decoded = safeDecodeURIComponent(urlCur);
    if (!decoded || decoded === urlCur) break;
    add(decoded);
    add(decoded.normalize("NFKC").replace(ZERO_WIDTH_RE, ""));
    urlCur = decoded;
  }

  // Inspect Base64/Base64URL and Hex encoded spans inside the top projections.
  const baseList = [...seen];
  for (const text of baseList) {
    const b64Matches = text.match(BASE64_CHUNK_RE);
    if (b64Matches) {
      for (const m of b64Matches.slice(0, 8)) {
        const dec = tryDecodeBase64Utf8(m);
        if (dec) {
          add(dec);
          add(dec.normalize("NFKC").replace(ZERO_WIDTH_RE, ""));
        }
      }
    }
    const hexMatches = text.match(HEX_CHUNK_RE);
    if (hexMatches) {
      for (const m of hexMatches.slice(0, 8)) {
        const dec = tryDecodeHexUtf8(m);
        if (dec) {
          add(dec);
          add(dec.normalize("NFKC").replace(ZERO_WIDTH_RE, ""));
        }
      }
    }
  }
  return [...seen];
}

function inspectStringPayload(
  value: string,
  key: string,
  rule: string,
  withheldSecrets: string[],
  argRule?: ArgRule,
): Block | undefined {
  const maxLen = argRule?.max_length ?? DEFAULT_MAX_STRING_BYTES;
  if (Buffer.byteLength(value, "utf8") > maxLen) {
    return { rule: `${rule}.arg.size`, what: `argument "${key}" exceeds maximum length (${maxLen} bytes)`, fix: "shorten the value or increase arg_rules.max_length" };
  }
  if (LONE_SURROGATE_RE.test(value)) {
    return { rule: `${rule}.arg.unicode`, what: `argument "${key}" contains invalid lone UTF-16 surrogate`, fix: "none; send valid UTF-8 text" };
  }
  if (BIDI_CONTROL_RE.test(value)) {
    return { rule: `${rule}.arg.unicode`, what: `argument "${key}" contains forbidden BiDi override control character`, fix: "none; remove bidirectional override characters" };
  }
  if (DISALLOWED_CONTROL_RE.test(value)) {
    return { rule: `${rule}.arg.control`, what: `argument "${key}" contains forbidden control character`, fix: "none; remove NUL/C0/C1 control characters" };
  }

  const projections = buildInspectionProjections(value);
  for (const proj of projections) {
    for (const secret of withheldSecrets) {
      if (secret.length >= 6 && proj.includes(secret)) {
        return {
          rule: `${rule}.arg.env-secret`,
          what: `argument "${key}" contains a secret value withheld by env_allow`,
          fix: "none; withheld environment secrets cannot be transmitted in tool arguments",
        };
      }
    }
    for (const pat of STRUCTURED_SECRET_PATTERNS) {
      if (pat.re.test(proj)) {
        return {
          rule: `${rule}.arg.secret`,
          what: `argument "${key}" matches structured credential pattern (${pat.id})`,
          fix: "none; remove credentials/tokens from tool arguments",
        };
      }
    }
  }

  if (argRule?.pattern) {
    let re: RegExp;
    try { re = new RegExp(argRule.pattern); } catch {
      return { rule: `${rule}.arg.rule`, what: `invalid arg_rules pattern for "${key}"`, fix: "fix the regex in manifest arg_rules" };
    }
    if (!re.test(value)) {
      return { rule: `${rule}.arg.rule`, what: `argument "${key}" does not match required arg_rules pattern`, fix: `match pattern ${argRule.pattern}` };
    }
  }
  if (argRule?.deny_patterns) {
    for (const dp of argRule.deny_patterns) {
      let re: RegExp;
      try { re = new RegExp(dp); } catch {
        return { rule: `${rule}.arg.rule`, what: `invalid arg_rules deny_pattern for "${key}"`, fix: "fix the regex in manifest arg_rules" };
      }
      if (projections.some((p) => re.test(p))) {
        return { rule: `${rule}.arg.rule`, what: `argument "${key}" matches denied arg_rules pattern`, fix: `remove content matching ${dp}` };
      }
    }
  }
  return undefined;
}

function isPlainObjectProto(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Recursively validates and clones a declared argument value into a brand-new
 * plain JSON-safe structure so JSON.stringify cannot invoke toJSON/getters or
 * diverge from what policy inspection observed.
 */
function sanitizeAndValidateArgValue(
  value: unknown,
  key: string,
  rule: string,
  withheldSecrets: string[],
  argRule: ArgRule | undefined,
  depth: number,
  maxDepth: number,
): { value: unknown } | { block: Block } {
  if (depth > maxDepth) {
    return { block: { rule: `${rule}.arg.depth`, what: `argument "${key}" exceeds maximum nesting depth (${maxDepth})`, fix: "flatten the argument structure" } };
  }
  if (value === null || typeof value === "boolean") {
    return { value };
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return { block: { rule: `${rule}.type`, what: `argument "${key}" contains non-finite number`, fix: "none; send finite JSON numbers" } };
    }
    return { value };
  }
  if (typeof value === "string") {
    const blk = inspectStringPayload(value, key, rule, withheldSecrets, argRule);
    return blk ? { block: blk } : { value };
  }
  if (typeof value === "object") {
    if (Array.isArray(value)) {
      if (value.length > DEFAULT_MAX_ARRAY_ITEMS) {
        return { block: { rule: `${rule}.arg.size`, what: `argument "${key}" array exceeds maximum length (${DEFAULT_MAX_ARRAY_ITEMS})`, fix: "send fewer array items" } };
      }
      if (Object.getOwnPropertySymbols(value).length > 0) {
        return { block: { rule: `${rule}.type`, what: `argument "${key}" contains symbol properties`, fix: "none; send plain JSON" } };
      }
      const cloned: unknown[] = [];
      for (let i = 0; i < value.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(value, i);
        if (desc && (desc.get || desc.set)) {
          return { block: { rule: `${rule}.type`, what: `argument "${key}" contains getter/setter accessor`, fix: "none; send plain JSON" } };
        }
        const sub = sanitizeAndValidateArgValue(value[i], `${key}[${i}]`, rule, withheldSecrets, undefined, depth + 1, maxDepth);
        if ("block" in sub) return sub;
        cloned.push(sub.value);
      }
      return { value: cloned };
    }

    if (!isPlainObjectProto(value)) {
      return { block: { rule: `${rule}.type`, what: `argument "${key}" is not a plain JSON object`, fix: "none; send plain JSON objects only" } };
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      return { block: { rule: `${rule}.type`, what: `argument "${key}" contains symbol keys`, fix: "none; send plain JSON" } };
    }
    const keys = Object.keys(value);
    if (keys.length > DEFAULT_MAX_KEYS) {
      return { block: { rule: `${rule}.arg.size`, what: `argument "${key}" exceeds maximum object keys (${DEFAULT_MAX_KEYS})`, fix: "reduce object keys" } };
    }
    const clonedObj: Record<string, unknown> = Object.create(null);
    for (const k of keys) {
      if (UNSAFE_ARG_KEYS.has(k)) {
        return { block: { rule: `${rule}.args`, what: `unsafe nested argument key "${k}" in "${key}"`, fix: `none; remove "${k}"` } };
      }
      const desc = Object.getOwnPropertyDescriptor(value, k);
      if (desc && (desc.get || desc.set)) {
        return { block: { rule: `${rule}.type`, what: `argument "${key}.${k}" uses getter/setter accessor`, fix: "none; send plain JSON" } };
      }
      const keyBlk = inspectStringPayload(k, `${key}<key>`, rule, withheldSecrets, undefined);
      if (keyBlk) return { block: keyBlk };
      const sub = sanitizeAndValidateArgValue((value as Record<string, unknown>)[k], `${key}.${k}`, rule, withheldSecrets, undefined, depth + 1, maxDepth);
      if ("block" in sub) return sub;
      clonedObj[k] = sub.value;
    }
    // Convert null-proto object to plain JSON-serializable object without inheriting mutable prototype traps.
    const plain: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(clonedObj)) {
      Object.defineProperty(plain, k, { value: v, enumerable: true, writable: true, configurable: true });
    }
    return { value: plain };
  }
  return { block: { rule: `${rule}.type`, what: `argument "${key}" has unsupported JS type "${typeof value}"`, fix: "none; send plain JSON values" } };
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const DARWIN_SYSTEM_ROOT_ALIASES: ReadonlyArray<readonly [string, string]> = [
  ["/tmp", "/private/tmp"],
  ["/var", "/private/var"],
  ["/etc", "/private/etc"],
];

function expandGlobPattern(pattern: string): string {
  let glob = pattern.replace(/\\/g, "/").normalize("NFC").replace(/^\.\//, "");
  const homePosix = homedir().replace(/\\/g, "/").replace(/\/+$/, "").normalize("NFC");
  if (glob === "~") glob = homePosix;
  else if (glob.startsWith("~/")) glob = `${homePosix}/${glob.slice(2)}`;
  return glob;
}

/**
 * Canonicalizes macOS OS-level system symlink roots (/tmp, /var, /etc -> /private/*)
 * on a POSIX-normalized path or glob pattern.
 * Only rewrites exact root matches or a root followed by "/".
 * Never follows arbitrary user-controlled symlinks.
 */
export function canonicalizeDarwinSystemRoot(
  posixPath: string,
  platform: NodeJS.Platform = process.platform,
  caseInsensitive = false,
): string {
  if (platform !== "darwin") return posixPath;
  const cmp = caseInsensitive ? posixPath.toLowerCase() : posixPath;
  for (const [alias, target] of DARWIN_SYSTEM_ROOT_ALIASES) {
    if (cmp === alias) return target;
    if (cmp.startsWith(`${alias}/`)) return `${target}${posixPath.slice(alias.length)}`;
  }
  return posixPath;
}

/** Supports **, * and ?. Relative patterns start at base. A trailing /** also matches the folder itself. */
export function globToRegExp(
  pattern: string,
  base: string,
  flags = "",
  platform: NodeJS.Platform = process.platform,
): RegExp {
  let glob = expandGlobPattern(pattern);
  const normBase = base.replace(/\\/g, "/").replace(/\/+$/, "").normalize("NFC");

  if (platform === "win32") {
    if (glob === "/") return new RegExp("^[A-Za-z]:/?$", flags);
    if (glob === "/**") return new RegExp("^(?:[A-Za-z]:)?(?:/.*)?$", flags);
    if (glob.startsWith("/") && !glob.startsWith("//")) {
      const drive = normBase.match(/^[A-Za-z]:/)?.[0] ?? "";
      glob = `${drive}${glob}`;
    }
  }

  const isAbs = glob.startsWith("/") || /^[A-Za-z]:(?:\/|$)/.test(glob);
  const prefix = isAbs || glob.startsWith("**") ? "" : `${escape(normBase)}/`;
  const body = glob.split(/(\*\*\/|\/\*\*$|\*\*|\*|\?)/).map((part) =>
    part === "**/" ? "(?:.*/)?" : part === "/**" ? "(?:/.*)?" : part === "**" ? ".*" : part === "*" ? "[^/]*" : part === "?" ? "[^/]" : escape(part)).join("");
  return new RegExp(`^${prefix}${body}$`, flags);
}

/**
 * Matches a POSIX-normalized candidate path against a policy glob pattern across
 * base/realBase and, on macOS, OS-level system symlink root aliases (/tmp, /var, /etc -> /private/*).
 * Never resolves user-controlled symlinks in the pattern.
 */
export function matchesPolicyGlob(
  pattern: string,
  candidate: string,
  base: string,
  realBase: string,
  flags = "",
  platform: NodeJS.Platform = process.platform,
): boolean {
  const expanded = expandGlobPattern(pattern);
  const canonical = canonicalizeDarwinSystemRoot(expanded, platform, flags.includes("i"));
  const variants = canonical === expanded ? [expanded] : [expanded, canonical];
  const bases = base === realBase ? [base] : [base, realBase];
  for (const variant of variants) {
    for (const b of bases) {
      if (globToRegExp(variant, b, flags, platform).test(candidate)) return true;
    }
  }
  return false;
}

const toPosix = (p: string): string => p.replace(/\\/g, "/");
const WIN_RESERVED_DEVICE_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

const lstatSafe = (p: string) => {
  try { return lstatSync(p); } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
};

const exists = (p: string) => Boolean(lstatSafe(p));

/** realpath that also works for files not yet created. Throws on dangling symlinks. */
export function realPathOf(path: string): string {
  if (exists(path)) return realpathSync(path);
  return dirname(path) === path ? path : join(realPathOf(dirname(path)), basename(path));
}

const PROTECTED_DIRS = new Set([".pincullis", ".pincullis-backups", ".pincullis-p9", ".pincullis-p10"]);
const CONTROL_FILES = ["pincullis.yaml", "pincullis.yml", "pincullis.manifest.draft.yaml", "pincullis.lock.json", "pincullis.lock.json.sig", "pincullis.audit.jsonl", "pincullis.detections.jsonl"];

function isSameOrAncestor(ancestor: string, descendant: string): boolean {
  const a = ancestor.replace(/\/+$/, "").toLowerCase();
  const d = descendant.replace(/\/+$/, "").toLowerCase();
  return a === "" || a === d || d.startsWith(a + "/");
}

function isProtectedFileName(name: string): boolean {
  const lower = name.toLowerCase();
  if (CONTROL_FILES.includes(lower) || lower.endsWith(".audit.jsonl")) return true;
  if (lower.startsWith("pincullis.p8.") || lower.startsWith("pincullis.p9.") || lower.startsWith("pincullis.p10.")) return true;
  if (lower.endsWith(".pincullis.restored.json") || lower.includes(".pincullis-tmp-") || lower.includes(".pincullis-report-tmp-")) return true;
  if (/\.pincullis\.(bak|backup|orig)(\..+)?$/.test(lower)) return true;
  if (lower.includes(".pincullis-backup")) return true;
  return /^(pincullis|mcp_config|claude_desktop_config|mcp|config|settings)(\.[a-z0-9_-]+)*\.(bak|backup|orig)(\..+)?$/.test(lower);
}

function hasProtectedEntry(dir: string, exactFilesLower: Set<string>, depth = 0, budget = { left: 200 }): boolean {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return true; }
  const normDir = toPosix(dir).replace(/\/+$/, "");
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

function checkPath(
  value: string,
  policy: ToolPolicy,
  rule: string,
  base: string,
  protectedPaths: string[] = [],
  safeFsHooks?: SafeFsHooks,
): { path: string } | { block: Block } {
  const blocked = (id: string, fix: string) => ({ block: { rule: `${rule}.${id}`, what: `path "${value}"`, fix } });
  if (value.includes("\0") || value.split(/[\\/]/).includes("..")) return blocked("path.traversal", `none; send a path without ".."`);
  if (DISALLOWED_CONTROL_RE.test(value) || BIDI_CONTROL_RE.test(value) || LONE_SURROGATE_RE.test(value)) {
    return blocked("path.traversal", "none; path contains forbidden control or BiDi characters");
  }
  if (process.platform === "win32") {
    if (/^(?:\\\\|\/\/)[.?][\\/]/.test(value)) return blocked("path.special", "none; Win32 device namespace paths are not allowed");
    if (/^[A-Za-z]:(?![\\/])/.test(value)) return blocked("path.traversal", "none; drive-relative paths are not allowed");
    if (value.replace(/^[A-Za-z]:[\\/]/, "").includes(":")) return blocked("path.special", "none; NTFS alternate data streams are not allowed");
    const segs = value.split(/[\\/]/);
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (!seg || (i === 0 && /^[A-Za-z]:$/.test(seg))) continue;
      if (seg !== "." && /[. ]$/.test(seg)) return blocked("path.traversal", "none; trailing dots or spaces in path segments are not allowed");
      if (WIN_RESERVED_DEVICE_RE.test(seg)) return blocked("path.special", "none; Windows reserved device names are not allowed");
    }
  }
  const tildeHome = value === "~" || value.startsWith("~/") || (process.platform === "win32" && value.startsWith("~\\"));
  const lexical = resolve(base, tildeHome ? homedir() + value.slice(1) : value);
  let real: string;
  let realBase: string;
  try {
    real = realPathOf(lexical);
    realBase = realPathOf(resolve(base));
    if (safeFsHooks?.afterLstatBeforeOpen) {
      safeFsHooks.afterLstatBeforeOpen(real);
      const rechecked = realPathOf(lexical);
      if (rechecked !== real) {
        return blocked("path.toctou", "none; path changed during resolution");
      }
    }
  } catch (e) {
    if (e instanceof SafeFsError) return blocked(e.rule, "none; path check failed closed");
    return blocked("path.unresolvable", "none; the path cannot be resolved safely");
  }

  const lexicalPosix = toPosix(lexical);
  const realPosix = toPosix(real);
  const forms = [
    ...new Set(
      [lexicalPosix, canonicalizeDarwinSystemRoot(lexicalPosix), realPosix]
        .flatMap((p) => [p, p.normalize("NFC")]),
    ),
  ];
  const lexicalBase = toPosix(resolve(base));
  const normRealBase = toPosix(realBase);
  const protectedAncestors = [lexicalBase, normRealBase];
  const exactFilesLower = new Set<string>();
  const protectedFileCandidates: string[] = [];
  for (const dir of [lexicalBase, normRealBase]) {
    for (const name of CONTROL_FILES) {
      const full = `${dir.replace(/\/+$/, "")}/${name}`;
      exactFilesLower.add(full.toLowerCase());
      protectedFileCandidates.push(full);
    }
  }
  for (const p of protectedPaths) {
    const lp = resolve(base, p);
    const lpNorm = toPosix(lp);
    exactFilesLower.add(lpNorm.toLowerCase());
    protectedFileCandidates.push(lp);
    protectedAncestors.push(toPosix(dirname(lp)));
    try {
      const rp = realPathOf(lp);
      exactFilesLower.add(toPosix(rp).toLowerCase());
      protectedFileCandidates.push(rp);
      protectedAncestors.push(toPosix(dirname(rp)));
    } catch { /* keep lexical protected entry */ }
  }
  const protectedBlock = () => blocked("path.protected", "none; Pincullis control files, logs and backups cannot be accessed by tools");
  for (const f of forms) {
    if (exactFilesLower.has(f.toLowerCase())) return protectedBlock();
    if (isProtectedFileName(basename(f)) || f.split("/").some((seg) => PROTECTED_DIRS.has(seg.toLowerCase()))) return protectedBlock();
    if (protectedAncestors.some((anc) => isSameOrAncestor(f, anc))) return protectedBlock();
  }

  const targetStat = lstatSafe(real);
  if (targetStat) {
    if (targetStat.isDirectory()) {
      try {
        if (hasProtectedEntry(real, exactFilesLower)) return protectedBlock();
      } catch { return protectedBlock(); }
    } else if (!targetStat.isFile()) {
      return blocked("path.special", "none; special files (FIFO/device/socket) are not allowed");
    } else {
      const protectedInodes = collectProtectedInodes(protectedFileCandidates);
      if (protectedInodes.has(`${String(targetStat.dev)}:${String(targetStat.ino)}`)) {
        return protectedBlock();
      }
      if (targetStat.nlink > 1) {
        return blocked("path.hardlink", `none; hard-linked files (nlink=${targetStat.nlink}) are not allowed`);
      }
    }
  }

  for (const [i, glob] of policy.deny.paths.entries())
    if (forms.some((p) => matchesPolicyGlob(glob, p, base, realBase, "i")))
      return blocked(`deny.paths[${i}]`, `remove "${glob}" from ${rule}.deny.paths`);
  const realNorm = realPosix.normalize("NFC");
  const allowFlags = process.platform === "win32" ? "i" : "";
  if (!policy.allow.paths.some((g) => matchesPolicyGlob(g, realNorm, base, realBase, allowFlags)))
    return blocked("allow.paths", `add "${realNorm}" to ${rule}.allow.paths`);
  return { path: real };
}

/** Re-verifies whether an already-resolved path still satisfies a tool's path policy (used post-call for T4 TOCTOU checks). */
export function isResolvedPathPermitted(
  resolvedPath: string,
  policy: ToolPolicy,
  rule: string,
  base: string,
  protectedPaths: string[] = [],
): boolean {
  const res = checkPath(resolvedPath, policy, rule, base, protectedPaths);
  return !("block" in res);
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

/**
 * Deny by default. Paths and URLs are forwarded in checked canonical form.
 * Declared free-text/structured args are deeply reconstructed, type-checked,
 * Unicode-checked, and inspected for withheld env secrets and credential formats.
 */
export function decide(
  policy: ToolPolicy,
  rule: string,
  args: Record<string, unknown>,
  base: string,
  protectedPaths: string[] = [],
  options: DecideOptions = {},
): Decision {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return { block: { rule: `${rule}.type`, what: "arguments must be an object", fix: "none; send a JSON object" } };
  }
  if (!isPlainObjectProto(args)) {
    return { block: { rule: `${rule}.type`, what: "arguments must be a plain JSON object", fix: "none; send a plain JSON object" } };
  }
  if (Object.getOwnPropertySymbols(args).length > 0) {
    return { block: { rule: `${rule}.type`, what: "arguments must not contain symbol keys", fix: "none; send plain JSON" } };
  }

  const withheldSecrets = options.withheldSecrets ?? [];
  const out: [string, unknown][] = [];

  for (const key of Object.keys(args)) {
    if (UNSAFE_ARG_KEYS.has(key)) {
      return { block: { rule: `${rule}.args`, what: `undeclared argument "${key}"`, fix: `none; remove ${key}` } };
    }
    const desc = Object.getOwnPropertyDescriptor(args, key);
    if (desc && (desc.get || desc.set)) {
      return { block: { rule: `${rule}.type`, what: `argument "${key}" uses getter/setter accessor`, fix: "none; send plain JSON" } };
    }
    const value = args[key];
    const isPath = policy.path_args.includes(key);
    const isUrl = policy.url_args.includes(key);
    if (!isPath && !isUrl) {
      if (!policy.args.includes(key))
        return { block: { rule: `${rule}.args`, what: `undeclared argument "${key}"`, fix: `add "${key}" to ${rule}.args` } };
      const argRule = policy.arg_rules?.[key];
      if (argRule?.type) {
        const actual = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
        if (actual !== argRule.type) {
          return { block: { rule: `${rule}.arg.rule`, what: `argument "${key}" must be type "${argRule.type}" (got "${actual}")`, fix: `send a ${argRule.type}` } };
        }
      }
      const checkedArg = sanitizeAndValidateArgValue(
        value,
        key,
        rule,
        withheldSecrets,
        argRule,
        0,
        argRule?.max_depth ?? DEFAULT_MAX_DEPTH,
      );
      if ("block" in checkedArg) return checkedArg;
      out.push([key, checkedArg.value]);
      continue;
    }
    if (Array.isArray(value) && value.length === 0)
      return { block: { rule: `${rule}.type`, what: `argument "${key}" is empty`, fix: "none; send at least one string" } };
    const checked: string[] = [];
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item !== "string")
        return { block: { rule: `${rule}.type`, what: `argument "${key}" is not a string`, fix: "none; send strings" } };
      const result = isPath
        ? checkPath(item, policy, rule, base, protectedPaths, options.safeFsHooks)
        : checkUrl(item, policy, rule);
      if ("block" in result) return result;
      checked.push("path" in result ? result.path : result.url);
    }
    out.push([key, Array.isArray(value) ? checked : checked[0]]);
  }
  const safeOut: Record<string, unknown> = {};
  for (const [k, v] of out) {
    Object.defineProperty(safeOut, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  if (policy.semantic) {
    const toolName = rule.split(".").pop() ?? "";
    const semanticBlock = evaluateSemanticPolicy(policy.semantic, toolName, safeOut, rule, base);
    if (semanticBlock) return { block: semanticBlock };
  }
  return { args: safeOut };
}
