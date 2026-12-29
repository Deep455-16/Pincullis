import { createHash, randomBytes } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  unlinkSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { z } from "zod";
import { createLock, launchProblem, lockPath, readLock, verify } from "./lock.js";
import { loadManifest, type Manifest } from "./manifest.js";
import { canonical, launchHash } from "./pin.js";
import { applyOwnerOnlyPermissions, verifyOwnerOnlyPermissions } from "./platform.js";
import { realPathOf } from "./policy.js";
import { safeAtomicWriteNoFollow, SafeFsError, safeReadFileNoFollow } from "./safefs.js";
import { parsePincullisWrapper, redactArgs, redactUrl, staticUnpinnedReason } from "./scan.js";

export const PINCULLIS_VERSION = "0.1.0";
export const BACKUP_DIR_NAME = ".pincullis-backups";
const BACKUP_SUFFIX = ".pincullis.bak.json";
const RECEIPT_SUFFIX = ".pincullis.restored.json";
const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SYSTEM_SYMLINK_ROOTS = new Set(["/tmp", "/var", "/etc"]);

export class ProtectError extends Error {
  constructor(public readonly rule: string, message: string) {
    super(`BLOCKED (${rule}): ${message}`);
    this.name = "ProtectError";
  }
}

export type ProtectStatus = "PROTECTED" | "PARTIAL" | "FAILED";
export type UnprotectStatus = "UNPROTECTED" | "FAILED";

export interface BackupMetadata {
  backupId: string;
  formatVersion: 1;
  pincullisVersion: string;
  createdAt: string;
  configPath: string;
  serverName: string;
  manifestPath: string;
  manifestCreated: boolean;
  manifestAddedServer: boolean;
  originalConfigHash: string;
  protectedConfigHash: string;
  originalServerHash: string;
  protectedServerHash: string;
  originalCommand: string;
  originalArgsRedacted: string[];
  envKeys: string[];
}

export interface BackupBundle {
  metadata: BackupMetadata;
  restorePayload: {
    originalServerEntry: Record<string, unknown>;
    protectedServerEntry: Record<string, unknown>;
  };
  integrityHash: string;
}

export interface RestoreReceipt {
  backupId: string;
  restoredAt: string;
  configPath: string;
  serverName: string;
  restoredConfigHash: string;
  restoredServerHash: string;
  integrityHash: string;
}

export interface WriteHooks {
  beforeManifestWrite?: () => void;
  beforeLockOrVerify?: () => void;
  beforeBackupWrite?: () => void;
  beforeConfigRename?: (tmpFile: string) => void;
  beforeRestoreRename?: (tmpFile: string) => void;
  beforeReceiptWrite?: () => void;
}

export interface ProtectResult {
  action: "protect";
  status: ProtectStatus;
  reason: string;
  changed: boolean;
  noop: boolean;
  dryRun: boolean;
  configPath: string;
  serverName: string;
  manifestPath: string;
  manifestCreated: boolean;
  manifestUpdated: boolean;
  backupId?: string;
  backupPath?: string;
  pinned: boolean;
  locked: boolean;
  liveVerified: boolean;
  envKeys: string[];
  diff: string;
  warnings: string[];
}

export interface UnprotectResult {
  action: "unprotect";
  status: UnprotectStatus;
  reason: string;
  changed: boolean;
  noop: boolean;
  dryRun: boolean;
  configPath: string;
  serverName: string;
  backupId?: string;
  receiptPath?: string;
  preservedArtifacts: string[];
  diff: string;
}

export interface ProtectOptions {
  configPath: string;
  serverName?: string;
  manifestPath?: string;
  cwd?: string;
  cliPath?: string;
  requireManifest?: boolean;
  lock?: boolean;
  verify?: boolean;
  dryRun?: boolean;
  yes?: boolean;
  confirm?: (preview: ProtectResult) => Promise<boolean>;
  hooks?: WriteHooks;
}

export interface UnprotectOptions {
  configPath: string;
  serverName?: string;
  backupId?: string;
  cwd?: string;
  dryRun?: boolean;
  yes?: boolean;
  confirm?: (preview: UnprotectResult) => Promise<boolean>;
  hooks?: WriteHooks;
}

const backupMetadataSchema = z.strictObject({
  backupId: z.string().min(1),
  formatVersion: z.literal(1),
  pincullisVersion: z.string().min(1),
  createdAt: z.string().min(1),
  configPath: z.string().min(1),
  serverName: z.string().min(1),
  manifestPath: z.string().min(1),
  manifestCreated: z.boolean(),
  manifestAddedServer: z.boolean(),
  originalConfigHash: z.string().regex(/^[0-9a-f]{64}$/),
  protectedConfigHash: z.string().regex(/^[0-9a-f]{64}$/),
  originalServerHash: z.string().regex(/^[0-9a-f]{64}$/),
  protectedServerHash: z.string().regex(/^[0-9a-f]{64}$/),
  originalCommand: z.string().min(1),
  originalArgsRedacted: z.array(z.string()),
  envKeys: z.array(z.string()),
});

const backupBundleSchema = z.strictObject({
  metadata: backupMetadataSchema,
  restorePayload: z.strictObject({
    originalServerEntry: z.record(z.string(), z.unknown()),
    protectedServerEntry: z.record(z.string(), z.unknown()),
  }),
  integrityHash: z.string().regex(/^[0-9a-f]{64}$/),
});

const receiptSchema = z.strictObject({
  backupId: z.string().min(1),
  restoredAt: z.string().min(1),
  configPath: z.string().min(1),
  serverName: z.string().min(1),
  restoredConfigHash: z.string().regex(/^[0-9a-f]{64}$/),
  restoredServerHash: z.string().regex(/^[0-9a-f]{64}$/),
  integrityHash: z.string().regex(/^[0-9a-f]{64}$/),
});

const sha256 = (input: string) => createHash("sha256").update(input).digest("hex");
const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const errorCode = (e: unknown): string => (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function expandHome(raw: string): string {
  if (raw === "~") return homedir();
  if (raw.startsWith("~/")) return join(homedir(), raw.slice(2));
  return raw;
}

/** Rejects NUL bytes, traversal segments, and non-system symlinks along the path. */
function validateTargetPath(rawPath: string, cwd: string): { resolved: string; real: string } {
  if (!rawPath || rawPath.trim().length === 0) {
    throw new ProtectError("path.invalid", "path must be a non-empty string");
  }
  if (rawPath.includes("\0") || rawPath.split(/[\\/]/).includes("..")) {
    throw new ProtectError("path.traversal", `path "${rawPath}" contains traversal or NUL byte`);
  }
  if (process.platform === "win32") {
    if (/^\\\\[.?]\\/.test(rawPath) || /^\/\/[.?]\//.test(rawPath)) throw new ProtectError("path.invalid", `Win32 device paths are not allowed: "${rawPath}"`);
    if (/^[A-Za-z]:(?![\\/])/.test(rawPath)) throw new ProtectError("path.invalid", `drive-relative path "${rawPath}" is not allowed`);
    if (rawPath.replace(/^[A-Za-z]:[\\/]/, "").includes(":")) throw new ProtectError("path.invalid", `alternate data stream path "${rawPath}" is not allowed`);
  }
  const expanded = expandHome(rawPath);
  const resolved = resolve(cwd, expanded);

  // Check every existing path component with lstatSync, allowing macOS root symlinks (/tmp, /var, /etc).
  const normalized = resolved.split(sep).filter(Boolean);
  const driveRoot = resolved.match(/^[A-Za-z]:\\/)?.[0];
  let cur = resolved.startsWith("/") ? "/" : (driveRoot ?? "");
  for (let i = driveRoot ? 1 : 0; i < normalized.length; i++) {
    cur = cur === "/" ? `/${normalized[i]}` : cur.endsWith(sep) ? `${cur}${normalized[i]}` : `${cur}${sep}${normalized[i]}`;
    let st;
    try {
      st = lstatSync(cur);
    } catch (e) {
      if (errorCode(e) === "ENOENT") break;
      throw new ProtectError("path.inaccessible", `path "${cur}" cannot be accessed (${errorCode(e)})`);
    }
    if (st.isSymbolicLink()) {
      if (i === 0 && process.platform === "darwin" && SYSTEM_SYMLINK_ROOTS.has(cur)) continue;
      throw new ProtectError("path.symlink", `refusing to traverse or modify symlink "${cur}"`);
    }
  }

  let real: string;
  try {
    real = realPathOf(resolved);
  } catch {
    throw new ProtectError("path.symlink", `path "${resolved}" contains an unresolvable or dangling symlink`);
  }
  return { resolved, real };
}

/**
 * Parses a JSON object while rejecting duplicate keys in any object and
 * prototype-pollution keys (__proto__, constructor, prototype).
 */
export function parseSafeJsonObject(raw: string, fileLabel: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new ProtectError("config.invalid-json", `malformed JSON in "${fileLabel}": ${errorMessage(e)}`);
  }
  if (!isPlainObject(parsed)) {
    throw new ProtectError("config.invalid-format", `root of "${fileLabel}" must be a JSON object`);
  }

  // Deterministic lexical pass to detect duplicate keys and unsafe property names.
  type Frame = { kind: "object"; keys: Set<string>; expectKey: boolean } | { kind: "array" };
  const stack: Frame[] = [];
  let i = 0;
  const n = raw.length;
  const skipWs = () => {
    while (i < n && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\n" || raw[i] === "\r")) i++;
  };
  const readString = (): string => {
    const start = i;
    i++; // opening quote
    while (i < n) {
      const ch = raw[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        return JSON.parse(raw.slice(start, i)) as string;
      }
      i++;
    }
    throw new ProtectError("config.invalid-json", `unterminated string in "${fileLabel}"`);
  };

  while (i < n) {
    skipWs();
    if (i >= n) break;
    const ch = raw[i];
    if (ch === "{") {
      stack.push({ kind: "object", keys: new Set(), expectKey: true });
      i++;
    } else if (ch === "}") {
      stack.pop();
      i++;
    } else if (ch === "[") {
      stack.push({ kind: "array" });
      i++;
    } else if (ch === "]") {
      stack.pop();
      i++;
    } else if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top?.kind === "object") top.expectKey = true;
      i++;
    } else if (ch === ":") {
      const top = stack[stack.length - 1];
      if (top?.kind === "object") top.expectKey = false;
      i++;
    } else if (ch === '"') {
      const top = stack[stack.length - 1];
      const str = readString();
      if (top?.kind === "object" && top.expectKey) {
        if (UNSAFE_KEYS.has(str)) {
          throw new ProtectError("config.unsafe-key", `unsafe key "${str}" is not permitted in "${fileLabel}"`);
        }
        if (top.keys.has(str)) {
          throw new ProtectError("config.duplicate-key", `duplicate JSON key "${str}" in "${fileLabel}"`);
        }
        top.keys.add(str);
      }
    } else {
      i++;
    }
  }
  return parsed;
}

function locateServerMap(doc: Record<string, unknown>, fileLabel: string): { map: Record<string, unknown>; pathLabel: string } {
  if (Object.hasOwn(doc, "mcpServers")) {
    if (!isPlainObject(doc.mcpServers)) {
      throw new ProtectError("config.invalid-format", `"mcpServers" in "${fileLabel}" must be a JSON object`);
    }
    return { map: doc.mcpServers, pathLabel: "mcpServers" };
  }
  if (Object.hasOwn(doc, "servers")) {
    if (!isPlainObject(doc.servers)) {
      throw new ProtectError("config.invalid-format", `"servers" in "${fileLabel}" must be a JSON object`);
    }
    return { map: doc.servers, pathLabel: "servers" };
  }
  if (Object.hasOwn(doc, "mcp") && isPlainObject(doc.mcp) && Object.hasOwn(doc.mcp, "servers")) {
    if (!isPlainObject(doc.mcp.servers)) {
      throw new ProtectError("config.invalid-format", `"mcp.servers" in "${fileLabel}" must be a JSON object`);
    }
    return { map: doc.mcp.servers, pathLabel: "mcp.servers" };
  }
  throw new ProtectError("config.invalid-format", `no "mcpServers" or "servers" object found in "${fileLabel}"`);
}

function selectServer(map: Record<string, unknown>, requested: string | undefined, fileLabel: string): string {
  const names = Object.keys(map);
  if (requested !== undefined) {
    if (!requested || CONTROL_CHAR_RE.test(requested) || UNSAFE_KEYS.has(requested)) {
      throw new ProtectError("server.invalid-name", `invalid server name "${requested}"`);
    }
    if (!Object.hasOwn(map, requested)) {
      throw new ProtectError("server.not-found", `server "${requested}" not found in "${fileLabel}"`);
    }
    return requested;
  }
  if (names.length === 0) {
    throw new ProtectError("config.empty", `no MCP servers found in "${fileLabel}"`);
  }
  if (names.length > 1) {
    throw new ProtectError("server.ambiguous", `multiple servers found (${names.join(", ")}); specify --server <name>`);
  }
  return names[0];
}

function assertCleanStringArray(value: unknown, field: string, serverName: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((a) => typeof a === "string")) {
    throw new ProtectError("config.invalid-server", `server "${serverName}" has invalid "${field}" (expected array of strings)`);
  }
  for (const item of value) {
    if (CONTROL_CHAR_RE.test(item)) {
      throw new ProtectError("config.unsafe-command", `server "${serverName}" contains control characters in ${field}`);
    }
  }
  return [...value];
}

function sanitizeEntryForDisplay(entry: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(entry)) {
    if (k === "env" && isPlainObject(v)) {
      out[k] = Object.fromEntries(Object.keys(v).sort().map((ek) => [ek, "<REDACTED>"]));
    } else if (k === "headers" && isPlainObject(v)) {
      out[k] = Object.fromEntries(Object.keys(v).sort().map((hk) => [hk, "<REDACTED>"]));
    } else if (k === "args" && Array.isArray(v) && v.every((a) => typeof a === "string")) {
      out[k] = redactArgs(v).redacted;
    } else if ((k === "url" || k === "serverUrl") && typeof v === "string") {
      out[k] = redactUrl(v).redacted;
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function formatServerDiff(serverName: string, beforeEntry: Record<string, unknown>, afterEntry: Record<string, unknown>): string {
  const beforeLines = JSON.stringify({ [serverName]: sanitizeEntryForDisplay(beforeEntry) }, null, 2).split("\n");
  const afterLines = JSON.stringify({ [serverName]: sanitizeEntryForDisplay(afterEntry) }, null, 2).split("\n");
  const lines: string[] = [];
  for (const l of beforeLines) lines.push(`- ${l}`);
  for (const l of afterLines) lines.push(`+ ${l}`);
  return lines.join("\n");
}

function readSafeProtectFile(filePath: string, rejectHardlinks = true): string {
  try {
    return safeReadFileNoFollow(filePath, { rejectHardlinks, allowDarwinSystemRoots: true });
  } catch (e) {
    if (e instanceof SafeFsError) {
      if (e.rule === "path.symlink") throw new ProtectError("path.symlink", e.message);
      if (e.rule === "path.hardlink" || e.rule === "path.toctou" || e.rule === "path.special") {
        throw new ProtectError("path.inaccessible", e.message);
      }
      throw new ProtectError("path.inaccessible", e.message);
    }
    throw e;
  }
}

function atomicWriteFile(targetPath: string, content: string, mode: number, hook?: (tmpFile: string) => void): void {
  try {
    safeAtomicWriteNoFollow(targetPath, content, mode, {
      rejectHardlinks: false,
      allowDarwinSystemRoots: true,
      hooks: hook ? { beforeAtomicRename: (tmpPath) => hook(tmpPath) } : undefined,
    });
  } catch (e) {
    if (e instanceof SafeFsError) {
      throw new ProtectError(e.rule === "path.symlink" ? "path.symlink" : "path.inaccessible", e.message);
    }
    throw e;
  }
}

function backupDirFor(realConfigPath: string): string {
  return join(dirname(realConfigPath), BACKUP_DIR_NAME);
}

function serverHexToken(serverName: string): string {
  return Buffer.from(serverName, "utf8").toString("hex");
}

function assertOwnerOnlyMode(path: string, kind: string): void {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) {
    throw new ProtectError("path.symlink", `refusing to use symlinked ${kind} "${path}"`);
  }
  const check = verifyOwnerOnlyPermissions(path);
  if (!check.ok) {
    throw new ProtectError("backup.insecure-permissions", `${kind} "${path}" has insecure permissions: ${check.reason}`);
  }
}

function ensureBackupDir(realConfigPath: string): string {
  const dir = backupDirFor(realConfigPath);
  if (existsSync(dir)) {
    assertOwnerOnlyMode(dir, "backup directory");
    if (!lstatSync(dir).isDirectory()) {
      throw new ProtectError("backup.corrupted", `backup path "${dir}" is not a directory`);
    }
  } else {
    mkdirSync(dir, { mode: 0o700 });
    applyOwnerOnlyPermissions(dir, 0o700, true);
  }
  const gitignorePath = join(dir, ".gitignore");
  if (!existsSync(gitignorePath)) {
    atomicWriteFile(gitignorePath, "*\n", 0o600);
  } else {
    assertOwnerOnlyMode(gitignorePath, "backup .gitignore");
  }
  return dir;
}

function computeBackupIntegrityHash(bundle: { metadata: BackupMetadata; restorePayload: BackupBundle["restorePayload"] }): string {
  return sha256(canonical(bundle));
}

function computeReceiptIntegrityHash(receipt: Omit<RestoreReceipt, "integrityHash">): string {
  return sha256(canonical(receipt));
}

function readVerifiedBackup(filePath: string, expectedConfigPath: string, expectedServerName: string): BackupBundle {
  let st;
  try {
    st = lstatSync(filePath);
  } catch (e) {
    throw new ProtectError("backup.corrupted", `backup "${filePath}" cannot be stat'd (${errorCode(e)})`);
  }
  if (st.isSymbolicLink()) {
    throw new ProtectError("path.symlink", `refusing to read symlinked backup "${filePath}"`);
  }
  if (!st.isFile()) {
    throw new ProtectError("backup.corrupted", `backup "${filePath}" is not a regular file`);
  }
  assertOwnerOnlyMode(filePath, "backup");

  let raw: string;
  try {
    raw = readSafeProtectFile(filePath, true);
  } catch (e) {
    if (e instanceof ProtectError && e.rule === "path.symlink") throw e;
    throw new ProtectError("backup.corrupted", `backup "${filePath}" cannot be read (${errorMessage(e)})`);
  }

  let obj: Record<string, unknown>;
  try {
    obj = parseSafeJsonObject(raw, filePath);
  } catch (e) {
    if (e instanceof ProtectError && e.rule === "config.invalid-json") {
      throw new ProtectError("backup.corrupted", `backup "${filePath}" contains malformed JSON`);
    }
    throw new ProtectError("backup.corrupted", `backup "${filePath}" failed structural validation: ${errorMessage(e)}`);
  }

  const parsed = backupBundleSchema.safeParse(obj);
  if (!parsed.success) {
    throw new ProtectError("backup.corrupted", `backup "${filePath}" does not match the backup schema`);
  }
  const bundle = parsed.data;

  const expectedHash = computeBackupIntegrityHash({ metadata: bundle.metadata, restorePayload: bundle.restorePayload });
  if (bundle.integrityHash !== expectedHash) {
    throw new ProtectError("backup.tampered", `backup "${filePath}" integrity hash mismatch`);
  }
  if (sha256(canonical(bundle.restorePayload.originalServerEntry)) !== bundle.metadata.originalServerHash) {
    throw new ProtectError("backup.tampered", `backup "${filePath}" original server payload hash mismatch`);
  }
  if (sha256(canonical(bundle.restorePayload.protectedServerEntry)) !== bundle.metadata.protectedServerHash) {
    throw new ProtectError("backup.tampered", `backup "${filePath}" protected server payload hash mismatch`);
  }
  if (bundle.metadata.configPath !== expectedConfigPath || bundle.metadata.serverName !== expectedServerName) {
    throw new ProtectError(
      "backup.substituted",
      `backup "${filePath}" belongs to server "${bundle.metadata.serverName}" in "${bundle.metadata.configPath}", not "${expectedServerName}" in "${expectedConfigPath}"`,
    );
  }
  return bundle;
}

function readVerifiedReceipt(filePath: string, expectedConfigPath: string, expectedServerName: string): RestoreReceipt {
  assertOwnerOnlyMode(filePath, "restore receipt");
  const raw = readSafeProtectFile(filePath, true);
  let obj: Record<string, unknown>;
  try {
    obj = parseSafeJsonObject(raw, filePath);
  } catch {
    throw new ProtectError("backup.corrupted", `restore receipt "${filePath}" contains malformed JSON`);
  }
  const parsed = receiptSchema.safeParse(obj);
  if (!parsed.success) {
    throw new ProtectError("backup.corrupted", `restore receipt "${filePath}" does not match receipt schema`);
  }
  const { integrityHash, ...body } = parsed.data;
  if (integrityHash !== computeReceiptIntegrityHash(body)) {
    throw new ProtectError("backup.tampered", `restore receipt "${filePath}" integrity hash mismatch`);
  }
  if (body.configPath !== expectedConfigPath || body.serverName !== expectedServerName) {
    throw new ProtectError("backup.substituted", `restore receipt "${filePath}" does not match "${expectedServerName}" in "${expectedConfigPath}"`);
  }
  if (basename(filePath) !== `${body.backupId}${RECEIPT_SUFFIX}`) {
    throw new ProtectError("backup.tampered", `restore receipt filename "${basename(filePath)}" does not match backupId "${body.backupId}"`);
  }
  return parsed.data;
}

function loadServerBackupState(realConfigPath: string, serverName: string): {
  backups: { filePath: string; bundle: BackupBundle }[];
  receipts: Map<string, RestoreReceipt>;
} {
  const dir = backupDirFor(realConfigPath);
  const backups: { filePath: string; bundle: BackupBundle }[] = [];
  const receipts = new Map<string, RestoreReceipt>();
  if (!existsSync(dir)) return { backups, receipts };

  assertOwnerOnlyMode(dir, "backup directory");
  if (!lstatSync(dir).isDirectory()) {
    throw new ProtectError("backup.corrupted", `backup path "${dir}" is not a directory`);
  }

  const hexToken = `--${serverHexToken(serverName)}--`;
  const entries = readdirSync(dir).sort();
  for (const name of entries) {
    const full = join(dir, name);
    if (name.endsWith(BACKUP_SUFFIX)) {
      const matchesName = name.includes(hexToken);
      if (matchesName) {
        backups.push({ filePath: full, bundle: readVerifiedBackup(full, realConfigPath, serverName) });
      } else {
        // Also inspect JSON if valid to catch renamed backups targeting this server.
        try {
          const st = lstatSync(full);
          if (st.isFile() && !st.isSymbolicLink()) {
            const raw = JSON.parse(readSafeProtectFile(full, true)) as { metadata?: { serverName?: string; configPath?: string } };
            if (raw?.metadata?.serverName === serverName && raw?.metadata?.configPath === realConfigPath) {
              backups.push({ filePath: full, bundle: readVerifiedBackup(full, realConfigPath, serverName) });
            }
          }
        } catch {
          // Ignore unrelated files whose filename does not reference this server.
        }
      }
    } else if (name.endsWith(RECEIPT_SUFFIX)) {
      const matchesName = name.includes(hexToken);
      if (matchesName) {
        const receipt = readVerifiedReceipt(full, realConfigPath, serverName);
        receipts.set(receipt.backupId, receipt);
      } else {
        try {
          const st = lstatSync(full);
          if (st.isFile() && !st.isSymbolicLink()) {
            const raw = JSON.parse(readSafeProtectFile(full, true)) as { serverName?: string; configPath?: string };
            if (raw?.serverName === serverName && raw?.configPath === realConfigPath) {
              const receipt = readVerifiedReceipt(full, realConfigPath, serverName);
              receipts.set(receipt.backupId, receipt);
            }
          }
        } catch (e) {
          if (e instanceof ProtectError) throw e;
        }
      }
    }
  }

  // Cross-check every receipt against its corresponding verified backup.
  const backupById = new Map(backups.map((b) => [b.bundle.metadata.backupId, b.bundle]));
  for (const [backupId, receipt] of receipts.entries()) {
    const matched = backupById.get(backupId);
    if (!matched) {
      throw new ProtectError("backup.tampered", `restore receipt "${backupId}" has no matching verified backup`);
    }
    if (receipt.restoredServerHash !== matched.metadata.originalServerHash) {
      throw new ProtectError("backup.tampered", `restore receipt "${backupId}" restoredServerHash does not match backup originalServerHash`);
    }
  }
  return { backups, receipts };
}

function defaultEnvAllow(command: string, envKeys: string[]): string[] {
  const bin = basename(command).replace(/\.(cmd|exe)$/i, "");
  const out = new Set<string>(["PATH"]);
  if (bin === "npx" || bin === "bunx" || bin === "uvx") out.add("HOME");
  for (const key of envKeys) out.add(key);
  return [...out];
}

function restoreSnapshot(targetPath: string, originalContent: string | null, originalMode: number): void {
  if (originalContent === null) {
    try { unlinkSync(targetPath); } catch { /* ignore if never created */ }
    return;
  }
  atomicWriteFile(targetPath, originalContent, originalMode);
}

function checkLockForServer(manifest: Manifest, serverName: string): { locked: boolean; warning?: string } {
  const lpath = lockPath(manifest);
  if (!existsSync(lpath)) return { locked: false };
  let lock;
  try {
    lock = readLock(manifest);
  } catch (e) {
    throw new ProtectError("lock.invalid", `lockfile "${lpath}" is invalid: ${errorMessage(e)}`);
  }
  if (!Object.hasOwn(lock.servers, serverName)) return { locked: false };
  const lp = launchProblem(lock, serverName, manifest.servers[serverName], manifest.dir);
  if (lp) {
    throw new ProtectError("lock.mismatch", `existing lockfile entry for "${serverName}" does not match launch: ${lp.message}`);
  }
  return { locked: true };
}

/** Places a single MCP server behind Pincullis with an integrity-verified, owner-only backup. */
export async function protect(options: ProtectOptions): Promise<ProtectResult> {
  const cwd = options.cwd ?? process.cwd();
  const { real: realConfigPath } = validateTargetPath(options.configPath, cwd);
  if (!existsSync(realConfigPath)) {
    throw new ProtectError("config.missing", `configuration file "${realConfigPath}" does not exist`);
  }
  const configStat = lstatSync(realConfigPath);
  if (!configStat.isFile()) {
    throw new ProtectError("config.invalid-format", `configuration path "${realConfigPath}" is not a regular file`);
  }
  const configMode = configStat.mode & 0o777;
  const originalConfigRaw = readSafeProtectFile(realConfigPath, false);
  const originalConfigHash = sha256(originalConfigRaw);
  const doc = parseSafeJsonObject(originalConfigRaw, realConfigPath);
  const { map: serverMap } = locateServerMap(doc, realConfigPath);
  const serverName = selectServer(serverMap, options.serverName, realConfigPath);
  const rawEntry = serverMap[serverName];

  if (!isPlainObject(rawEntry)) {
    throw new ProtectError("config.invalid-server", `server "${serverName}" must be a JSON object`);
  }
  if (rawEntry.command === undefined && (typeof rawEntry.url === "string" || typeof rawEntry.serverUrl === "string")) {
    throw new ProtectError("transport.unsupported", `server "${serverName}" uses a remote URL; Pincullis protects stdio MCP servers only`);
  }
  if (typeof rawEntry.command !== "string" || rawEntry.command.trim().length === 0) {
    throw new ProtectError("config.invalid-server", `server "${serverName}" has no valid string "command"`);
  }
  if (CONTROL_CHAR_RE.test(rawEntry.command)) {
    throw new ProtectError("config.unsafe-command", `server "${serverName}" command contains control characters`);
  }
  const command = rawEntry.command;
  const rawArgs = assertCleanStringArray(rawEntry.args, "args", serverName);

  let envKeys: string[] = [];
  if (rawEntry.env !== undefined) {
    if (!isPlainObject(rawEntry.env)) {
      throw new ProtectError("config.invalid-env", `server "${serverName}" has non-object "env"`);
    }
    envKeys = Object.keys(rawEntry.env).sort();
  }

  const warnings: string[] = [];
  const cliPath = options.cliPath ?? fileURLToPath(new URL("./cli.js", import.meta.url));
  const existingWrapper = parsePincullisWrapper(command, rawArgs);

  // Idempotent path when server is already routed through Pincullis.
  if (existingWrapper) {
    if (existingWrapper.mode === "learn") {
      throw new ProtectError("proxy.learn-mode", `server "${serverName}" uses observe-only learn mode; restore the original command before protecting`);
    }
    if (!existingWrapper.manifestArg || !existingWrapper.upstream) {
      throw new ProtectError("protect.conflict", `server "${serverName}" already uses pincullis run, but is missing -m or upstream command`);
    }
    const existingManifestValidated = validateTargetPath(existingWrapper.manifestArg, dirname(realConfigPath));
    if (options.manifestPath) {
      const requestedManifest = validateTargetPath(options.manifestPath, cwd);
      if (requestedManifest.real !== existingManifestValidated.real) {
        throw new ProtectError(
          "protect.conflict",
          `server "${serverName}" is already protected with manifest "${existingManifestValidated.real}", not "${requestedManifest.real}"`,
        );
      }
    }
    const [upCmd, ...upArgs] = existingWrapper.upstream;
    const unpinned = staticUnpinnedReason(upCmd, upArgs);
    if (unpinned) throw new ProtectError("launch.unpinned", unpinned);
    if (!existsSync(existingManifestValidated.real)) {
      throw new ProtectError("manifest.missing", `manifest "${existingManifestValidated.real}" does not exist`);
    }
    let manifest: Manifest;
    try {
      manifest = loadManifest(existingManifestValidated.real);
    } catch (e) {
      throw new ProtectError("manifest.invalid", `manifest "${existingManifestValidated.real}" is invalid: ${errorMessage(e)}`);
    }
    const matched = Object.entries(manifest.servers).find(([, cfg]) => launchHash(cfg.command, cfg.args) === launchHash(upCmd, upArgs));
    if (!matched) {
      throw new ProtectError("manifest.server-mismatch", `no server in "${manifest.file}" matches the configured upstream launch`);
    }
    const [manifestServerName, manifestServerCfg] = matched;
    // Validate existing backups if present so tampering is caught on re-protect too.
    const { backups, receipts } = loadServerBackupState(realConfigPath, serverName);
    const active = backups.filter((b) => !receipts.has(b.bundle.metadata.backupId));
    const currentServerHash = sha256(canonical(rawEntry));
    if (active.length > 0 && active.some((b) => b.bundle.metadata.protectedServerHash !== currentServerHash)) {
      throw new ProtectError("protect.conflict", `server "${serverName}" configuration differs from its active backup`);
    }

    let { locked } = checkLockForServer(manifest, manifestServerName);
    let liveVerified = false;
    if ((options.lock || options.verify) && !options.dryRun) {
      if (options.lock) {
        const single: Manifest = { ...manifest, servers: { [manifestServerName]: manifestServerCfg } };
        options.hooks?.beforeLockOrVerify?.();
        await createLock(single);
        locked = true;
      }
      if (!locked) {
        throw new ProtectError("lock.missing", `cannot verify without a lockfile; run \`pincullis lock -m ${manifest.file}\` or pass --lock`);
      }
      const single: Manifest = { ...manifest, servers: { [manifestServerName]: manifestServerCfg } };
      const problems = await verify(single);
      if (problems.length > 0) {
        throw new ProtectError(problems[0].rule, problems.map((p) => p.message.split("\n")[0]).join("; "));
      }
      liveVerified = true;
    }

    const status: ProtectStatus = locked && liveVerified ? "PROTECTED" : "PARTIAL";
    return {
      action: "protect",
      status,
      reason: liveVerified
        ? "server is already protected behind Pincullis, pinned, locked, and live verification passed"
        : locked
          ? "server is already protected behind Pincullis, pinned and locked, but live verification was not run"
          : "server is already routed behind Pincullis, but lockfile is missing",
      changed: false,
      noop: true,
      dryRun: Boolean(options.dryRun),
      configPath: realConfigPath,
      serverName,
      manifestPath: manifest.file,
      manifestCreated: false,
      manifestUpdated: false,
      backupId: active[0]?.bundle.metadata.backupId,
      backupPath: active[0]?.filePath,
      pinned: true,
      locked,
      liveVerified,
      envKeys,
      diff: "",
      warnings,
    };
  }

  // First-time protection checks.
  if (redactArgs(rawArgs).hasSecretArg) {
    throw new ProtectError(
      "config.secret-in-args",
      "refusing to copy inline credentials from launch arguments into a manifest; move secrets to environment variables",
    );
  }
  const unpinned = staticUnpinnedReason(command, rawArgs);
  if (unpinned) throw new ProtectError("launch.unpinned", unpinned);

  let manifestTarget: { resolved: string; real: string };
  if (options.manifestPath) {
    manifestTarget = validateTargetPath(options.manifestPath, cwd);
  } else if (typeof rawEntry.cwd === "string" && rawEntry.cwd.trim().length > 0) {
    const entryCwd = validateTargetPath(rawEntry.cwd, cwd);
    manifestTarget = validateTargetPath(join(entryCwd.real, "pincullis.yaml"), cwd);
  } else {
    manifestTarget = validateTargetPath(join(dirname(realConfigPath), "pincullis.yaml"), cwd);
  }
  if (!existsSync(dirname(manifestTarget.real))) {
    throw new ProtectError("manifest.missing", `manifest directory "${dirname(manifestTarget.real)}" does not exist`);
  }

  const manifestExisted = existsSync(manifestTarget.real);
  let originalManifestRaw: string | null = null;
  let originalManifestMode = 0o600;
  let manifestCreated = false;
  let manifestUpdated = false;
  let manifestContentToWrite: string | undefined;

  if (manifestExisted) {
    const mStat = lstatSync(manifestTarget.real);
    if (!mStat.isFile()) {
      throw new ProtectError("manifest.invalid", `manifest "${manifestTarget.real}" is not a regular file`);
    }
    originalManifestMode = mStat.mode & 0o777;
    originalManifestRaw = readSafeProtectFile(manifestTarget.real, false);
    let existingManifest: Manifest;
    try {
      existingManifest = loadManifest(manifestTarget.real);
    } catch (e) {
      throw new ProtectError("manifest.invalid", `manifest "${manifestTarget.real}" is invalid: ${errorMessage(e)}`);
    }
    if (Object.hasOwn(existingManifest.servers, serverName)) {
      const cfg = existingManifest.servers[serverName];
      if (launchHash(cfg.command, cfg.args) !== launchHash(command, rawArgs)) {
        throw new ProtectError(
          "manifest.conflict",
          `manifest "${existingManifest.file}" already defines server "${serverName}" with a different launch command`,
        );
      }
      checkLockForServer(existingManifest, serverName);
    } else {
      const envAllow = defaultEnvAllow(command, envKeys);
      const updated = {
        version: 1,
        default: "deny",
        servers: {
          ...existingManifest.servers,
          [serverName]: { command, args: rawArgs, env_allow: envAllow, tools: {} },
        },
      };
      manifestContentToWrite = stringify(updated);
      manifestUpdated = true;
      warnings.push(`added server "${serverName}" with empty tools map (default-deny until tool policies are configured)`);
    }
  } else {
    if (options.requireManifest) {
      throw new ProtectError("manifest.missing", `manifest "${manifestTarget.real}" does not exist`);
    }
    const envAllow = defaultEnvAllow(command, envKeys);
    manifestContentToWrite = stringify({
      version: 1,
      default: "deny",
      servers: {
        [serverName]: { command, args: rawArgs, env_allow: envAllow, tools: {} },
      },
    });
    manifestCreated = true;
    warnings.push(`created starter manifest with empty tools map (default-deny until tool policies are configured)`);
  }

  // Validate existing lockfile even when server is not yet in manifest.
  const lockFilePath = join(dirname(manifestTarget.real), "pincullis.lock.json");
  const originalLockRaw = existsSync(lockFilePath) ? readSafeProtectFile(lockFilePath, true) : null;
  const originalLockMode = existsSync(lockFilePath) ? (lstatSync(lockFilePath).mode & 0o777) : 0o600;
  if (originalLockRaw !== null && manifestExisted) {
    const existingManifest = loadManifest(manifestTarget.real);
    checkLockForServer(existingManifest, serverName);
  } else if (originalLockRaw !== null) {
    throw new ProtectError("lock.invalid", `orphaned lockfile "${lockFilePath}" exists without a manifest`);
  }

  const finalManifestPath = manifestTarget.real;
  const protectedEnv: Record<string, unknown> | undefined = process.versions.electron
    ? { ...(isPlainObject(rawEntry.env) ? rawEntry.env : {}), ELECTRON_RUN_AS_NODE: "1" }
    : (isPlainObject(rawEntry.env) ? rawEntry.env : undefined);
  const protectedEntry: Record<string, unknown> = {
    ...rawEntry,
    command: process.execPath,
    args: [cliPath, "run", "-m", finalManifestPath, "--", command, ...rawArgs],
    ...(protectedEnv ? { env: protectedEnv } : {}),
  };
  const diff = formatServerDiff(serverName, rawEntry, protectedEntry);

  const preview: ProtectResult = {
    action: "protect",
    status: "PARTIAL",
    reason: options.lock || options.verify
      ? "ready to protect behind Pincullis, lock, and verify live"
      : "ready to protect behind Pincullis (live verification not requested; status will be PARTIAL)",
    changed: false,
    noop: false,
    dryRun: Boolean(options.dryRun),
    configPath: realConfigPath,
    serverName,
    manifestPath: finalManifestPath,
    manifestCreated,
    manifestUpdated,
    pinned: true,
    locked: false,
    liveVerified: false,
    envKeys,
    diff,
    warnings,
  };

  if (options.dryRun) return preview;
  const confirmed = options.yes ? true : options.confirm ? await options.confirm(preview) : false;
  if (!confirmed) {
    throw new ProtectError("confirm.required", "confirmation required to modify MCP configuration");
  }

  let backupFilePath: string | undefined;
  let backupId: string | undefined;
  let locked = false;
  let liveVerified = false;
  let manifestWritten = false;
  let lockPotentiallyChanged = false;

  try {
    if (manifestContentToWrite !== undefined) {
      options.hooks?.beforeManifestWrite?.();
      atomicWriteFile(finalManifestPath, manifestContentToWrite, originalManifestMode);
      manifestWritten = true;
    }

    const loadedManifest = loadManifest(finalManifestPath);
    if (options.lock) {
      options.hooks?.beforeLockOrVerify?.();
      lockPotentiallyChanged = true;
      await createLock(loadedManifest);
    }

    locked = checkLockForServer(loadedManifest, serverName).locked;
    if (options.verify || options.lock) {
      if (!locked) {
        throw new ProtectError("lock.missing", `cannot run live verify without a lockfile for "${serverName}"; pass --lock first`);
      }
      if (!options.lock) options.hooks?.beforeLockOrVerify?.();
      const single: Manifest = { ...loadedManifest, servers: { [serverName]: loadedManifest.servers[serverName] } };
      const problems = await verify(single);
      if (problems.length > 0) {
        throw new ProtectError(problems[0].rule, problems.map((p) => p.message.split("\n")[0]).join("; "));
      }
      liveVerified = true;
    }

    // TOCTOU check: ensure config file has not changed since we read and diffed it.
    const reReadRaw = readSafeProtectFile(realConfigPath, false);
    if (sha256(reReadRaw) !== originalConfigHash) {
      throw new ProtectError("config.concurrent-modification", `configuration file "${realConfigPath}" changed during operation; aborting`);
    }

    const updatedDoc = parseSafeJsonObject(reReadRaw, realConfigPath);
    const { map: updatedMap } = locateServerMap(updatedDoc, realConfigPath);
    updatedMap[serverName] = protectedEntry;
    const protectedConfigRaw = JSON.stringify(updatedDoc, null, 2) + "\n";
    parseSafeJsonObject(protectedConfigRaw, realConfigPath);
    const protectedConfigHash = sha256(protectedConfigRaw);

    const backupDir = ensureBackupDir(realConfigPath);
    const createdAt = new Date().toISOString();
    const compact = createdAt.replace(/[:.]/g, "-");
    backupId = `${compact}--${serverHexToken(serverName)}--${randomBytes(4).toString("hex")}`;
    backupFilePath = join(backupDir, `${backupId}${BACKUP_SUFFIX}`);

    const metadata: BackupMetadata = {
      backupId,
      formatVersion: 1,
      pincullisVersion: PINCULLIS_VERSION,
      createdAt,
      configPath: realConfigPath,
      serverName,
      manifestPath: finalManifestPath,
      manifestCreated,
      manifestAddedServer: manifestCreated || manifestUpdated,
      originalConfigHash,
      protectedConfigHash,
      originalServerHash: sha256(canonical(rawEntry)),
      protectedServerHash: sha256(canonical(protectedEntry)),
      originalCommand: command,
      originalArgsRedacted: redactArgs(rawArgs).redacted,
      envKeys,
    };
    const restorePayload = {
      originalServerEntry: rawEntry,
      protectedServerEntry: protectedEntry,
    };
    const bundle: BackupBundle = {
      metadata,
      restorePayload,
      integrityHash: computeBackupIntegrityHash({ metadata, restorePayload }),
    };

    options.hooks?.beforeBackupWrite?.();
    atomicWriteFile(backupFilePath, JSON.stringify(bundle, null, 2) + "\n", 0o600);
    // Immediately re-read and verify backup integrity before touching the config file.
    readVerifiedBackup(backupFilePath, realConfigPath, serverName);

    atomicWriteFile(realConfigPath, protectedConfigRaw, configMode, options.hooks?.beforeConfigRename);
  } catch (err) {
    if (backupFilePath && existsSync(backupFilePath)) {
      try { unlinkSync(backupFilePath); } catch { /* ignore cleanup failure */ }
    }
    if (manifestWritten) {
      try { restoreSnapshot(finalManifestPath, originalManifestRaw, originalManifestMode); } catch { /* ignore */ }
    }
    if (lockPotentiallyChanged) {
      try { restoreSnapshot(lockFilePath, originalLockRaw, originalLockMode); } catch { /* ignore */ }
    }
    throw err;
  }

  const status: ProtectStatus = locked && liveVerified ? "PROTECTED" : "PARTIAL";
  const reason = status === "PROTECTED"
    ? "server is behind Pincullis, pinned, locked, and live verification passed"
    : locked
      ? "server is behind Pincullis, pinned and locked, but live verification was not run"
      : "server is behind Pincullis and pinned, but lockfile is missing";

  return {
    action: "protect",
    status,
    reason,
    changed: true,
    noop: false,
    dryRun: false,
    configPath: realConfigPath,
    serverName,
    manifestPath: finalManifestPath,
    manifestCreated,
    manifestUpdated,
    backupId,
    backupPath: backupFilePath,
    pinned: true,
    locked,
    liveVerified,
    envKeys,
    diff,
    warnings,
  };
}

/** Restores an unprotected MCP server configuration from its verified backup without clobbering newer edits. */
export async function unprotect(options: UnprotectOptions): Promise<UnprotectResult> {
  const cwd = options.cwd ?? process.cwd();
  const { real: realConfigPath } = validateTargetPath(options.configPath, cwd);
  if (!existsSync(realConfigPath)) {
    throw new ProtectError("config.missing", `configuration file "${realConfigPath}" does not exist`);
  }
  const configStat = lstatSync(realConfigPath);
  if (!configStat.isFile()) {
    throw new ProtectError("config.invalid-format", `configuration path "${realConfigPath}" is not a regular file`);
  }
  const configMode = configStat.mode & 0o777;
  const currentConfigRaw = readSafeProtectFile(realConfigPath, false);
  const currentConfigHash = sha256(currentConfigRaw);
  const doc = parseSafeJsonObject(currentConfigRaw, realConfigPath);
  const { map: serverMap } = locateServerMap(doc, realConfigPath);
  const serverName = selectServer(serverMap, options.serverName, realConfigPath);
  const currentEntry = serverMap[serverName];
  if (!isPlainObject(currentEntry)) {
    throw new ProtectError("config.invalid-server", `server "${serverName}" must be a JSON object`);
  }
  const currentServerHash = sha256(canonical(currentEntry));
  const currentCmd = typeof currentEntry.command === "string" ? currentEntry.command : "";
  const currentArgs = Array.isArray(currentEntry.args) && currentEntry.args.every((a) => typeof a === "string") ? currentEntry.args : [];
  const isWrapped = Boolean(parsePincullisWrapper(currentCmd, currentArgs));

  const { backups, receipts } = loadServerBackupState(realConfigPath, serverName);
  const active = backups.filter((b) => !receipts.has(b.bundle.metadata.backupId));
  const restored = backups.filter((b) => receipts.has(b.bundle.metadata.backupId));

  // Idempotent no-op when already restored cleanly.
  if (!isWrapped && active.length === 0 && restored.length > 0) {
    const latest = restored[restored.length - 1];
    return {
      action: "unprotect",
      status: "UNPROTECTED",
      reason: `server "${serverName}" is already unprotected (backup ${latest.bundle.metadata.backupId} was previously restored)`,
      changed: false,
      noop: true,
      dryRun: Boolean(options.dryRun),
      configPath: realConfigPath,
      serverName,
      backupId: latest.bundle.metadata.backupId,
      preservedArtifacts: [latest.filePath, latest.bundle.metadata.manifestPath],
      diff: "",
    };
  }

  // Crash recovery: config already equals originalServerEntry, only receipt write was interrupted.
  if (!isWrapped && active.length === 1 && currentServerHash === active[0].bundle.metadata.originalServerHash) {
    const target = active[0];
    const receiptPath = join(backupDirFor(realConfigPath), `${target.bundle.metadata.backupId}${RECEIPT_SUFFIX}`);
    if (!options.dryRun) {
      const body: Omit<RestoreReceipt, "integrityHash"> = {
        backupId: target.bundle.metadata.backupId,
        restoredAt: new Date().toISOString(),
        configPath: realConfigPath,
        serverName,
        restoredConfigHash: currentConfigHash,
        restoredServerHash: currentServerHash,
      };
      const receipt: RestoreReceipt = { ...body, integrityHash: computeReceiptIntegrityHash(body) };
      options.hooks?.beforeReceiptWrite?.();
      atomicWriteFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", 0o600);
    }
    return {
      action: "unprotect",
      status: "UNPROTECTED",
      reason: `server "${serverName}" already matches original backup; finalized restoration receipt`,
      changed: false,
      noop: true,
      dryRun: Boolean(options.dryRun),
      configPath: realConfigPath,
      serverName,
      backupId: target.bundle.metadata.backupId,
      receiptPath,
      preservedArtifacts: [target.filePath, target.bundle.metadata.manifestPath],
      diff: "",
    };
  }

  if (active.length === 0) {
    if (isWrapped) {
      throw new ProtectError(
        "backup.missing",
        `no verified backup found for Pincullis-managed server "${serverName}"; refusing blind restoration`,
      );
    }
    throw new ProtectError("unprotect.not-managed", `server "${serverName}" is not managed by Pincullis and has no active backup`);
  }

  let selected: { filePath: string; bundle: BackupBundle };
  if (options.backupId) {
    const found = active.find((b) => b.bundle.metadata.backupId === options.backupId);
    if (!found) {
      throw new ProtectError("backup.missing", `no active verified backup with id "${options.backupId}" for server "${serverName}"`);
    }
    selected = found;
  } else if (active.length > 1) {
    const matching = active.filter((b) => b.bundle.metadata.protectedServerHash === currentServerHash);
    if (matching.length !== 1) {
      throw new ProtectError(
        "backup.ambiguous",
        `multiple active backups found for "${serverName}"; pass --backup-id <id>`,
      );
    }
    selected = matching[0];
  } else {
    selected = active[0];
  }

  if (currentServerHash !== selected.bundle.metadata.protectedServerHash) {
    throw new ProtectError(
      "config.concurrent-modification",
      `server "${serverName}" was modified after protection; refusing to overwrite newer changes`,
    );
  }

  const originalEntry = selected.bundle.restorePayload.originalServerEntry;
  const diff = formatServerDiff(serverName, currentEntry, originalEntry);
  const manifestDir = dirname(selected.bundle.metadata.manifestPath);
  const preservedArtifacts = [
    selected.filePath,
    selected.bundle.metadata.manifestPath,
    join(manifestDir, "pincullis.lock.json"),
    join(manifestDir, "pincullis.audit.jsonl"),
  ].filter((p) => existsSync(p));

  const preview: UnprotectResult = {
    action: "unprotect",
    status: "UNPROTECTED",
    reason: `ready to restore server "${serverName}" from verified backup ${selected.bundle.metadata.backupId}`,
    changed: false,
    noop: false,
    dryRun: Boolean(options.dryRun),
    configPath: realConfigPath,
    serverName,
    backupId: selected.bundle.metadata.backupId,
    preservedArtifacts,
    diff,
  };

  if (options.dryRun) return preview;
  const confirmed = options.yes ? true : options.confirm ? await options.confirm(preview) : false;
  if (!confirmed) {
    throw new ProtectError("confirm.required", "confirmation required to restore MCP configuration");
  }

  // TOCTOU check before writing restored config.
  const reReadRaw = readSafeProtectFile(realConfigPath, false);
  if (sha256(reReadRaw) !== currentConfigHash) {
    throw new ProtectError("config.concurrent-modification", `configuration file "${realConfigPath}" changed during operation; aborting`);
  }

  const updatedDoc = parseSafeJsonObject(reReadRaw, realConfigPath);
  const { map: updatedMap } = locateServerMap(updatedDoc, realConfigPath);
  updatedMap[serverName] = originalEntry;
  const restoredConfigRaw = JSON.stringify(updatedDoc, null, 2) + "\n";
  parseSafeJsonObject(restoredConfigRaw, realConfigPath);
  const restoredConfigHash = sha256(restoredConfigRaw);

  atomicWriteFile(realConfigPath, restoredConfigRaw, configMode, options.hooks?.beforeRestoreRename);

  const receiptPath = join(backupDirFor(realConfigPath), `${selected.bundle.metadata.backupId}${RECEIPT_SUFFIX}`);
  const receiptBody: Omit<RestoreReceipt, "integrityHash"> = {
    backupId: selected.bundle.metadata.backupId,
    restoredAt: new Date().toISOString(),
    configPath: realConfigPath,
    serverName,
    restoredConfigHash,
    restoredServerHash: sha256(canonical(originalEntry)),
  };
  const receipt: RestoreReceipt = { ...receiptBody, integrityHash: computeReceiptIntegrityHash(receiptBody) };
  options.hooks?.beforeReceiptWrite?.();
  atomicWriteFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", 0o600);

  return {
    action: "unprotect",
    status: "UNPROTECTED",
    reason: `restored server "${serverName}" from verified backup ${selected.bundle.metadata.backupId}`,
    changed: true,
    noop: false,
    dryRun: false,
    configPath: realConfigPath,
    serverName,
    backupId: selected.bundle.metadata.backupId,
    receiptPath,
    preservedArtifacts,
    diff,
  };
}

export function formatProtectResult(res: ProtectResult | UnprotectResult): string {
  const lines: string[] = [];
  lines.push(`[${res.status}] ${res.action} ${res.serverName} (${res.configPath})`);
  lines.push(`  reason: ${res.reason}`);
  lines.push(`  changed: ${res.changed} (noop=${res.noop}, dryRun=${res.dryRun})`);
  if (res.action === "protect") {
    lines.push(`  checks: pinned=${res.pinned} locked=${res.locked} liveVerified=${res.liveVerified}`);
    lines.push(`  manifest: ${res.manifestPath} (created=${res.manifestCreated}, updated=${res.manifestUpdated})`);
    if (res.backupId) lines.push(`  backup: ${res.backupId}`);
    if (res.envKeys.length > 0) lines.push(`  env keys: ${res.envKeys.join(", ")}`);
    for (const w of res.warnings) lines.push(`  warning: ${w}`);
  } else {
    if (res.backupId) lines.push(`  backup: ${res.backupId}`);
    if (res.receiptPath) lines.push(`  receipt: ${res.receiptPath}`);
    if (res.preservedArtifacts.length > 0) lines.push(`  preserved: ${res.preservedArtifacts.join(", ")}`);
  }
  if (res.diff) lines.push("", "Diff (secret values redacted):", res.diff);
  return lines.join("\n");
}
