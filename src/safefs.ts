import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import { applyOwnerOnlyPermissions } from "./platform.js";
import {
  WinFsError,
  parseWindowsPathSecurity,
  win32SafeAtomicWriteNoFollowSync,
  win32SafeReadFileNoFollowSync,
} from "./windows-fs.js";

export {
  WinFsError,
  classifyReparseTag,
  evaluateWindowsHandleMetadata,
  normalizeWindowsPathForCompare,
  parseWindowsPathSecurity,
  REPARSE_TAGS,
  win32InspectPathHandleSync,
  win32SafeAtomicWriteNoFollowSync,
  win32SafeReadFileNoFollowSync,
  WindowsHandleSession,
} from "./windows-fs.js";

const SYSTEM_SYMLINK_ROOTS = new Set(["/tmp", "/var", "/etc"]);
const HAS_NOFOLLOW = typeof constants.O_NOFOLLOW === "number" && constants.O_NOFOLLOW !== 0;
const HAS_DIRECTORY = typeof constants.O_DIRECTORY === "number" && constants.O_DIRECTORY !== 0;
const O_NOFOLLOW = HAS_NOFOLLOW ? constants.O_NOFOLLOW : 0;
const O_DIRECTORY = HAS_DIRECTORY ? constants.O_DIRECTORY : 0;
const O_RDONLY = constants.O_RDONLY;
const O_WRONLY = constants.O_WRONLY;
const O_CREAT = constants.O_CREAT;
const O_EXCL = constants.O_EXCL;
const O_APPEND = constants.O_APPEND;

export class SafeFsError extends Error {
  constructor(
    public readonly rule: string,
    message: string,
    public readonly code?: string,
  ) {
    super(message);
    this.name = "SafeFsError";
  }
}

export interface SafeFsHooks {
  /** Invoked after ancestor/lstat check and immediately before open(). */
  afterLstatBeforeOpen?: (filePath: string) => void;
  /** Invoked after open() and before descriptor identity verification. */
  afterOpenBeforeVerify?: (filePath: string, fd: number) => void;
  /** Invoked after temp file fsync/fchmod and immediately before rename(). */
  beforeAtomicRename?: (tmpPath: string, targetPath: string) => void;
}

export interface SafeReadOptions {
  rejectHardlinks?: boolean;
  allowDarwinSystemRoots?: boolean;
  maxBytes?: number;
  hooks?: SafeFsHooks;
  /** On Windows, use the native Win32 handle-based backend (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`). */
  windowsHandleBackend?: "auto" | "required";
}

export interface SafeWriteOptions {
  rejectHardlinks?: boolean;
  allowDarwinSystemRoots?: boolean;
  hooks?: SafeFsHooks;
  /** On Windows, use the native Win32 handle-based backend (`CreateFileW` + `MoveFileExW`). */
  windowsHandleBackend?: "auto" | "required";
}

export interface InodeId {
  dev: bigint | number;
  ino: bigint | number;
}

export interface AncestorPin {
  path: string;
  dev: bigint | number;
  ino: bigint | number;
  fd?: number;
}

export interface PinnedPath {
  originalPath: string;
  resolvedPath: string;
  ancestors: AncestorPin[];
  existed: boolean;
  targetKind?: "file" | "dir";
  targetInode?: InodeId;
  targetNlink?: number;
  parentPath: string;
  parentFd?: number;
  parentInode: InodeId;
  protectedInodes: Set<string>;
}

const errCode = (e: unknown): string => (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
const sameInode = (a: InodeId, b: InodeId): boolean => a.dev === b.dev && a.ino === b.ino;
// Also compare size/mtime/ctime so recycled inodes on Linux ext4 (unlink + creat) are caught.
const sameFileSnapshot = (a: Stats, b: Stats): boolean =>
  sameInode(a, b) && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
const inodeKey = (st: Stats | InodeId): string => `${String(st.dev)}:${String(st.ino)}`;

function closeQuiet(fd: number | undefined): void {
  if (fd === undefined) return;
  try {
    closeSync(fd);
  } catch {
    // ignore close error during cleanup
  }
}

/** True when the platform enforces O_NOFOLLOW at the kernel open() boundary. */
export function hasKernelNoFollow(): boolean {
  return HAS_NOFOLLOW && HAS_DIRECTORY;
}

function isAllowedSystemRoot(cur: string, index: number, allowDarwinSystemRoots: boolean): boolean {
  return allowDarwinSystemRoots && index === 0 && process.platform === "darwin" && SYSTEM_SYMLINK_ROOTS.has(cur);
}

function lstatOrUndefined(p: string): Stats | undefined {
  try {
    return lstatSync(p);
  } catch (e) {
    const code = errCode(e);
    if (code === "ENOENT" || code === "ENOTDIR") return undefined;
    throw new SafeFsError("path.inaccessible", `path "${p}" cannot be accessed (${code})`, code);
  }
}

/**
 * Walks every existing path component from root using lstatSync and opens the
 * deepest existing directory with O_RDONLY | O_DIRECTORY | O_NOFOLLOW where supported.
 */
export function verifyAncestorsNoSymlink(
  rawPath: string,
  options: { allowDarwinSystemRoots?: boolean; stopAtMissing?: boolean } = {},
): { parentPath: string; parentStat: Stats; parentFd?: number; ancestors: AncestorPin[] } {
  const allowSys = options.allowDarwinSystemRoots ?? true;
  if (process.platform === "win32") {
    const rawCheck = parseWindowsPathSecurity(rawPath, { rejectDotDot: false, allowUnc: true });
    if (!rawCheck.ok) {
      if (rawCheck.rule !== "path.non-absolute") {
        throw new SafeFsError(rawCheck.rule, rawCheck.reason);
      }
    }
  }
  const resolved = resolve(rawPath);
  if (process.platform === "win32") {
    const resolvedCheck = parseWindowsPathSecurity(resolved, { rejectDotDot: true, allowUnc: true });
    if (!resolvedCheck.ok) {
      throw new SafeFsError(resolvedCheck.rule, resolvedCheck.reason);
    }
  }
  const segs = resolved.split(sep).filter(Boolean);
  const isRootAbs = resolved.startsWith("/");
  const rootPath = isRootAbs ? "/" : (resolved.match(/^[A-Za-z]:\\/)?.[0] ?? sep);
  const ancestors: AncestorPin[] = [];

  let cur = rootPath;
  let lastDirPath = rootPath;
  let lastDirStat: Stats | undefined;

  const rootStat = lstatOrUndefined(rootPath);
  if (!rootStat) {
    throw new SafeFsError("path.inaccessible", `root "${rootPath}" cannot be accessed`, "ENOENT");
  }
  ancestors.push({ path: rootPath, dev: rootStat.dev, ino: rootStat.ino });
  lastDirStat = rootStat;

  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (i === 0 && !isRootAbs && /^[A-Za-z]:$/.test(seg)) continue;
    cur = cur === rootPath ? `${rootPath}${seg}` : `${cur}${sep}${seg}`;
    const st = lstatOrUndefined(cur);
    if (!st) {
      if (options.stopAtMissing) break;
      throw new SafeFsError("path.inaccessible", `path "${cur}" does not exist`, "ENOENT");
    }
    if (st.isSymbolicLink()) {
      if (isAllowedSystemRoot(cur, i, allowSys)) {
        // Resolve system symlink root (e.g. /tmp -> /private/tmp on macOS) and continue.
        const target = cur === "/tmp" ? "/private/tmp" : cur === "/var" ? "/private/var" : cur === "/etc" ? "/private/etc" : cur;
        const targetStat = lstatOrUndefined(target);
        if (!targetStat || targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
          throw new SafeFsError("path.symlink", `system symlink "${cur}" does not resolve to a directory`);
        }
        cur = target;
        lastDirPath = target;
        lastDirStat = targetStat;
        ancestors.push({ path: target, dev: targetStat.dev, ino: targetStat.ino });
        continue;
      }
      throw new SafeFsError("path.symlink", `refusing to traverse or access symlink "${cur}"`);
    }
    if (i < segs.length - 1 && !st.isDirectory()) {
      throw new SafeFsError("path.inaccessible", `path component "${cur}" is not a directory`, "ENOTDIR");
    }
    if (st.isDirectory()) {
      lastDirPath = cur;
      lastDirStat = st;
      ancestors.push({ path: cur, dev: st.dev, ino: st.ino });
    }
  }

  // Windows has neither O_DIRECTORY nor O_NOFOLLOW; return verified lstat ancestors
  // rather than opening a non-O_NOFOLLOW directory handle whose fstat dev/ino
  // diverges from lstat under Electron's Windows runtime.
  if (process.platform === "win32" && !hasKernelNoFollow()) {
    return { parentPath: lastDirPath, parentStat: lastDirStat, ancestors };
  }

  // Open the deepest verified directory descriptor with O_NOFOLLOW | O_DIRECTORY where supported.
  let parentFd: number | undefined;
  try {
    parentFd = openSync(lastDirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    const fdStat = fstatSync(parentFd);
    if (!fdStat.isDirectory()) {
      throw new SafeFsError("path.toctou", `directory "${lastDirPath}" changed to non-directory during open`);
    }
    if (!sameInode(fdStat, lastDirStat)) {
      throw new SafeFsError("path.toctou", `directory "${lastDirPath}" changed inode between lstat and open`);
    }
    lastDirStat = fdStat;
    ancestors[ancestors.length - 1] = {
      path: lastDirPath,
      dev: fdStat.dev,
      ino: fdStat.ino,
      fd: parentFd,
    };
  } catch (e) {
    closeQuiet(parentFd);
    if (e instanceof SafeFsError) throw e;
    const code = errCode(e);
    if (code === "ELOOP") {
      throw new SafeFsError("path.symlink", `directory "${lastDirPath}" is a symlink`, code);
    }
    // On platforms without O_DIRECTORY/O_NOFOLLOW directory open support (e.g. win32), keep lstat info.
    if (process.platform === "win32" && (code === "EISDIR" || code === "EACCES" || code === "EINVAL" || code === "EPERM")) {
      return { parentPath: lastDirPath, parentStat: lastDirStat, ancestors };
    }
    throw new SafeFsError("path.inaccessible", `directory "${lastDirPath}" cannot be opened safely (${code})`, code);
  }

  return { parentPath: lastDirPath, parentStat: lastDirStat, parentFd, ancestors };
}

/**
 * Reads a regular file safely without following symlinks on any component or
 * the target itself, and verifies inode stability between lstat() and fstat(fd).
 */
export function safeReadFileBufferNoFollow(filePath: string, options: SafeReadOptions = {}): { buffer: Buffer; stat: Stats; realPath: string } {
  const useWinHandle =
    process.platform === "win32" &&
    (options.windowsHandleBackend === "required" || process.env.PINCULLIS_WINDOWS_HANDLE_FS === "1");
  if (useWinHandle) {
    try {
      const res = win32SafeReadFileNoFollowSync(resolve(filePath), {
        rejectHardlinks: options.rejectHardlinks,
        maxBytes: options.maxBytes,
        hooks: options.hooks,
      });
      const st = lstatSync(res.canonicalPath);
      return { buffer: res.buffer, stat: st, realPath: res.canonicalPath };
    } catch (e) {
      if (e instanceof WinFsError) throw new SafeFsError(e.rule, e.message, e.code);
      throw e;
    }
  }
  const resolved = resolve(filePath);
  const parentResolved = dirname(resolved);
  const verifiedParent = verifyAncestorsNoSymlink(parentResolved, {
    allowDarwinSystemRoots: options.allowDarwinSystemRoots ?? true,
  });
  let fd: number | undefined;
  try {
    const safeFilePath = join(verifiedParent.parentPath, basename(resolved));
    const preStat = lstatOrUndefined(safeFilePath);
    if (!preStat) {
      throw new SafeFsError("path.inaccessible", `file "${safeFilePath}" does not exist`, "ENOENT");
    }
    if (preStat.isSymbolicLink()) {
      throw new SafeFsError("path.symlink", `refusing to read symlink "${safeFilePath}"`);
    }
    if (!preStat.isFile()) {
      throw new SafeFsError("path.special", `refusing to read non-regular file "${safeFilePath}"`);
    }
    if (options.rejectHardlinks && preStat.nlink > 1) {
      throw new SafeFsError("path.hardlink", `refusing to read hard-linked file "${safeFilePath}" (nlink=${preStat.nlink})`);
    }

    options.hooks?.afterLstatBeforeOpen?.(safeFilePath);

    try {
      fd = openSync(safeFilePath, O_RDONLY | O_NOFOLLOW);
    } catch (e) {
      const code = errCode(e);
      if (code === "ELOOP") {
        throw new SafeFsError("path.symlink", `file "${safeFilePath}" was replaced with a symlink`, code);
      }
      throw new SafeFsError("path.inaccessible", `file "${safeFilePath}" cannot be opened (${code})`, code);
    }

    options.hooks?.afterOpenBeforeVerify?.(safeFilePath, fd);

    const fdStat = fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new SafeFsError("path.special", `opened descriptor for "${safeFilePath}" is not a regular file`);
    }
    if (options.rejectHardlinks && fdStat.nlink > 1) {
      throw new SafeFsError("path.hardlink", `opened descriptor for "${safeFilePath}" is hard-linked (nlink=${fdStat.nlink})`);
    }
    if (!sameFileSnapshot(preStat, fdStat)) {
      throw new SafeFsError("path.toctou", `file "${safeFilePath}" changed identity or metadata between lstat and open`);
    }

    // Re-verify parent directory inode and directory entry still point to the same fd.
    const postParentStat = lstatOrUndefined(verifiedParent.parentPath);
    if (!postParentStat || postParentStat.isSymbolicLink() || !sameInode(postParentStat, verifiedParent.parentStat)) {
      throw new SafeFsError("path.toctou", `parent directory "${verifiedParent.parentPath}" was replaced during open`);
    }
    const postEntryStat = lstatOrUndefined(safeFilePath);
    if (!postEntryStat || postEntryStat.isSymbolicLink() || !sameFileSnapshot(postEntryStat, fdStat)) {
      throw new SafeFsError("path.toctou", `file "${safeFilePath}" was replaced during open`);
    }

    if (options.maxBytes !== undefined && fdStat.size > options.maxBytes) {
      throw new SafeFsError("path.too-large", `file "${safeFilePath}" exceeds max size ${options.maxBytes} bytes`);
    }

    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(64 * 1024);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (options.maxBytes !== undefined && total > options.maxBytes) {
        throw new SafeFsError("path.too-large", `file "${safeFilePath}" exceeds max size ${options.maxBytes} bytes`);
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { buffer: Buffer.concat(chunks), stat: fdStat, realPath: safeFilePath };
  } finally {
    closeQuiet(fd);
    closeQuiet(verifiedParent.parentFd);
  }
}

export function safeReadFileNoFollow(filePath: string, options: SafeReadOptions = {}): string {
  return safeReadFileBufferNoFollow(filePath, options).buffer.toString("utf8");
}

/**
 * Atomically writes a file using O_NOFOLLOW checks on parent and target,
 * O_CREAT | O_EXCL | O_NOFOLLOW for the temp file, fchmod + fsync on the temp fd,
 * parent inode re-verification before rename(), and parent directory fsync.
 */
export function safeAtomicWriteNoFollow(
  targetPath: string,
  content: string | Buffer,
  mode: number,
  options: SafeWriteOptions = {},
): string {
  const useWinHandle =
    process.platform === "win32" &&
    (options.windowsHandleBackend === "required" || process.env.PINCULLIS_WINDOWS_HANDLE_FS === "1");
  if (useWinHandle) {
    try {
      return win32SafeAtomicWriteNoFollowSync(resolve(targetPath), content, mode, {
        rejectHardlinks: options.rejectHardlinks,
        hooks: options.hooks,
      });
    } catch (e) {
      if (e instanceof WinFsError) throw new SafeFsError(e.rule, e.message, e.code);
      throw e;
    }
  }
  const resolved = resolve(targetPath);
  const verifiedParent = verifyAncestorsNoSymlink(dirname(resolved), {
    allowDarwinSystemRoots: options.allowDarwinSystemRoots ?? true,
  });
  const safeTarget = join(verifiedParent.parentPath, basename(resolved));
  const tmpPath = join(verifiedParent.parentPath, `.${basename(resolved)}.pincullis-tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
  let tmpFd: number | undefined;
  let tmpCreated = false;
  try {
    const existing = lstatOrUndefined(safeTarget);
    if (existing) {
      if (existing.isSymbolicLink()) {
        throw new SafeFsError("path.symlink", `refusing to overwrite symlink "${safeTarget}"`);
      }
      if (!existing.isFile()) {
        throw new SafeFsError("path.special", `refusing to overwrite non-regular file "${safeTarget}"`);
      }
      if (options.rejectHardlinks && existing.nlink > 1) {
        throw new SafeFsError("path.hardlink", `refusing to overwrite hard-linked file "${safeTarget}" (nlink=${existing.nlink})`);
      }
    }

    if (lstatOrUndefined(tmpPath)) throw new SafeFsError("path.symlink", `temp path "${tmpPath}" unexpectedly exists`);
    tmpFd = openSync(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    tmpCreated = true;
    const data = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    let offset = 0;
    while (offset < data.length) {
      offset += writeSync(tmpFd, data, offset, data.length - offset);
    }
    fsyncSync(tmpFd);
    if (process.platform !== "win32") {
      try {
        fchmodSync(tmpFd, mode);
      } catch {
        chmodSync(tmpPath, mode);
      }
    }
    closeSync(tmpFd);
    tmpFd = undefined;
    if (process.platform === "win32" && (mode & 0o077) === 0) {
      try {
        applyOwnerOnlyPermissions(tmpPath, mode, false);
      } catch (e) {
        throw new SafeFsError("path.insecure-permissions", e instanceof Error ? e.message : String(e));
      }
    }

    options.hooks?.beforeAtomicRename?.(tmpPath, safeTarget);

    // Re-verify parent directory and target before atomic rename.
    const postParent = lstatOrUndefined(verifiedParent.parentPath);
    if (!postParent || postParent.isSymbolicLink() || !sameInode(postParent, verifiedParent.parentStat)) {
      throw new SafeFsError("path.toctou", `parent directory "${verifiedParent.parentPath}" changed before atomic rename`);
    }
    const postTarget = lstatOrUndefined(safeTarget);
    if (postTarget) {
      if (postTarget.isSymbolicLink()) {
        throw new SafeFsError("path.symlink", `target "${safeTarget}" became a symlink before atomic rename`);
      }
      if (!postTarget.isFile()) {
        throw new SafeFsError("path.special", `target "${safeTarget}" became a non-regular file before atomic rename`);
      }
      if (options.rejectHardlinks && postTarget.nlink > 1) {
        throw new SafeFsError("path.hardlink", `target "${safeTarget}" became hard-linked before atomic rename`);
      }
      if (existing && !sameFileSnapshot(existing, postTarget)) {
        throw new SafeFsError("path.toctou", `target "${safeTarget}" changed identity or metadata before atomic rename`);
      }
    }

    renameSync(tmpPath, safeTarget);
    tmpCreated = false;
    if (verifiedParent.parentFd !== undefined && process.platform !== "win32") {
      try {
        fsyncSync(verifiedParent.parentFd);
      } catch {
        // best effort on filesystems that disallow directory fsync
      }
    }
    return safeTarget;
  } catch (e) {
    closeQuiet(tmpFd);
    if (tmpCreated) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
    }
    throw e;
  } finally {
    closeQuiet(verifiedParent.parentFd);
  }
}

/**
 * Appends one line to the audit log using O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW,
 * rejecting symlinks, special files, and hard links.
 */
export function safeAppendAuditNoFollow(auditPath: string, line: string): void {
  const resolved = resolve(auditPath);
  const verifiedParent = verifyAncestorsNoSymlink(dirname(resolved), { allowDarwinSystemRoots: true });
  const safePath = join(verifiedParent.parentPath, basename(resolved));
  let fd: number | undefined;
  let createdNew = false;
  try {
    const preStat = lstatOrUndefined(safePath);
    if (preStat) {
      if (preStat.isSymbolicLink()) {
        throw new SafeFsError("audit.symlink", `refusing to append to symlinked audit log "${safePath}"`);
      }
      if (!preStat.isFile()) {
        throw new SafeFsError("audit.special", `refusing to append to non-regular audit log "${safePath}"`);
      }
      if (preStat.nlink > 1) {
        throw new SafeFsError("audit.hardlink", `refusing to append to hard-linked audit log "${safePath}" (nlink=${preStat.nlink})`);
      }
    }
    fd = openSync(safePath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600);
    createdNew = !preStat;
    const fdStat = fstatSync(fd);
    const postStat = lstatOrUndefined(safePath);
    if (!postStat || postStat.isSymbolicLink() || !sameInode(postStat, fdStat)) {
      throw new SafeFsError("audit.toctou", `audit log "${safePath}" was replaced during open`);
    }
    if (!fdStat.isFile()) {
      throw new SafeFsError("audit.special", `audit log descriptor for "${safePath}" is not a regular file`);
    }
    if (fdStat.nlink > 1) {
      throw new SafeFsError("audit.hardlink", `audit log "${safePath}" is hard-linked (nlink=${fdStat.nlink})`);
    }
    if (preStat && !sameInode(preStat, fdStat)) {
      throw new SafeFsError("audit.toctou", `audit log "${safePath}" changed inode between lstat and open`);
    }
    const data = Buffer.from(line, "utf8");
    let offset = 0;
    while (offset < data.length) {
      offset += writeSync(fd, data, offset, data.length - offset);
    }
    if (createdNew && process.platform === "win32") {
      closeQuiet(fd);
      fd = undefined;
      try {
        applyOwnerOnlyPermissions(safePath, 0o600, false);
      } catch (e) {
        throw new SafeFsError("path.insecure-permissions", e instanceof Error ? e.message : String(e));
      }
    }
  } catch (e) {
    if (e instanceof SafeFsError) throw e;
    const code = errCode(e);
    if (code === "ELOOP") {
      throw new SafeFsError("audit.symlink", `audit log "${safePath}" is a symlink`, code);
    }
    throw e;
  } finally {
    closeQuiet(fd);
    closeQuiet(verifiedParent.parentFd);
  }
}

/** Collects (dev, ino) keys for all existing protected files so hardlink aliases are blocked. */
export function collectProtectedInodes(protectedPaths: string[]): Set<string> {
  const out = new Set<string>();
  for (const p of protectedPaths) {
    const st = lstatOrUndefined(p);
    if (st && st.isFile()) {
      out.add(inodeKey(st));
    }
  }
  return out;
}

/**
 * Pins the ancestor directory descriptors and target inode metadata for a checked
 * tool-call path argument right before forwarding to the upstream MCP server (T1).
 */
export function pinPathForCall(
  checkedPath: string,
  protectedPaths: string[] = [],
): PinnedPath {
  const resolved = resolve(checkedPath);
  const parentVerified = verifyAncestorsNoSymlink(dirname(resolved), {
    allowDarwinSystemRoots: true,
    stopAtMissing: true,
  });
  const targetStat = lstatOrUndefined(resolved);
  const protectedInodes = collectProtectedInodes(protectedPaths);

  if (targetStat) {
    if (targetStat.isSymbolicLink()) {
      closeQuiet(parentVerified.parentFd);
      throw new SafeFsError("path.symlink", `path "${resolved}" is a symlink at pin time`);
    }
    if (!targetStat.isFile() && !targetStat.isDirectory()) {
      closeQuiet(parentVerified.parentFd);
      throw new SafeFsError("path.special", `path "${resolved}" is a special file`);
    }
    if (targetStat.isFile() && targetStat.nlink > 1) {
      closeQuiet(parentVerified.parentFd);
      throw new SafeFsError("path.hardlink", `path "${resolved}" is a hard link (nlink=${targetStat.nlink})`);
    }
    if (targetStat.isFile() && protectedInodes.has(inodeKey(targetStat))) {
      closeQuiet(parentVerified.parentFd);
      throw new SafeFsError("path.protected", `path "${resolved}" shares inode with a protected file`);
    }
  }

  return {
    originalPath: checkedPath,
    resolvedPath: resolved,
    ancestors: parentVerified.ancestors.map((a) => ({ path: a.path, dev: a.dev, ino: a.ino })),
    existed: Boolean(targetStat),
    targetKind: targetStat ? (targetStat.isDirectory() ? "dir" : "file") : undefined,
    targetInode: targetStat ? { dev: targetStat.dev, ino: targetStat.ino } : undefined,
    targetNlink: targetStat?.nlink,
    parentPath: parentVerified.parentPath,
    parentFd: parentVerified.parentFd,
    parentInode: { dev: parentVerified.parentStat.dev, ino: parentVerified.parentStat.ino },
    protectedInodes,
  };
}

export function releasePinnedPath(pin: PinnedPath): void {
  closeQuiet(pin.parentFd);
  pin.parentFd = undefined;
}

/**
 * Verifies after an upstream tool call completes (T4) that no ancestor directory
 * was replaced, the target did not become a symlink/hardlink/special file, and
 * (for regular file operations) no protected-file inode or unauthorized target appeared.
 *
 * Allows legitimate atomic writes, edits, moves, and deletes of regular files
 * inside the same verified parent directory.
 */
export function verifyPinnedPathAfterCall(
  pin: PinnedPath,
  recheckPathFn?: (resolvedPath: string) => boolean,
): { ok: true } | { ok: false; rule: string; reason: string } {
  try {
    // 1. Verify every pinned ancestor directory still has the exact same (dev, ino) and is not a symlink.
    for (const anc of pin.ancestors) {
      const st = lstatOrUndefined(anc.path);
      if (!st) {
        // Legitimate delete_directory / move_file on the target itself is handled below;
        // ancestors of the parent must remain intact.
        return { ok: false, rule: "path.toctou", reason: `ancestor directory "${anc.path}" disappeared during call` };
      }
      if (st.isSymbolicLink()) {
        return { ok: false, rule: "path.toctou", reason: `ancestor directory "${anc.path}" was replaced with a symlink during call` };
      }
      if (!st.isDirectory() || !sameInode(st, anc)) {
        return { ok: false, rule: "path.toctou", reason: `ancestor directory "${anc.path}" changed identity during call` };
      }
    }

    // 2. Verify pinned parent fd still matches path on disk.
    if (pin.parentFd !== undefined) {
      const fdStat = fstatSync(pin.parentFd);
      const pathStat = lstatOrUndefined(pin.parentPath);
      if (!pathStat || pathStat.isSymbolicLink() || !sameInode(fdStat, pathStat)) {
        return { ok: false, rule: "path.toctou", reason: `parent directory "${pin.parentPath}" was replaced during call` };
      }
    }

    // 3. Verify target state.
    const postTarget = lstatOrUndefined(pin.resolvedPath);
    if (!postTarget) {
      // File or directory was deleted or moved away; acceptable as long as ancestors stayed identical.
      return { ok: true };
    }
    if (postTarget.isSymbolicLink()) {
      return { ok: false, rule: "path.toctou", reason: `path "${pin.resolvedPath}" was replaced with a symlink during call` };
    }
    if (!postTarget.isFile() && !postTarget.isDirectory()) {
      return { ok: false, rule: "path.toctou", reason: `path "${pin.resolvedPath}" became a special file during call` };
    }
    if (postTarget.isFile() && postTarget.nlink > 1) {
      return { ok: false, rule: "path.toctou", reason: `path "${pin.resolvedPath}" became a hard link (nlink=${postTarget.nlink}) during call` };
    }
    if (postTarget.isFile() && pin.protectedInodes.has(inodeKey(postTarget))) {
      return { ok: false, rule: "path.toctou", reason: `path "${pin.resolvedPath}" became a hard link to a protected file during call` };
    }
    if (pin.existed && pin.targetKind === "dir" && !postTarget.isDirectory()) {
      return { ok: false, rule: "path.toctou", reason: `directory "${pin.resolvedPath}" changed type during call` };
    }
    if (pin.existed && pin.targetKind === "file" && !postTarget.isFile()) {
      return { ok: false, rule: "path.toctou", reason: `file "${pin.resolvedPath}" changed type during call` };
    }
    if (recheckPathFn && !recheckPathFn(pin.resolvedPath)) {
      return { ok: false, rule: "path.toctou", reason: `path "${pin.resolvedPath}" no longer satisfies policy after call` };
    }
    return { ok: true };
  } catch (e) {
    return {
      ok: false,
      rule: "path.toctou",
      reason: `post-call path verification failed for "${pin.resolvedPath}": ${e instanceof Error ? e.message : String(e)}`,
    };
  } finally {
    releasePinnedPath(pin);
  }
}
