import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import {
  applyOwnerOnlyPermissions,
  parseWindowsSddlAllowSids,
  removeTempDirSync,
  windowsSddlPrincipalAllowed,
  winSystemEnv,
} from "./platform.js";

/**
 * Genuine Windows handle-based filesystem security helpers (LIM-06).
 *
 * Node.js does not expose POSIX O_NOFOLLOW or O_DIRECTORY on Windows. This module
 * provides:
 *   1. Pure cross-platform Windows path & reparse-point metadata validators
 *      (unit-testable on macOS, Linux, and Windows).
 *   2. Static, zero-interpolation PowerShell P/Invoke Win32 handle operations
 *      (`CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFileType`,
 *      `GetFileInformationByHandle`, `GetFileInformationByHandleEx(FileAttributeTagInfo)`,
 *      `GetFinalPathNameByHandleW`, `FlushFileBuffers`, `MoveFileExW`).
 *
 * All request payloads pass strictly via stdin/env JSON — paths are NEVER interpolated
 * into PowerShell source code.
 */

export const FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
export const FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
export const FILE_TYPE_DISK = 1;

export const REPARSE_TAGS = {
  IO_REPARSE_TAG_MOUNT_POINT: 0xa0000003,
  IO_REPARSE_TAG_SYMLINK: 0xa000000c,
  IO_REPARSE_TAG_APPEXECLINK: 0x8000001b,
  IO_REPARSE_TAG_DEDUP: 0x80000013,
  IO_REPARSE_TAG_WIM: 0x80000008,
} as const;

export type ReparseTagKind = "symlink" | "junction" | "appexeclink" | "unknown";

export function classifyReparseTag(tag: number | undefined): ReparseTagKind {
  const unsigned = ((tag ?? 0) >>> 0);
  if (unsigned === REPARSE_TAGS.IO_REPARSE_TAG_SYMLINK) return "symlink";
  if (unsigned === REPARSE_TAGS.IO_REPARSE_TAG_MOUNT_POINT) return "junction";
  if (unsigned === REPARSE_TAGS.IO_REPARSE_TAG_APPEXECLINK) return "appexeclink";
  return "unknown";
}

export class WinFsError extends Error {
  constructor(
    public readonly rule: string,
    message: string,
    public readonly code?: string,
  ) {
    super(message);
    this.name = "WinFsError";
  }
}

export interface WindowsPathParseResult {
  ok: true;
  kind: "drive" | "unc";
  root: string;
  normalized: string;
  segments: string[];
  hasShortName83: boolean;
  warnings: string[];
}

export interface WindowsPathParseFailure {
  ok: false;
  rule: string;
  reason: string;
}

const RESERVED_DOS_NAMES = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

const SHORT_83_SEGMENT_RE = /~[0-9]+(?:\.|$)/;

/**
 * Normalizes a Windows path for case-insensitive canonical comparison.
 * Strips extended-length prefixes (`\\?\`, `\\?\UNC\`) returned by GetFinalPathNameByHandleW.
 */
export function normalizeWindowsPathForCompare(p: string): string {
  let out = p.trim();
  if (/^\\\\\?\\UNC\\/i.test(out)) {
    out = `\\\\${out.slice(8)}`;
  } else if (/^\\\\\?\\/.test(out)) {
    out = out.slice(4);
  }
  out = out.replace(/\//g, "\\");
  // Collapse duplicate separators except leading UNC \\
  if (out.startsWith("\\\\")) {
    out = `\\\\${out.slice(2).replace(/\\+/g, "\\")}`;
  } else {
    out = out.replace(/\\+/g, "\\");
  }
  // Remove trailing backslashes unless drive root (C:\)
  if (/^[A-Za-z]:\\$/.test(out)) return out.toLowerCase();
  out = out.replace(/\\+$/, "");
  if (/^[A-Za-z]:$/.test(out)) out += "\\";
  return out.toLowerCase();
}

/**
 * Validates a Windows path against traversal, ADS, reserved DOS device names,
 * trailing dot/space ambiguity, Win32 device namespaces, drive-relative paths,
 * and malformed UNC roots. Pure and unit-testable on every OS.
 */
export function parseWindowsPathSecurity(
  rawPath: string,
  options: { rejectDotDot?: boolean; allowUnc?: boolean } = {},
): WindowsPathParseResult | WindowsPathParseFailure {
  const rejectDotDot = options.rejectDotDot ?? true;
  const allowUnc = options.allowUnc ?? true;

  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { ok: false, rule: "path.invalid", reason: "empty Windows path" };
  }
  if (/[\x00-\x1f]/.test(rawPath)) {
    return { ok: false, rule: "path.invalid", reason: "Windows path contains NUL or control characters" };
  }
  // Reject Win32 device namespaces (\\.\, \\?\, \??\)
  if (/^\\\\[.?][\\/]/.test(rawPath) || /^\\\?\?[\\/]/.test(rawPath)) {
    return { ok: false, rule: "path.device-namespace", reason: `Win32 device namespace path "${rawPath}" is forbidden` };
  }
  // Reject drive-relative paths (e.g. C:foo)
  if (/^[A-Za-z]:(?![\\/])/.test(rawPath)) {
    return { ok: false, rule: "path.drive-relative", reason: `drive-relative path "${rawPath}" is ambiguous and forbidden` };
  }

  const slashNorm = rawPath.replace(/\//g, "\\");
  let kind: "drive" | "unc";
  let root: string;
  let rest: string;

  if (/^[A-Za-z]:\\/.test(slashNorm)) {
    kind = "drive";
    root = slashNorm.slice(0, 3);
    rest = slashNorm.slice(3);
  } else if (slashNorm.startsWith("\\\\")) {
    if (!allowUnc) {
      return { ok: false, rule: "path.unc-disallowed", reason: `UNC path "${rawPath}" is disallowed by policy` };
    }
    const parts = slashNorm.slice(2).split("\\").filter(Boolean);
    if (parts.length < 2 || !parts[0] || !parts[1]) {
      return { ok: false, rule: "path.unc-invalid", reason: `malformed UNC path "${rawPath}" (expected \\\\server\\share\\...)` };
    }
    kind = "unc";
    root = `\\\\${parts[0]}\\${parts[1]}`;
    rest = parts.slice(2).join("\\");
  } else {
    return { ok: false, rule: "path.non-absolute", reason: `expected absolute Windows drive or UNC path, got "${rawPath}"` };
  }

  const rawSegments = rest.length > 0 ? rest.split("\\") : [];
  const segments: string[] = [];
  let hasShortName83 = false;
  const warnings: string[] = [];

  for (const seg of rawSegments) {
    if (seg === "") continue;
    if (seg === "..") {
      if (rejectDotDot) {
        return { ok: false, rule: "path.traversal", reason: `unresolved ".." traversal segment in "${rawPath}"` };
      }
      if (segments.length === 0) {
        return { ok: false, rule: "path.traversal", reason: `traversal escapes root in "${rawPath}"` };
      }
      segments.pop();
      continue;
    }
    if (seg === ".") continue;
    // Reject Alternate Data Streams (any colon inside a path segment after drive prefix)
    if (seg.includes(":")) {
      return { ok: false, rule: "path.ads", reason: `NTFS Alternate Data Stream syntax forbidden in segment "${seg}"` };
    }
    // Reject trailing dots or spaces (Win32 strips them silently, enabling alias bypass)
    if (/[. ]$/.test(seg)) {
      return { ok: false, rule: "path.trailing-dot-space", reason: `trailing dot or space in Windows segment "${seg}" is ambiguous` };
    }
    // Reject reserved DOS device names (with or without extension)
    const stem = seg.split(".")[0].toUpperCase();
    if (RESERVED_DOS_NAMES.has(stem)) {
      return { ok: false, rule: "path.dos-device", reason: `reserved Windows DOS device name "${seg}" is forbidden` };
    }
    if (SHORT_83_SEGMENT_RE.test(seg)) {
      hasShortName83 = true;
    }
    segments.push(seg);
  }

  if (hasShortName83) {
    warnings.push("Path contains an 8.3 short filename alias; canonical final path must be verified via GetFinalPathNameByHandleW.");
  }

  const normalized = kind === "drive"
    ? `${root}${segments.join("\\")}`
    : (segments.length > 0 ? `${root}\\${segments.join("\\")}` : root);

  return { ok: true, kind, root, normalized, segments, hasShortName83, warnings };
}

export interface WindowsFileIdentity {
  volumeSerialNumber: number;
  fileIndexHigh: number;
  fileIndexLow: number;
}

export interface WindowsHandleMetadata {
  path: string;
  finalPath: string;
  fileType: number;
  fileAttributes: number;
  reparseTag?: number;
  nNumberOfLinks: number;
  sizeBytes?: number;
  identity: WindowsFileIdentity;
  sddl?: string;
}

export interface WindowsHandleValidationOptions {
  expectedKind?: "file" | "dir";
  rejectHardlinks?: boolean;
  expectedFinalPath?: string;
  previousIdentity?: WindowsFileIdentity;
  maxBytes?: number;
  ownerSid?: string;
  allowShortNameAlias?: boolean;
}

export function sameWindowsFileIdentity(a: WindowsFileIdentity, b: WindowsFileIdentity): boolean {
  return (
    a.volumeSerialNumber === b.volumeSerialNumber &&
    a.fileIndexHigh === b.fileIndexHigh &&
    a.fileIndexLow === b.fileIndexLow
  );
}

/**
 * Fail-closed validator for metadata retrieved directly from an open Win32 handle.
 * Pure and unit-testable on every OS.
 */
export function evaluateWindowsHandleMetadata(
  meta: WindowsHandleMetadata,
  options: WindowsHandleValidationOptions = {},
): { ok: true; canonicalPath: string } | { ok: false; rule: string; reason: string } {
  if (meta.fileType !== FILE_TYPE_DISK) {
    return {
      ok: false,
      rule: "path.special",
      reason: `Windows handle for "${meta.path}" is not a disk file (fileType=${meta.fileType})`,
    };
  }

  if ((meta.fileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
    const kind = classifyReparseTag(meta.reparseTag);
    const hexTag = `0x${((meta.reparseTag ?? 0) >>> 0).toString(16)}`;
    if (kind === "symlink" || kind === "junction") {
      return {
        ok: false,
        rule: "path.symlink",
        reason: `refusing to traverse or access Windows ${kind} reparse point "${meta.path}" (tag=${hexTag})`,
      };
    }
    return {
      ok: false,
      rule: "path.reparse",
      reason: `refusing to traverse or access Windows ${kind} reparse point "${meta.path}" (tag=${hexTag})`,
    };
  }

  const isDir = (meta.fileAttributes & FILE_ATTRIBUTE_DIRECTORY) !== 0;
  if (options.expectedKind === "file" && isDir) {
    return { ok: false, rule: "path.special", reason: `expected regular file, got directory "${meta.path}"` };
  }
  if (options.expectedKind === "dir" && !isDir) {
    return { ok: false, rule: "path.special", reason: `expected directory, got non-directory "${meta.path}"` };
  }

  if (!isDir && options.rejectHardlinks && meta.nNumberOfLinks > 1) {
    return {
      ok: false,
      rule: "path.hardlink",
      reason: `refusing hard-linked Windows file "${meta.path}" (nNumberOfLinks=${meta.nNumberOfLinks})`,
    };
  }

  if (options.maxBytes !== undefined && !isDir && meta.sizeBytes !== undefined && meta.sizeBytes > options.maxBytes) {
    return {
      ok: false,
      rule: "path.too-large",
      reason: `Windows file "${meta.path}" exceeds max size ${options.maxBytes} bytes`,
    };
  }

  const canonicalPath = normalizeWindowsPathForCompare(meta.finalPath);
  if (options.expectedFinalPath !== undefined) {
    const expectedNorm = normalizeWindowsPathForCompare(options.expectedFinalPath);
    if (canonicalPath !== expectedNorm) {
      return {
        ok: false,
        rule: "path.toctou",
        reason: `Windows final handle path "${meta.finalPath}" does not match expected canonical path "${options.expectedFinalPath}"`,
      };
    }
  } else if (!options.allowShortNameAlias) {
    const parsedReq = parseWindowsPathSecurity(meta.path, { rejectDotDot: false, allowUnc: true });
    if (parsedReq.ok && !parsedReq.hasShortName83) {
      const reqNorm = normalizeWindowsPathForCompare(parsedReq.normalized);
      if (canonicalPath !== reqNorm) {
        return {
          ok: false,
          rule: "path.toctou",
          reason: `Windows handle resolved to unexpected canonical path "${meta.finalPath}" for "${meta.path}"`,
        };
      }
    }
  }

  if (options.previousIdentity && !sameWindowsFileIdentity(meta.identity, options.previousIdentity)) {
    return {
      ok: false,
      rule: "path.toctou",
      reason: `Windows file identity changed for "${meta.path}" (possible replacement between check and use)`,
    };
  }

  if (options.ownerSid && meta.sddl !== undefined) {
    const parsedSddl = parseWindowsSddlAllowSids(meta.sddl);
    if (!parsedSddl.ok) {
      return {
        ok: false,
        rule: "path.insecure-permissions",
        reason: `Windows ACL check failed for "${meta.path}": ${parsedSddl.reason ?? "invalid SDDL"}`,
      };
    }
    const bad = parsedSddl.allowSids.filter((s) => !windowsSddlPrincipalAllowed(options.ownerSid!, s));
    if (bad.length > 0) {
      return {
        ok: false,
        rule: "path.insecure-permissions",
        reason: `Windows ACL grants access to non-owner principal(s): ${bad.join(", ")}`,
      };
    }
  }

  return { ok: true, canonicalPath };
}

/**
 * Static, zero-interpolation C# P/Invoke PowerShell helper.
 * Reads JSON request strictly from `$env:PINCULLIS_WINFS_REQ` (one-shot) or stdin (session mode).
 * NEVER embeds untrusted path strings into PowerShell source code.
 */
export const WIN32_HANDLE_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -TypeDefinition @'",
  "using System;",
  "using System.ComponentModel;",
  "using System.IO;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "using Microsoft.Win32.SafeHandles;",
  "public static class PincullisWinFs {",
  "  public const uint GENERIC_READ = 0x80000000;",
  "  public const uint GENERIC_WRITE = 0x40000000;",
  "  public const uint FILE_SHARE_READ = 0x00000001;",
  "  public const uint FILE_SHARE_WRITE = 0x00000002;",
  "  public const uint FILE_SHARE_DELETE = 0x00000004;",
  "  public const uint CREATE_NEW = 1;",
  "  public const uint OPEN_EXISTING = 3;",
  "  public const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;",
  "  public const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;",
  "  public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;",
  "  public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;",
  "  public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;",
  "  public const uint MOVEFILE_REPLACE_EXISTING = 0x00000001;",
  "  public const uint MOVEFILE_WRITE_THROUGH = 0x00000008;",
  "  public const int FileAttributeTagInfo = 9;",
  "  [StructLayout(LayoutKind.Sequential)] public struct FILETIME { public uint Low; public uint High; }",
  "  [StructLayout(LayoutKind.Sequential)] public struct BY_HANDLE_FILE_INFORMATION {",
  "    public uint FileAttributes;",
  "    public FILETIME CreationTime;",
  "    public FILETIME LastAccessTime;",
  "    public FILETIME LastWriteTime;",
  "    public uint VolumeSerialNumber;",
  "    public uint FileSizeHigh;",
  "    public uint FileSizeLow;",
  "    public uint NumberOfLinks;",
  "    public uint FileIndexHigh;",
  "    public uint FileIndexLow;",
  "  }",
  "  [StructLayout(LayoutKind.Sequential)] public struct FILE_ATTRIBUTE_TAG_INFO {",
  "    public uint FileAttributes;",
  "    public uint ReparseTag;",
  "  }",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)]",
  "  public static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] public static extern uint GetFileType(SafeFileHandle hFile);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] public static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] public static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int FileInformationClass, out FILE_ATTRIBUTE_TAG_INFO lpFileInformation, uint dwBufferSize);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] public static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] public static extern bool FlushFileBuffers(SafeFileHandle hFile);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);",
  "  public static string GetFinalPath(SafeFileHandle h) {",
  "    var sb = new StringBuilder(1024);",
  "    uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);",
  "    if (n == 0) throw new Win32Exception(Marshal.GetLastWin32Error());",
  "    if (n >= sb.Capacity) { sb = new StringBuilder((int)n + 16); n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0); if (n == 0) throw new Win32Exception(Marshal.GetLastWin32Error()); }",
  "    return sb.ToString();",
  "  }",
  "  public static BY_HANDLE_FILE_INFORMATION GetInfo(SafeFileHandle h) {",
  "    BY_HANDLE_FILE_INFORMATION info;",
  "    if (!GetFileInformationByHandle(h, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());",
  "    return info;",
  "  }",
  "  public static uint GetReparseTag(SafeFileHandle h) {",
  "    FILE_ATTRIBUTE_TAG_INFO tag;",
  "    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, out tag, (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO)))) return 0;",
  "    return tag.ReparseTag;",
  "  }",
  "}",
  "'@",
  "function Invoke-WinFsOp($req) {",
  "  $op = [string]$req.op",
  "  $path = [string]$req.path",
  "  function Get-HandleMeta($p, $shareMode, $access, $withSddl) {",
  "    $flags = [PincullisWinFs]::FILE_FLAG_OPEN_REPARSE_POINT -bor [PincullisWinFs]::FILE_FLAG_BACKUP_SEMANTICS",
  "    $h = [PincullisWinFs]::CreateFileW($p, $access, $shareMode, [IntPtr]::Zero, [PincullisWinFs]::OPEN_EXISTING, $flags, [IntPtr]::Zero)",
  "    if ($h.IsInvalid) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); return @{ ok = $false; win32Error = $err; path = $p } }",
  "    try {",
  "      $ft = [PincullisWinFs]::GetFileType($h)",
  "      $info = [PincullisWinFs]::GetInfo($h)",
  "      $tag = if (($info.FileAttributes -band [PincullisWinFs]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) { [PincullisWinFs]::GetReparseTag($h) } else { 0 }",
  "      $fp = [PincullisWinFs]::GetFinalPath($h)",
  "      $sz = ([uint64]$info.FileSizeHigh -shl 32) -bor [uint64]$info.FileSizeLow",
  "      $sddl = $null",
  "      if ($withSddl) { try { $sddl = (Get-Acl -LiteralPath $p).Sddl } catch { $sddl = '' } }",
  "      return @{ ok = $true; path = $p; finalPath = $fp; fileType = [int]$ft; fileAttributes = [uint32]$info.FileAttributes; reparseTag = [uint32]$tag; nNumberOfLinks = [uint32]$info.NumberOfLinks; sizeBytes = [double]$sz; identity = @{ volumeSerialNumber = [uint32]$info.VolumeSerialNumber; fileIndexHigh = [uint32]$info.FileIndexHigh; fileIndexLow = [uint32]$info.FileIndexLow }; sddl = $sddl }",
  "    } finally { $h.Dispose() }",
  "  }",
  "  if ($op -eq 'inspect') {",
  "    $share = [PincullisWinFs]::FILE_SHARE_READ -bor [PincullisWinFs]::FILE_SHARE_WRITE -bor [PincullisWinFs]::FILE_SHARE_DELETE",
  "    return Get-HandleMeta $path $share 0 ([bool]$req.includeSddl)",
  "  }",
  "  if ($op -eq 'inspectChain') {",
  "    $share = [PincullisWinFs]::FILE_SHARE_READ -bor [PincullisWinFs]::FILE_SHARE_WRITE -bor [PincullisWinFs]::FILE_SHARE_DELETE",
  "    $arr = @($req.paths)",
  "    $results = New-Object System.Collections.ArrayList",
  "    for ($i = 0; $i -lt $arr.Count; $i++) {",
  "      $pItem = [string]$arr[$i]",
  "      $isLast = ($i -eq ($arr.Count - 1))",
  "      $res = Get-HandleMeta $pItem $share 0 ($isLast -and [bool]$req.includeSddlOnLast)",
  "      $null = $results.Add($res)",
  "      if (-not $res.ok) { return @{ ok = $false; failedPath = $pItem; win32Error = $res.win32Error; results = $results } }",
  "    }",
  "    return @{ ok = $true; results = $results }",
  "  }",
  "  if ($op -eq 'read') {",
  "    $flags = [PincullisWinFs]::FILE_FLAG_OPEN_REPARSE_POINT",
  "    $h = [PincullisWinFs]::CreateFileW($path, [PincullisWinFs]::GENERIC_READ, [PincullisWinFs]::FILE_SHARE_READ, [IntPtr]::Zero, [PincullisWinFs]::OPEN_EXISTING, $flags, [IntPtr]::Zero)",
  "    if ($h.IsInvalid) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); return @{ ok = $false; win32Error = $err; path = $path } }",
  "    try {",
  "      $ft = [PincullisWinFs]::GetFileType($h)",
  "      $info = [PincullisWinFs]::GetInfo($h)",
  "      $tag = if (($info.FileAttributes -band [PincullisWinFs]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) { [PincullisWinFs]::GetReparseTag($h) } else { 0 }",
  "      $fp = [PincullisWinFs]::GetFinalPath($h)",
  "      $sz = ([uint64]$info.FileSizeHigh -shl 32) -bor [uint64]$info.FileSizeLow",
  "      $meta = @{ ok = $true; path = $path; finalPath = $fp; fileType = [int]$ft; fileAttributes = [uint32]$info.FileAttributes; reparseTag = [uint32]$tag; nNumberOfLinks = [uint32]$info.NumberOfLinks; sizeBytes = [double]$sz; identity = @{ volumeSerialNumber = [uint32]$info.VolumeSerialNumber; fileIndexHigh = [uint32]$info.FileIndexHigh; fileIndexLow = [uint32]$info.FileIndexLow } }",
  "      if (($info.FileAttributes -band [PincullisWinFs]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or ($info.FileAttributes -band [PincullisWinFs]::FILE_ATTRIBUTE_DIRECTORY) -ne 0 -or $ft -ne 1) {",
  "        return @{ ok = $true; meta = $meta; contentB64 = $null }",
  "      }",
  "      if ($req.maxBytes -and $sz -gt [uint64]$req.maxBytes) {",
  "        return @{ ok = $true; meta = $meta; contentB64 = $null; tooLarge = $true }",
  "      }",
  "      $fs = New-Object System.IO.FileStream($h, [System.IO.FileAccess]::Read, 4096, $false)",
  "      $ms = New-Object System.IO.MemoryStream",
  "      $buf = New-Object byte[] 65536",
  "      while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n) }",
  "      $postInfo = [PincullisWinFs]::GetInfo($h)",
  "      $postFp = [PincullisWinFs]::GetFinalPath($h)",
  "      $postMeta = @{ ok = $true; path = $path; finalPath = $postFp; fileType = [int][PincullisWinFs]::GetFileType($h); fileAttributes = [uint32]$postInfo.FileAttributes; reparseTag = 0; nNumberOfLinks = [uint32]$postInfo.NumberOfLinks; sizeBytes = [double](([uint64]$postInfo.FileSizeHigh -shl 32) -bor [uint64]$postInfo.FileSizeLow); identity = @{ volumeSerialNumber = [uint32]$postInfo.VolumeSerialNumber; fileIndexHigh = [uint32]$postInfo.FileIndexHigh; fileIndexLow = [uint32]$postInfo.FileIndexLow } }",
  "      return @{ ok = $true; meta = $meta; postMeta = $postMeta; contentB64 = [Convert]::ToBase64String($ms.ToArray()) }",
  "    } finally { $h.Dispose() }",
  "  }",
  "  if ($op -eq 'writeTemp') {",
  "    $tmpPath = [string]$req.tmpPath",
  "    $bytes = [Convert]::FromBase64String([string]$req.contentB64)",
  "    $flags = [PincullisWinFs]::FILE_ATTRIBUTE_NORMAL -bor [PincullisWinFs]::FILE_FLAG_OPEN_REPARSE_POINT",
  "    $h = [PincullisWinFs]::CreateFileW($tmpPath, [PincullisWinFs]::GENERIC_WRITE, 0, [IntPtr]::Zero, [PincullisWinFs]::CREATE_NEW, $flags, [IntPtr]::Zero)",
  "    if ($h.IsInvalid) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); return @{ ok = $false; win32Error = $err; path = $tmpPath } }",
  "    try {",
  "      $fs = New-Object System.IO.FileStream($h, [System.IO.FileAccess]::Write, 4096, $false)",
  "      $fs.Write($bytes, 0, $bytes.Length)",
  "      $fs.Flush()",
  "      $null = [PincullisWinFs]::FlushFileBuffers($h)",
  "      $info = [PincullisWinFs]::GetInfo($h)",
  "      $fp = [PincullisWinFs]::GetFinalPath($h)",
  "      return @{ ok = $true; meta = @{ path = $tmpPath; finalPath = $fp; fileType = [int][PincullisWinFs]::GetFileType($h); fileAttributes = [uint32]$info.FileAttributes; reparseTag = 0; nNumberOfLinks = [uint32]$info.NumberOfLinks; sizeBytes = [double]$bytes.Length; identity = @{ volumeSerialNumber = [uint32]$info.VolumeSerialNumber; fileIndexHigh = [uint32]$info.FileIndexHigh; fileIndexLow = [uint32]$info.FileIndexLow } } }",
  "    } finally { $h.Dispose() }",
  "  }",
  "  if ($op -eq 'moveReplace') {",
  "    $src = [string]$req.tmpPath",
  "    $dst = [string]$req.targetPath",
  "    $ok = [PincullisWinFs]::MoveFileExW($src, $dst, ([PincullisWinFs]::MOVEFILE_REPLACE_EXISTING -bor [PincullisWinFs]::MOVEFILE_WRITE_THROUGH))",
  "    if (-not $ok) { $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); return @{ ok = $false; win32Error = $err } }",
  "    return @{ ok = $true }",
  "  }",
  "  if ($op -eq 'delete') {",
  "    try { if (Test-Path -LiteralPath $path) { [System.IO.File]::Delete($path) } } catch {}",
  "    return @{ ok = $true }",
  "  }",
  "  throw \"unknown op: $op\"",
  "}",
  "if ($env:PINCULLIS_WINFS_REQ) {",
  "  $req = $env:PINCULLIS_WINFS_REQ | ConvertFrom-Json",
  "  (Invoke-WinFsOp $req | ConvertTo-Json -Depth 6 -Compress)",
  "  exit 0",
  "}",
  "while ($null -ne ($line = [Console]::In.ReadLine())) {",
  "  if (-not $line.Trim()) { continue }",
  "  try {",
  "    $req = $line | ConvertFrom-Json",
  "    [Console]::Out.WriteLine((Invoke-WinFsOp $req | ConvertTo-Json -Depth 6 -Compress))",
  "  } catch {",
  "    [Console]::Out.WriteLine((@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress))",
  "  }",
  "  [Console]::Out.Flush()",
  "}",
].join("\n");

let cachedWinFsScriptPath: string | undefined;
let cachedWinFsScriptDir: string | undefined;

function ensureWinFsScriptPath(): string {
  if (cachedWinFsScriptPath && existsSync(cachedWinFsScriptPath)) {
    return cachedWinFsScriptPath;
  }
  const dir = mkdtempSync(join(tmpdir(), "pc-winfs-"));
  applyOwnerOnlyPermissions(dir, 0o700, true);
  const scriptPath = join(dir, "winfs-helper.ps1");
  writeFileSync(scriptPath, WIN32_HANDLE_PS_SCRIPT + "\n", { encoding: "utf8" });
  applyOwnerOnlyPermissions(scriptPath, 0o600, false);
  cachedWinFsScriptDir = dir;
  cachedWinFsScriptPath = scriptPath;
  process.once("exit", () => {
    try {
      if (cachedWinFsScriptDir && existsSync(cachedWinFsScriptDir)) {
        removeTempDirSync(cachedWinFsScriptDir);
      }
    } catch {
      // best-effort cleanup on exit
    }
  });
  return scriptPath;
}

function winPowerShellExe(): string {
  const root = process.env.SystemRoot || process.env.windir || "C:\\Windows";
  return join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

function runOneShotWinFs(req: Record<string, unknown>, timeoutMs = 45_000): Record<string, unknown> {
  if (process.platform !== "win32") {
    throw new WinFsError("winfs.unsupported", "Win32 handle filesystem backend is only available on Windows");
  }
  const scriptPath = ensureWinFsScriptPath();
  const r = spawnSync(
    winPowerShellExe(),
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-InputFormat", "None", "-OutputFormat", "Text", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
    {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: timeoutMs,
      windowsHide: true,
      killSignal: "SIGKILL",
      maxBuffer: 32 * 1024 * 1024,
      env: { ...winSystemEnv(), PINCULLIS_WINFS_REQ: JSON.stringify(req) },
    },
  );
  if (r.error || r.status !== 0) {
    throw new WinFsError(
      "winfs.backend-error",
      `Win32 handle operation failed: ${r.error?.message ?? (r.stderr || r.stdout || `exit ${r.status}`).trim().slice(0, 400)}`,
    );
  }
  const line = (r.stdout ?? "").trim().split(/\r?\n/).pop();
  if (!line) throw new WinFsError("winfs.backend-error", "Win32 handle helper returned empty output");
  return JSON.parse(line) as Record<string, unknown>;
}

/**
 * Persistent PowerShell session compiling PincullisWinFs once for repeated handle ops.
 * Uses an owner-only `-File` helper script to avoid Windows' 32,767-char command-line ceiling
 * and repeated `Add-Type` / `csc.exe` compilation overhead.
 */
export class WindowsHandleSession {
  private proc: ChildProcessWithoutNullStreams | undefined;
  private buffer = "";
  private stderrBuf = "";
  private readonly waiters: Array<{
    resolve: (v: Record<string, unknown>) => void;
    reject: (e: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];

  private ensureStarted(): ChildProcessWithoutNullStreams {
    if (process.platform !== "win32") {
      throw new WinFsError("winfs.unsupported", "WindowsHandleSession is only available on Windows");
    }
    if (this.proc && !this.proc.killed) return this.proc;
    const scriptPath = ensureWinFsScriptPath();
    this.stderrBuf = "";
    this.buffer = "";
    const proc = spawn(
      winPowerShellExe(),
      ["-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
      { stdio: ["pipe", "pipe", "pipe"], windowsHide: true, env: winSystemEnv() },
    );
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (chunk: string) => {
      this.stderrBuf = (this.stderrBuf + chunk).slice(-2048);
    });
    proc.stdout.on("data", (chunk: string) => {
      this.buffer += chunk;
      let nl: number;
      while ((nl = this.buffer.indexOf("\n")) >= 0) {
        const line = this.buffer.slice(0, nl).trim();
        this.buffer = this.buffer.slice(nl + 1);
        if (!line) continue;
        const w = this.waiters.shift();
        if (!w) continue;
        clearTimeout(w.timer);
        try {
          w.resolve(JSON.parse(line) as Record<string, unknown>);
        } catch (e) {
          w.reject(new WinFsError("winfs.backend-error", `Invalid helper JSON: ${(e as Error).message}`));
        }
      }
    });
    proc.on("exit", (code) => {
      const detail = this.stderrBuf.trim().slice(0, 400);
      while (this.waiters.length) {
        const w = this.waiters.shift()!;
        clearTimeout(w.timer);
        w.reject(
          new WinFsError(
            "winfs.backend-error",
            `WindowsHandleSession exited (${code})${detail ? `: ${detail}` : ""}`,
          ),
        );
      }
      this.proc = undefined;
    });
    this.proc = proc;
    return proc;
  }

  request(payload: Record<string, unknown>, timeoutMs = 45_000): Promise<Record<string, unknown>> {
    const proc = this.ensureStarted();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((item) => item.timer === timer);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new WinFsError("winfs.timeout", `WindowsHandleSession request timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();
      this.waiters.push({ resolve, reject, timer });
      proc.stdin.write(JSON.stringify(payload) + "\n", "utf8");
    });
  }

  async inspectPath(
    targetPath: string,
    options: { expectedKind?: "file" | "dir"; rejectHardlinks?: boolean; includeSddl?: boolean; allowUnc?: boolean } = {},
  ): Promise<{ meta: WindowsHandleMetadata; canonicalPath: string; ancestors: WindowsHandleMetadata[] }> {
    const parsed = parseWindowsPathSecurity(targetPath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
    if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

    const paths: string[] = [parsed.root];
    let cur = parsed.root;
    for (const seg of parsed.segments) {
      cur = cur.endsWith("\\") ? `${cur}${seg}` : `${cur}\\${seg}`;
      paths.push(cur);
    }

    const chainRes = await this.request({
      op: "inspectChain",
      paths,
      includeSddlOnLast: Boolean(options.includeSddl),
    });
    if (!chainRes.ok) {
      const failedPath = String(chainRes.failedPath ?? targetPath);
      throw new WinFsError("path.inaccessible", `cannot open Windows path "${failedPath}" (win32=${String(chainRes.win32Error ?? "?")})`);
    }
    const rawResults = Array.isArray(chainRes.results) ? (chainRes.results as Array<Record<string, unknown>>) : [];
    if (rawResults.length !== paths.length) {
      throw new WinFsError("winfs.backend-error", `inspectChain returned ${rawResults.length} results for ${paths.length} paths`);
    }

    const ancestors: WindowsHandleMetadata[] = [];
    for (let i = 0; i < rawResults.length; i++) {
      const isLast = i === rawResults.length - 1;
      const isRoot = i === 0;
      const meta = asHandleMeta(rawResults[i]);
      const check = evaluateWindowsHandleMetadata(meta, {
        expectedKind: isLast && !isRoot ? options.expectedKind : "dir",
        rejectHardlinks: isLast ? options.rejectHardlinks : false,
        allowShortNameAlias: isRoot || parsed.hasShortName83,
      });
      if (!check.ok) throw new WinFsError(check.rule, check.reason);
      if (isLast) {
        return { meta, canonicalPath: check.canonicalPath, ancestors };
      }
      ancestors.push(meta);
    }

    const rootMeta = asHandleMeta(rawResults[0]);
    return { meta: rootMeta, canonicalPath: rootMeta.finalPath, ancestors };
  }

  async safeReadFileNoFollow(
    filePath: string,
    options: Win32SafeReadOptions = {},
  ): Promise<{ buffer: Buffer; meta: WindowsHandleMetadata; canonicalPath: string }> {
    const parsed = parseWindowsPathSecurity(filePath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
    if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

    const parentPath = dirname(parsed.normalized);
    const parentCheck = await this.inspectPath(parentPath, { expectedKind: "dir", allowUnc: options.allowUnc ?? true });
    const preInspect = await this.request({ op: "inspect", path: parsed.normalized, includeSddl: false });
    if (!preInspect.ok) {
      throw new WinFsError("path.inaccessible", `cannot inspect Windows file "${parsed.normalized}" (win32=${String(preInspect.win32Error ?? "?")})`);
    }
    const preMeta = asHandleMeta(preInspect);
    const preValid = evaluateWindowsHandleMetadata(preMeta, {
      expectedKind: "file",
      rejectHardlinks: options.rejectHardlinks,
      maxBytes: options.maxBytes,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!preValid.ok) throw new WinFsError(preValid.rule, preValid.reason);

    options.hooks?.afterLstatBeforeOpen?.(parsed.normalized);

    const readRes = await this.request({
      op: "read",
      path: parsed.normalized,
      maxBytes: options.maxBytes,
    });
    if (!readRes.ok) {
      throw new WinFsError("path.inaccessible", `cannot open Windows file "${parsed.normalized}" (win32=${String(readRes.win32Error ?? "?")})`);
    }

    options.hooks?.afterOpenBeforeVerify?.(parsed.normalized, -1);

    const openMeta = asHandleMeta(readRes.meta as Record<string, unknown>);
    const openValid = evaluateWindowsHandleMetadata(openMeta, {
      expectedKind: "file",
      rejectHardlinks: options.rejectHardlinks,
      maxBytes: options.maxBytes,
      expectedFinalPath: preValid.canonicalPath,
      previousIdentity: preMeta.identity,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!openValid.ok) throw new WinFsError(openValid.rule, openValid.reason);

    if (readRes.tooLarge) {
      throw new WinFsError("path.too-large", `Windows file "${parsed.normalized}" exceeds max size ${options.maxBytes} bytes`);
    }

    if (readRes.postMeta) {
      const postMeta = asHandleMeta(readRes.postMeta as Record<string, unknown>);
      const postValid = evaluateWindowsHandleMetadata(postMeta, {
        expectedKind: "file",
        rejectHardlinks: options.rejectHardlinks,
        expectedFinalPath: openValid.canonicalPath,
        previousIdentity: openMeta.identity,
        allowShortNameAlias: parsed.hasShortName83,
      });
      if (!postValid.ok) throw new WinFsError(postValid.rule, postValid.reason);
    }

    const postParentRaw = await this.request({ op: "inspect", path: parentPath, includeSddl: false });
    if (!postParentRaw.ok) {
      throw new WinFsError("path.toctou", `parent directory "${parentPath}" became inaccessible during Windows read`);
    }
    const postParentMeta = asHandleMeta(postParentRaw);
    const postParentValid = evaluateWindowsHandleMetadata(postParentMeta, {
      expectedKind: "dir",
      expectedFinalPath: parentCheck.canonicalPath,
      previousIdentity: parentCheck.meta.identity,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!postParentValid.ok) throw new WinFsError(postParentValid.rule, postParentValid.reason);

    const contentB64 = typeof readRes.contentB64 === "string" ? readRes.contentB64 : "";
    const buffer = Buffer.from(contentB64, "base64");
    return { buffer, meta: openMeta, canonicalPath: openValid.canonicalPath };
  }

  async safeAtomicWriteNoFollow(
    targetPath: string,
    content: string | Buffer,
    mode: number,
    options: Win32SafeWriteOptions = {},
  ): Promise<string> {
    const parsed = parseWindowsPathSecurity(targetPath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
    if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

    const parentPath = dirname(parsed.normalized);
    const parentCheck = await this.inspectPath(parentPath, { expectedKind: "dir", allowUnc: options.allowUnc ?? true });

    const existingRaw = await this.request({ op: "inspect", path: parsed.normalized, includeSddl: false });
    let existingMeta: WindowsHandleMetadata | undefined;
    let existingCanonical: string | undefined;
    if (existingRaw.ok) {
      existingMeta = asHandleMeta(existingRaw);
      const exCheck = evaluateWindowsHandleMetadata(existingMeta, {
        expectedKind: "file",
        rejectHardlinks: options.rejectHardlinks,
        allowShortNameAlias: parsed.hasShortName83,
      });
      if (!exCheck.ok) throw new WinFsError(exCheck.rule, exCheck.reason);
      existingCanonical = exCheck.canonicalPath;
    }

    const tmpPath = join(parentPath, `.${basename(parsed.normalized)}.pincullis-tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
    const data = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    let createdTmp = false;
    try {
      const wtRes = await this.request({ op: "writeTemp", tmpPath, contentB64: data.toString("base64") });
      if (!wtRes.ok) {
        throw new WinFsError("path.inaccessible", `cannot create Windows temp file "${tmpPath}" (win32=${String(wtRes.win32Error ?? "?")})`);
      }
      createdTmp = true;

      if ((mode & 0o077) === 0) {
        applyOwnerOnlyPermissions(tmpPath, mode, false);
      }

      options.hooks?.beforeAtomicRename?.(tmpPath, parsed.normalized);

      const postParentRaw = await this.request({ op: "inspect", path: parentPath, includeSddl: false });
      if (!postParentRaw.ok) {
        throw new WinFsError("path.toctou", `parent directory "${parentPath}" disappeared before Windows atomic rename`);
      }
      const postParentMeta = asHandleMeta(postParentRaw);
      const postParentCheck = evaluateWindowsHandleMetadata(postParentMeta, {
        expectedKind: "dir",
        expectedFinalPath: parentCheck.canonicalPath,
        previousIdentity: parentCheck.meta.identity,
        allowShortNameAlias: parsed.hasShortName83,
      });
      if (!postParentCheck.ok) throw new WinFsError(postParentCheck.rule, postParentCheck.reason);

      const postTargetRaw = await this.request({ op: "inspect", path: parsed.normalized, includeSddl: false });
      if (postTargetRaw.ok) {
        const postTargetMeta = asHandleMeta(postTargetRaw);
        const ptCheck = evaluateWindowsHandleMetadata(postTargetMeta, {
          expectedKind: "file",
          rejectHardlinks: options.rejectHardlinks,
          expectedFinalPath: existingCanonical,
          previousIdentity: existingMeta?.identity,
          allowShortNameAlias: parsed.hasShortName83,
        });
        if (!ptCheck.ok) throw new WinFsError(ptCheck.rule, ptCheck.reason);
      }

      const mvRes = await this.request({ op: "moveReplace", tmpPath, targetPath: parsed.normalized });
      if (!mvRes.ok) {
        throw new WinFsError("path.toctou", `MoveFileExW failed (win32=${String(mvRes.win32Error ?? "?")})`);
      }
      createdTmp = false;
      return parsed.normalized;
    } finally {
      if (createdTmp) {
        try {
          await this.request({ op: "delete", path: tmpPath });
        } catch {
          // best-effort temp cleanup
        }
      }
    }
  }

  close(): void {
    while (this.waiters.length) {
      const w = this.waiters.shift()!;
      clearTimeout(w.timer);
      w.reject(new WinFsError("winfs.closed", "WindowsHandleSession closed"));
    }
    try {
      this.proc?.stdin.end();
      this.proc?.kill("SIGKILL");
    } catch {
      // ignore close errors
    }
    this.proc = undefined;
  }
}

function asHandleMeta(raw: Record<string, unknown>): WindowsHandleMetadata {
  const id = (raw.identity ?? {}) as Record<string, unknown>;
  return {
    path: String(raw.path ?? ""),
    finalPath: String(raw.finalPath ?? ""),
    fileType: Number(raw.fileType ?? 0),
    fileAttributes: Number(raw.fileAttributes ?? 0),
    reparseTag: raw.reparseTag !== undefined ? Number(raw.reparseTag) : undefined,
    nNumberOfLinks: Number(raw.nNumberOfLinks ?? 0),
    sizeBytes: raw.sizeBytes !== undefined ? Number(raw.sizeBytes) : undefined,
    identity: {
      volumeSerialNumber: Number(id.volumeSerialNumber ?? 0),
      fileIndexHigh: Number(id.fileIndexHigh ?? 0),
      fileIndexLow: Number(id.fileIndexLow ?? 0),
    },
    sddl: typeof raw.sddl === "string" ? raw.sddl : undefined,
  };
}

/**
 * Inspects a Windows path and all of its ancestors using `CreateFileW` with
 * `FILE_FLAG_OPEN_REPARSE_POINT`, rejecting symlinks, directory junctions,
 * and unexpected reparse points at every component.
 */
export function win32InspectPathHandleSync(
  targetPath: string,
  options: { expectedKind?: "file" | "dir"; rejectHardlinks?: boolean; includeSddl?: boolean; allowUnc?: boolean } = {},
): { meta: WindowsHandleMetadata; canonicalPath: string; ancestors: WindowsHandleMetadata[] } {
  const parsed = parseWindowsPathSecurity(targetPath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
  if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

  const paths: string[] = [parsed.root];
  let cur = parsed.root;
  for (const seg of parsed.segments) {
    cur = cur.endsWith("\\") ? `${cur}${seg}` : `${cur}\\${seg}`;
    paths.push(cur);
  }

  const chainRes = runOneShotWinFs({
    op: "inspectChain",
    paths,
    includeSddlOnLast: Boolean(options.includeSddl),
  });
  if (!chainRes.ok) {
    const failedPath = String(chainRes.failedPath ?? targetPath);
    throw new WinFsError("path.inaccessible", `cannot open Windows path "${failedPath}" (win32=${String(chainRes.win32Error ?? "?")})`);
  }
  const rawResults = Array.isArray(chainRes.results) ? (chainRes.results as Array<Record<string, unknown>>) : [];
  if (rawResults.length !== paths.length) {
    throw new WinFsError("winfs.backend-error", `inspectChain returned ${rawResults.length} results for ${paths.length} paths`);
  }

  const ancestors: WindowsHandleMetadata[] = [];
  for (let i = 0; i < rawResults.length; i++) {
    const isLast = i === rawResults.length - 1;
    const isRoot = i === 0;
    const meta = asHandleMeta(rawResults[i]);
    const check = evaluateWindowsHandleMetadata(meta, {
      expectedKind: isLast && !isRoot ? options.expectedKind : "dir",
      rejectHardlinks: isLast ? options.rejectHardlinks : false,
      allowShortNameAlias: isRoot || parsed.hasShortName83,
    });
    if (!check.ok) throw new WinFsError(check.rule, check.reason);
    if (isLast) {
      return { meta, canonicalPath: check.canonicalPath, ancestors };
    }
    ancestors.push(meta);
  }

  const rootMeta = asHandleMeta(rawResults[0]);
  return { meta: rootMeta, canonicalPath: rootMeta.finalPath, ancestors };
}

export interface Win32SafeReadOptions {
  rejectHardlinks?: boolean;
  maxBytes?: number;
  allowUnc?: boolean;
  hooks?: {
    afterLstatBeforeOpen?: (filePath: string) => void;
    afterOpenBeforeVerify?: (filePath: string, fd: number) => void;
  };
}

/**
 * Genuine Win32 handle-based safe read:
 *   1. Validates every ancestor handle with `FILE_FLAG_OPEN_REPARSE_POINT`.
 *   2. Opens target with `GENERIC_READ`, `FILE_SHARE_READ` (denies concurrent write/delete),
 *      and `FILE_FLAG_OPEN_REPARSE_POINT`.
 *   3. Verifies handle type, reparse attributes, hardlink count, final path, and identity stability.
 *   4. Reads bytes exclusively from the validated handle.
 *   5. Re-verifies parent directory identity and handle final path before returning.
 */
export function win32SafeReadFileNoFollowSync(
  filePath: string,
  options: Win32SafeReadOptions = {},
): { buffer: Buffer; meta: WindowsHandleMetadata; canonicalPath: string } {
  const parsed = parseWindowsPathSecurity(filePath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
  if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

  const parentPath = dirname(parsed.normalized);
  const parentCheck = win32InspectPathHandleSync(parentPath, { expectedKind: "dir", allowUnc: options.allowUnc ?? true });
  const preInspect = runOneShotWinFs({ op: "inspect", path: parsed.normalized, includeSddl: false });
  if (!preInspect.ok) {
    throw new WinFsError("path.inaccessible", `cannot inspect Windows file "${parsed.normalized}" (win32=${String(preInspect.win32Error ?? "?")})`);
  }
  const preMeta = asHandleMeta(preInspect);
  const preValid = evaluateWindowsHandleMetadata(preMeta, {
    expectedKind: "file",
    rejectHardlinks: options.rejectHardlinks,
    maxBytes: options.maxBytes,
    allowShortNameAlias: parsed.hasShortName83,
  });
  if (!preValid.ok) throw new WinFsError(preValid.rule, preValid.reason);

  options.hooks?.afterLstatBeforeOpen?.(parsed.normalized);

  const readRes = runOneShotWinFs({
    op: "read",
    path: parsed.normalized,
    maxBytes: options.maxBytes,
  });
  if (!readRes.ok) {
    throw new WinFsError("path.inaccessible", `cannot open Windows file "${parsed.normalized}" (win32=${String(readRes.win32Error ?? "?")})`);
  }

  options.hooks?.afterOpenBeforeVerify?.(parsed.normalized, -1);

  const openMeta = asHandleMeta(readRes.meta as Record<string, unknown>);
  const openValid = evaluateWindowsHandleMetadata(openMeta, {
    expectedKind: "file",
    rejectHardlinks: options.rejectHardlinks,
    maxBytes: options.maxBytes,
    expectedFinalPath: preValid.canonicalPath,
    previousIdentity: preMeta.identity,
    allowShortNameAlias: parsed.hasShortName83,
  });
  if (!openValid.ok) throw new WinFsError(openValid.rule, openValid.reason);

  if (readRes.tooLarge) {
    throw new WinFsError("path.too-large", `Windows file "${parsed.normalized}" exceeds max size ${options.maxBytes} bytes`);
  }

  if (readRes.postMeta) {
    const postMeta = asHandleMeta(readRes.postMeta as Record<string, unknown>);
    const postValid = evaluateWindowsHandleMetadata(postMeta, {
      expectedKind: "file",
      rejectHardlinks: options.rejectHardlinks,
      expectedFinalPath: openValid.canonicalPath,
      previousIdentity: openMeta.identity,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!postValid.ok) throw new WinFsError(postValid.rule, postValid.reason);
  }

  // Re-verify parent directory identity to catch concurrent parent-directory substitution.
  const postParentRaw = runOneShotWinFs({ op: "inspect", path: parentPath, includeSddl: false });
  if (!postParentRaw.ok) {
    throw new WinFsError("path.toctou", `parent directory "${parentPath}" became inaccessible during Windows read`);
  }
  const postParentMeta = asHandleMeta(postParentRaw);
  const postParentValid = evaluateWindowsHandleMetadata(postParentMeta, {
    expectedKind: "dir",
    expectedFinalPath: parentCheck.canonicalPath,
    previousIdentity: parentCheck.meta.identity,
    allowShortNameAlias: parsed.hasShortName83,
  });
  if (!postParentValid.ok) throw new WinFsError(postParentValid.rule, postParentValid.reason);

  const contentB64 = typeof readRes.contentB64 === "string" ? readRes.contentB64 : "";
  const buffer = Buffer.from(contentB64, "base64");
  return { buffer, meta: openMeta, canonicalPath: openValid.canonicalPath };
}

export interface Win32SafeWriteOptions {
  rejectHardlinks?: boolean;
  allowUnc?: boolean;
  hooks?: {
    beforeAtomicRename?: (tmpPath: string, targetPath: string) => void;
  };
}

/**
 * Genuine Win32 handle-based atomic write:
 *   1. Verifies every ancestor directory with `FILE_FLAG_OPEN_REPARSE_POINT`.
 *   2. Checks existing target (if any) is a regular non-reparse file.
 *   3. Creates temp file exclusively (`CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`), writes & flushes.
 *   4. Applies owner-only protected NTFS DACL when `(mode & 0o077) === 0`.
 *   5. Re-verifies parent & target identities before `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
 */
export function win32SafeAtomicWriteNoFollowSync(
  targetPath: string,
  content: string | Buffer,
  mode: number,
  options: Win32SafeWriteOptions = {},
): string {
  const parsed = parseWindowsPathSecurity(targetPath, { rejectDotDot: true, allowUnc: options.allowUnc ?? true });
  if (!parsed.ok) throw new WinFsError(parsed.rule, parsed.reason);

  const parentPath = dirname(parsed.normalized);
  const parentCheck = win32InspectPathHandleSync(parentPath, { expectedKind: "dir", allowUnc: options.allowUnc ?? true });

  const existingRaw = runOneShotWinFs({ op: "inspect", path: parsed.normalized, includeSddl: false });
  let existingMeta: WindowsHandleMetadata | undefined;
  let existingCanonical: string | undefined;
  if (existingRaw.ok) {
    existingMeta = asHandleMeta(existingRaw);
    const exCheck = evaluateWindowsHandleMetadata(existingMeta, {
      expectedKind: "file",
      rejectHardlinks: options.rejectHardlinks,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!exCheck.ok) throw new WinFsError(exCheck.rule, exCheck.reason);
    existingCanonical = exCheck.canonicalPath;
  }

  const tmpPath = join(parentPath, `.${basename(parsed.normalized)}.pincullis-tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
  const data = typeof content === "string" ? Buffer.from(content, "utf8") : content;
  let createdTmp = false;
  try {
    const wtRes = runOneShotWinFs({ op: "writeTemp", tmpPath, contentB64: data.toString("base64") });
    if (!wtRes.ok) {
      throw new WinFsError("path.inaccessible", `cannot create Windows temp file "${tmpPath}" (win32=${String(wtRes.win32Error ?? "?")})`);
    }
    createdTmp = true;

    if ((mode & 0o077) === 0) {
      applyOwnerOnlyPermissions(tmpPath, mode, false);
    }

    options.hooks?.beforeAtomicRename?.(tmpPath, parsed.normalized);

    // Re-verify parent & target identity right before MoveFileExW.
    const postParentRaw = runOneShotWinFs({ op: "inspect", path: parentPath, includeSddl: false });
    if (!postParentRaw.ok) {
      throw new WinFsError("path.toctou", `parent directory "${parentPath}" disappeared before Windows atomic rename`);
    }
    const postParentMeta = asHandleMeta(postParentRaw);
    const postParentCheck = evaluateWindowsHandleMetadata(postParentMeta, {
      expectedKind: "dir",
      expectedFinalPath: parentCheck.canonicalPath,
      previousIdentity: parentCheck.meta.identity,
      allowShortNameAlias: parsed.hasShortName83,
    });
    if (!postParentCheck.ok) throw new WinFsError(postParentCheck.rule, postParentCheck.reason);

    const postTargetRaw = runOneShotWinFs({ op: "inspect", path: parsed.normalized, includeSddl: false });
    if (postTargetRaw.ok) {
      const postTargetMeta = asHandleMeta(postTargetRaw);
      const ptCheck = evaluateWindowsHandleMetadata(postTargetMeta, {
        expectedKind: "file",
        rejectHardlinks: options.rejectHardlinks,
        expectedFinalPath: existingCanonical,
        previousIdentity: existingMeta?.identity,
        allowShortNameAlias: parsed.hasShortName83,
      });
      if (!ptCheck.ok) throw new WinFsError(ptCheck.rule, ptCheck.reason);
    }

    const mvRes = runOneShotWinFs({ op: "moveReplace", tmpPath, targetPath: parsed.normalized });
    if (!mvRes.ok) {
      throw new WinFsError("path.toctou", `MoveFileExW failed (win32=${String(mvRes.win32Error ?? "?")})`);
    }
    createdTmp = false;
    return parsed.normalized;
  } finally {
    if (createdTmp) {
      try {
        runOneShotWinFs({ op: "delete", path: tmpPath });
      } catch {
        // best-effort temp cleanup
      }
    }
  }
}
