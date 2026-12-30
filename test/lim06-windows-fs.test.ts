import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { detectCapabilities } from "../src/platform.js";
import {
  FILE_ATTRIBUTE_DIRECTORY,
  FILE_ATTRIBUTE_REPARSE_POINT,
  FILE_TYPE_DISK,
  REPARSE_TAGS,
  WinFsError,
  WindowsHandleSession,
  classifyReparseTag,
  evaluateWindowsHandleMetadata,
  normalizeWindowsPathForCompare,
  parseWindowsPathSecurity,
  type WindowsHandleMetadata,
} from "../src/windows-fs.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-lim06-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function baseMeta(overrides: Partial<WindowsHandleMetadata> = {}): WindowsHandleMetadata {
  return {
    path: "C:\\Users\\demo\\workspace\\hello.txt",
    finalPath: "\\\\?\\C:\\Users\\demo\\workspace\\hello.txt",
    fileType: FILE_TYPE_DISK,
    fileAttributes: 0x20, // FILE_ATTRIBUTE_ARCHIVE
    reparseTag: 0,
    nNumberOfLinks: 1,
    sizeBytes: 12,
    identity: { volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 42 },
    ...overrides,
  };
}

describe("LIM-06: Windows native handle-based filesystem security backend", () => {
  it("parses and enforces drive, UNC, 8.3 short paths, case-insensitivity, ADS, DOS devices, and traversal rules", () => {
    const drive = parseWindowsPathSecurity("C:\\Users\\Demo\\file.txt");
    expect(drive.ok).toBe(true);
    if (drive.ok) {
      expect(drive.kind).toBe("drive");
      expect(drive.hasShortName83).toBe(false);
    }

    const short83 = parseWindowsPathSecurity("C:\\Users\\RUNNER~1\\AppData\\Local\\test.txt");
    expect(short83.ok).toBe(true);
    if (short83.ok) {
      expect(short83.hasShortName83).toBe(true);
      expect(short83.warnings.length).toBeGreaterThan(0);
    }

    const unc = parseWindowsPathSecurity("\\\\fileserver\\shared\\project\\doc.json");
    expect(unc.ok).toBe(true);
    if (unc.ok) {
      expect(unc.kind).toBe("unc");
      expect(unc.root).toBe("\\\\fileserver\\shared");
    }

    expect(parseWindowsPathSecurity("\\\\fileserver\\shared\\doc.json", { allowUnc: false }).ok).toBe(false);
    expect(parseWindowsPathSecurity("\\\\onlyserver").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\..\\secret.env").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\file.txt:hiddenstream").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\NUL").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\COM1.txt").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\trailing.").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\trailing ").ok).toBe(false);
    expect(parseWindowsPathSecurity("\\\\.\\PhysicalDrive0").ok).toBe(false);
    expect(parseWindowsPathSecurity("\\\\?\\C:\\ws\\file.txt").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:relative.txt").ok).toBe(false);
    expect(parseWindowsPathSecurity("C:\\ws\\bad\0.txt").ok).toBe(false);

    expect(normalizeWindowsPathForCompare("\\\\?\\C:\\Users\\Demo\\File.TXT")).toBe("c:\\users\\demo\\file.txt");
    expect(normalizeWindowsPathForCompare("\\\\?\\UNC\\srv\\share\\Dir/File.txt")).toBe("\\\\srv\\share\\dir\\file.txt");
  });

  it("rejects symlinks, directory junctions, AppExecLink, unknown reparse points, hardlinks, and special handles", () => {
    expect(classifyReparseTag(REPARSE_TAGS.IO_REPARSE_TAG_SYMLINK)).toBe("symlink");
    expect(classifyReparseTag(REPARSE_TAGS.IO_REPARSE_TAG_MOUNT_POINT)).toBe("junction");
    expect(classifyReparseTag(REPARSE_TAGS.IO_REPARSE_TAG_APPEXECLINK)).toBe("appexeclink");
    expect(classifyReparseTag(0x99999999)).toBe("unknown");

    const sym = evaluateWindowsHandleMetadata(
      baseMeta({ fileAttributes: FILE_ATTRIBUTE_REPARSE_POINT, reparseTag: REPARSE_TAGS.IO_REPARSE_TAG_SYMLINK }),
    );
    expect(sym.ok).toBe(false);
    if (!sym.ok) expect(sym.rule).toBe("path.symlink");

    const junc = evaluateWindowsHandleMetadata(
      baseMeta({
        fileAttributes: FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
        reparseTag: REPARSE_TAGS.IO_REPARSE_TAG_MOUNT_POINT,
      }),
    );
    expect(junc.ok).toBe(false);
    if (!junc.ok) expect(junc.rule).toBe("path.symlink");

    const unkReparse = evaluateWindowsHandleMetadata(
      baseMeta({ fileAttributes: FILE_ATTRIBUTE_REPARSE_POINT, reparseTag: 0x12345678 }),
    );
    expect(unkReparse.ok).toBe(false);
    if (!unkReparse.ok) expect(unkReparse.rule).toBe("path.reparse");

    const pipe = evaluateWindowsHandleMetadata(baseMeta({ fileType: 3 }));
    expect(pipe.ok).toBe(false);
    if (!pipe.ok) expect(pipe.rule).toBe("path.special");

    const hardlink = evaluateWindowsHandleMetadata(baseMeta({ nNumberOfLinks: 2 }), { rejectHardlinks: true });
    expect(hardlink.ok).toBe(false);
    if (!hardlink.ok) expect(hardlink.rule).toBe("path.hardlink");
  });

  it("detects TOCTOU file replacement, parent-directory substitution, 8.3 canonicalization, and non-owner ACLs", () => {
    const ok = evaluateWindowsHandleMetadata(
      baseMeta({
        path: "C:\\Users\\RUNNER~1\\ws\\hello.txt",
        finalPath: "\\\\?\\C:\\Users\\runneradmin\\ws\\hello.txt",
      }),
      { expectedKind: "file", expectedFinalPath: "C:\\Users\\runneradmin\\ws\\hello.txt" },
    );
    expect(ok.ok).toBe(true);

    // Parent-directory substitution redirects final path
    const redirected = evaluateWindowsHandleMetadata(
      baseMeta({ finalPath: "\\\\?\\C:\\EvilDir\\hello.txt" }),
      { expectedFinalPath: "C:\\Users\\demo\\workspace\\hello.txt" },
    );
    expect(redirected.ok).toBe(false);
    if (!redirected.ok) expect(redirected.rule).toBe("path.toctou");

    // Concurrent file replacement changes VolumeSerial/FileIndex
    const replaced = evaluateWindowsHandleMetadata(baseMeta(), {
      previousIdentity: { volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 99 },
    });
    expect(replaced.ok).toBe(false);
    if (!replaced.ok) expect(replaced.rule).toBe("path.toctou");

    // Case-insensitive match succeeds
    const caseMatch = evaluateWindowsHandleMetadata(
      baseMeta({
        path: "c:\\users\\DEMO\\WORKSPACE\\HELLO.TXT",
        finalPath: "\\\\?\\C:\\Users\\demo\\workspace\\hello.txt",
      }),
    );
    expect(caseMatch.ok).toBe(true);

    // Non-owner ACL rejected
    const ownerSid = "S-1-5-21-1000-2000-3000-1001";
    const badAcl = evaluateWindowsHandleMetadata(
      baseMeta({ sddl: `D:P(A;;FA;;;${ownerSid})(A;;FR;;;WD)` }),
      { ownerSid },
    );
    expect(badAcl.ok).toBe(false);
    if (!badAcl.ok) expect(badAcl.rule).toBe("path.insecure-permissions");

    const goodAcl = evaluateWindowsHandleMetadata(
      baseMeta({ sddl: `D:P(A;;FA;;;${ownerSid})(A;;FA;;;SY)(A;;FA;;;BA)` }),
      { ownerSid },
    );
    expect(goodAcl.ok).toBe(true);
  });

  it("reports honest capabilities and executes native Win32 handle-based operations on Windows", async () => {
    const caps = detectCapabilities();
    if (process.platform !== "win32") {
      expect(caps.kernelNoFollow).toBe(true);
      expect(caps.windowsHandleFs?.available).toBe(false);
      expect(caps.windowsHandleFs?.backend).toBe("not-applicable");
      return;
    }

    // Native Windows live handle verification over one warm PowerShell session
    // (compiles Add-Type / PincullisWinFs once instead of per-operation).
    expect(caps.kernelNoFollow).toBe(false);
    expect(caps.osSandbox.available).toBe(false);
    expect(caps.windowsHandleFs?.available).toBe(true);
    expect(caps.windowsHandleFs?.backend).toBe("win32-reparse-handle");

    const dir = makeTmp("pc-winfs-");
    const target = join(dir, "secret.txt");
    const realTargetDir = join(dir, "real-dir");
    const junctionDir = join(dir, "junction-dir");
    writeFileSync(target, "hello-win32", "utf8");

    const session = new WindowsHandleSession();
    try {
      const written = await session.safeAtomicWriteNoFollow(target, "updated-win32", 0o600, { rejectHardlinks: true });
      expect(written).toBeTruthy();

      const read = await session.safeReadFileNoFollow(target, { rejectHardlinks: true, maxBytes: 1024 });
      expect(read.buffer.toString("utf8")).toBe("updated-win32");

      // Case-insensitive lookup resolves to the exact same canonical path
      const upperRead = await session.safeReadFileNoFollow(target.toUpperCase(), { rejectHardlinks: true, maxBytes: 1024 });
      expect(upperRead.canonicalPath).toBe(read.canonicalPath);

      // NTFS directory junction must be rejected fail-closed
      mkdirSync(realTargetDir);
      writeFileSync(join(realTargetDir, "inside.txt"), "x", "utf8");
      symlinkSync(realTargetDir, junctionDir, "junction");
      await expect(session.inspectPath(junctionDir, { expectedKind: "dir" })).rejects.toThrow(WinFsError);
      await expect(session.safeReadFileNoFollow(join(junctionDir, "inside.txt"))).rejects.toThrow(WinFsError);

      // TOCTOU replacement between check and open must be caught by FileIndex mismatch
      const toctouFile = join(dir, "toctou.txt");
      writeFileSync(toctouFile, "original", "utf8");
      await expect(
        session.safeReadFileNoFollow(toctouFile, {
          hooks: {
            afterLstatBeforeOpen: (p) => {
              const alt = join(dir, "replacement.txt");
              writeFileSync(alt, "swapped-payload", "utf8");
              rmSync(p);
              writeFileSync(p, readFileSync(alt, "utf8"), "utf8");
            },
          },
        }),
      ).rejects.toThrow(WinFsError);
    } finally {
      session.close();
    }
  }, 90_000);
});
