import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parsePincullisWrapper } from "../src/scan.js";

const repoRoot = resolve(import.meta.dirname, "..");
const desktopRoot = resolve(repoRoot, "desktop");

function readPngHeader(path: string): { isPng: boolean; width: number; height: number; colorType: number } {
  const buf = readFileSync(path);
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const isPng = buf.length >= 26 && buf.subarray(0, 8).equals(sig) && buf.subarray(12, 16).toString("ascii") === "IHDR";
  return {
    isPng,
    width: isPng ? buf.readUInt32BE(16) : 0,
    height: isPng ? buf.readUInt32BE(20) : 0,
    colorType: isPng ? buf[25] : -1,
  };
}

describe("P12 real installer packaging and zero-terminal integration", () => {
  it("provides valid 512x512 RGBA app icon and 32x32 RGBA tray icon PNGs", () => {
    const appIcon = readPngHeader(resolve(desktopRoot, "build", "icon.png"));
    expect(appIcon).toEqual({ isPng: true, width: 512, height: 512, colorType: 6 });

    const trayIcon = readPngHeader(resolve(desktopRoot, "build", "tray-icon.png"));
    expect(trayIcon).toEqual({ isPng: true, width: 32, height: 32, colorType: 6 });
  });

  it("stages production engine via dedicated script and excludes dev-only assumptions", () => {
    const stageScriptPath = resolve(desktopRoot, "scripts", "stage-engine.mjs");
    expect(existsSync(stageScriptPath)).toBe(true);
    const stageSrc = readFileSync(stageScriptPath, "utf8");
    expect(stageSrc).toContain("--omit=dev");
    expect(stageSrc).toContain("--ignore-scripts");
    expect(stageSrc).toContain("forbiddenDevPkgs");
    expect(stageSrc).toContain("devPathPatterns");
  });

  it("loads packaged engine via process.resourcesPath and file:// URL without hardcoded ../../dist import", () => {
    const mainSrc = readFileSync(resolve(desktopRoot, "electron", "main.mjs"), "utf8");
    expect(mainSrc).not.toContain('from "../../dist/p12.js"');
    expect(mainSrc).toContain("process.resourcesPath");
    expect(mainSrc).toContain("pathToFileURL");
    expect(mainSrc).toContain("--smoke-test");
    expect(mainSrc).toContain("--smoke-out=");
    expect(mainSrc).toContain("ELECTRON_RUN_AS_NODE");
    expect(mainSrc).toContain("window.pincullisApi");
  });

  it("configures cross-platform packaging metadata, icons, engine bundle, and NSIS shortcuts", () => {
    const pkg = JSON.parse(readFileSync(resolve(desktopRoot, "package.json"), "utf8")) as {
      author?: string;
      homepage?: string;
      scripts?: Record<string, string>;
    };
    expect(pkg.author).toBeTruthy();
    expect(pkg.homepage).toBeTruthy();
    expect(pkg.scripts?.["dist:mac"]).toContain("stage:engine");
    expect(pkg.scripts?.["dist:win"]).toContain("stage:engine");
    expect(pkg.scripts?.["dist:linux"]).toContain("stage:engine");

    const yml = readFileSync(resolve(desktopRoot, "electron-builder.yml"), "utf8");
    expect(yml).toContain("from: engine-bundle/dist");
    expect(yml).toContain("to: engine/dist");
    expect(yml).toContain("afterPack: scripts/after-pack.cjs");
    expect(yml).toContain("createDesktopShortcut: true");
    expect(yml).toContain("createStartMenuShortcut: true");
    expect(yml).toContain("uninstallDisplayName: Pincullis Desktop");
    expect(yml).toContain("maintainer:");
  });

  it("recognizes packaged Electron / Pincullis Desktop binaries in parsePincullisWrapper", () => {
    const macApp = parsePincullisWrapper(
      "/Applications/Pincullis Desktop.app/Contents/MacOS/Pincullis Desktop",
      [
        "/Applications/Pincullis Desktop.app/Contents/Resources/engine/dist/cli.js",
        "run",
        "-m",
        "/tmp/pincullis.yaml",
        "--",
        "/usr/bin/npx",
        "-y",
        "@modelcontextprotocol/server-filesystem@2.6.0",
        "/tmp/ws",
      ],
    );
    expect(macApp).toBeDefined();
    expect(macApp?.mode).toBe("run");
    expect(macApp?.manifestArg).toBe("/tmp/pincullis.yaml");
    expect(macApp?.upstream?.[0]).toBe("/usr/bin/npx");

    const winApp = parsePincullisWrapper(
      "C:\\Users\\demo\\AppData\\Local\\Programs\\Pincullis Desktop\\Pincullis Desktop.exe",
      [
        "C:\\Users\\demo\\AppData\\Local\\Programs\\Pincullis Desktop\\resources\\engine\\dist\\cli.js",
        "run",
        "-m",
        "C:\\Users\\demo\\.pincullis\\pincullis.yaml",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem@2.6.0",
      ],
    );
    expect(winApp).toBeDefined();
    expect(winApp?.mode).toBe("run");
    expect(winApp?.manifestArg).toBe("C:\\Users\\demo\\.pincullis\\pincullis.yaml");

    const linuxApp = parsePincullisWrapper(
      "/opt/Pincullis Desktop/pincullis-desktop",
      [
        "/opt/Pincullis Desktop/resources/engine/dist/cli.js",
        "run",
        "-m",
        "/etc/pincullis/pincullis.yaml",
        "--",
        "/usr/bin/node",
        "/opt/srv/index.js",
      ],
    );
    expect(linuxApp).toBeDefined();
    expect(linuxApp?.mode).toBe("run");

    const nonPincullis = parsePincullisWrapper("/Applications/Pincullis Desktop.app/Contents/MacOS/Pincullis Desktop", [
      "/tmp/other-script.js",
      "run",
    ]);
    expect(nonPincullis).toBeUndefined();
  });

  it("sets ELECTRON_RUN_AS_NODE=1 in src/protect.ts when running inside Electron without weakening env_allow", () => {
    const protectSrc = readFileSync(resolve(repoRoot, "src", "protect.ts"), "utf8");
    expect(protectSrc).toContain("process.versions.electron");
    expect(protectSrc).toContain('ELECTRON_RUN_AS_NODE: "1"');
    // Confirm it is NOT blindly added to defaultEnvAllow for upstream MCP servers.
    const defaultEnvBlock = protectSrc.slice(protectSrc.indexOf("function defaultEnvAllow"), protectSrc.indexOf("function restoreSnapshot"));
    expect(defaultEnvBlock).not.toContain("ELECTRON_RUN_AS_NODE");
  });

  it("forces Commander to parse argv with from: 'node' so ELECTRON_RUN_AS_NODE=1 works in packaged Electron apps", () => {
    const cliSrc = readFileSync(resolve(repoRoot, "src", "cli.ts"), "utf8");
    expect(cliSrc).toContain('program.parseAsync(process.argv, { from: "node" })');
  });

  it("guards Windows non-O_NOFOLLOW directory openSync while preserving POSIX O_DIRECTORY|O_NOFOLLOW", () => {
    const safefsSrc = readFileSync(resolve(repoRoot, "src", "safefs.ts"), "utf8");
    expect(safefsSrc).toContain('if (process.platform === "win32" && !hasKernelNoFollow())');
    expect(safefsSrc).toContain("openSync(lastDirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)");
  });

  it("configures multi-OS install/smoke/uninstall verification in desktop-installers.yml", () => {
    const wf = readFileSync(resolve(repoRoot, ".github", "workflows", "desktop-installers.yml"), "utf8");
    expect(wf).toContain("hdiutil attach");
    expect(wf).toContain("Uninstall Pincullis Desktop.exe");
    expect(wf).toContain("dpkg-deb --info");
    expect(wf).toContain("xvfb-run");
    expect(wf).toContain("--smoke-test");
    expect(wf).toContain("--smoke-out=");
    expect(wf).toContain("SHA256SUMS.txt");
    expect(wf).toContain("verify-signing.mjs");
    expect(wf).toContain("verify-update-manifest.mjs");
    expect(wf).toContain("--require-signed");
    expect(wf).not.toContain("push_tags:");
  });

  it("enforces fail-closed signing preflight when --require-signed is set without credentials", () => {
    const src = readFileSync(resolve(desktopRoot, "scripts", "verify-signing.mjs"), "utf8");
    expect(src).toContain("--preflight");
    expect(src).toContain("--require-signed");
    expect(src).toContain("UNSIGNED_DEVELOPMENT_PRE_RELEASE");
    expect(src).toContain("codesign");
    expect(src).toContain("Get-AuthenticodeSignature");
    expect(src).toContain("spctl");
    expect(src).toContain("stapler");
  });
});
