import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, "..");
const repoRoot = resolve(desktopRoot, "..");

const errors = [];
const requireFile = (rel, root = desktopRoot) => {
  const full = resolve(root, rel);
  if (!existsSync(full)) errors.push(`Missing required file: ${rel}`);
  return full;
};

requireFile("package.json");
requireFile("tsconfig.json");
requireFile("electron-builder.yml");
requireFile("electron/main.mjs");
requireFile("electron/ipc-dispatcher.mjs");
requireFile("electron/preload.cjs");
requireFile("scripts/generate-icons.mjs");
requireFile("scripts/stage-engine.mjs");
requireFile("scripts/after-pack.cjs");
requireFile("scripts/verify-installer.mjs");
requireFile("ui/index.html");
requireFile("ui/styles.css");
requireFile("ui/dist/app.js");
requireFile("ui/dist/api.js");
requireFile("build/icon.svg");
requireFile("build/icon.png");
requireFile("build/tray-icon.png");
requireFile("build/entitlements.mac.plist");
requireFile("dist/p12.js", repoRoot);
requireFile("dist/cli.js", repoRoot);

if (errors.length === 0) {
  const pkg = JSON.parse(readFileSync(resolve(desktopRoot, "package.json"), "utf8"));
  if (!pkg.author || typeof pkg.author !== "string") errors.push("desktop/package.json must set author (required for Linux .deb)");
  if (!pkg.homepage || typeof pkg.homepage !== "string") errors.push("desktop/package.json must set homepage");
  for (const scriptName of ["stage:engine", "dist:mac", "dist:win", "dist:linux"]) {
    if (!pkg.scripts?.[scriptName]) errors.push(`desktop/package.json missing script: ${scriptName}`);
  }
  for (const distScript of ["dist:mac", "dist:win", "dist:linux"]) {
    if (!pkg.scripts?.[distScript]?.includes("stage:engine")) {
      errors.push(`desktop/package.json ${distScript} must run stage:engine before electron-builder`);
    }
  }

  const mainSrc = readFileSync(resolve(desktopRoot, "electron/main.mjs"), "utf8");
  if (!mainSrc.includes("contextIsolation: true")) errors.push("Electron main.mjs must set contextIsolation: true");
  if (!mainSrc.includes("nodeIntegration: false")) errors.push("Electron main.mjs must set nodeIntegration: false");
  if (!mainSrc.includes("sandbox: true")) errors.push("Electron main.mjs must set sandbox: true");
  if (!mainSrc.includes("webSecurity: true")) errors.push("Electron main.mjs must set webSecurity: true");
  if (mainSrc.includes('from "../../dist/p12.js"')) errors.push("Electron main.mjs must not statically import ../../dist/p12.js (breaks packaged app.asar)");
  if (!mainSrc.includes("process.resourcesPath")) errors.push("Electron main.mjs must resolve packaged engine from process.resourcesPath");
  if (!mainSrc.includes("pathToFileURL")) errors.push("Electron main.mjs must load engine ESM via pathToFileURL (required on Windows)");
  if (!mainSrc.includes("--smoke-test")) errors.push("Electron main.mjs must support --smoke-test verification mode");
  if (!mainSrc.includes("--smoke-out=")) errors.push("Electron main.mjs must support --smoke-out= JSON report output");

  if (!mainSrc.includes("DesktopIpcDispatcher")) errors.push("Electron main.mjs must use DesktopIpcDispatcher");
  if (mainSrc.includes("return backend.dispatch(")) errors.push("Electron main.mjs must not call raw backend.dispatch() directly");

  const preloadSrc = readFileSync(resolve(desktopRoot, "electron/preload.cjs"), "utf8");
  if (!preloadSrc.includes("contextBridge.exposeInMainWorld")) errors.push("preload.cjs must use contextBridge.exposeInMainWorld");
  if (!preloadSrc.includes("ALLOWED_METHODS")) errors.push("preload.cjs must enforce ALLOWED_METHODS allowlist");
  if (!preloadSrc.includes("pincullis:status")) errors.push("preload.cjs must expose pincullis:status");
  if (!preloadSrc.includes("pincullis:reinitialize")) errors.push("preload.cjs must expose pincullis:reinitialize");

  for (const req of [
    "assertTrustedIpcSender",
    "setPermissionRequestHandler",
    "setPermissionCheckHandler",
    "will-attach-webview",
    "will-redirect",
    "allowRunningInsecureContent: false",
    "webviewTag: false",
    "navigateOnDragDrop: false",
  ]) {
    if (!mainSrc.includes(req)) errors.push(`Electron main.mjs missing security invariant: ${req}`);
  }

  const htmlSrc = readFileSync(resolve(desktopRoot, "ui/index.html"), "utf8");
  if (!htmlSrc.includes("Content-Security-Policy")) errors.push("desktop/ui/index.html must include a strict Content-Security-Policy meta tag");
  if (htmlSrc.includes("'unsafe-inline'")) errors.push("desktop/ui/index.html CSP must not allow 'unsafe-inline'");

  const typesSrc = readFileSync(resolve(repoRoot, "src/p12/types.ts"), "utf8");
  const typesMatch = typesSrc.match(/export const ALLOWED_DESKTOP_METHODS = \[([\s\S]*?)\] as const;/);
  const preloadMatch = preloadSrc.match(/const ALLOWED_METHODS = new Set\(\[([\s\S]*?)\]\);/);
  const extractNames = (blk) => (blk ? [...blk.matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort() : []);
  const typesMethods = extractNames(typesMatch?.[1]);
  const preloadMethods = extractNames(preloadMatch?.[1]);
  if (JSON.stringify(typesMethods) !== JSON.stringify(preloadMethods)) {
    const missingInPreload = typesMethods.filter((m) => !preloadMethods.includes(m));
    const extraInPreload = preloadMethods.filter((m) => !typesMethods.includes(m));
    errors.push(`IPC method allowlist mismatch between src/p12/types.ts and preload.cjs (missingInPreload=[${missingInPreload.join(",")}], extraInPreload=[${extraInPreload.join(",")}])`);
  }

  const builderCfg = readFileSync(resolve(desktopRoot, "electron-builder.yml"), "utf8");
  for (const needle of [
    "mac:",
    "win:",
    "linux:",
    "hardenedRuntime: true",
    "nsis:",
    "createDesktopShortcut: true",
    "createStartMenuShortcut: true",
    "uninstallDisplayName:",
    "maintainer:",
    "dmg",
    "zip",
    "build/icon.png",
    "build/tray-icon.png",
    "from: engine-bundle/dist",
    "to: engine/dist",
    "afterPack: scripts/after-pack.cjs",
  ]) {
    if (!builderCfg.includes(needle)) errors.push(`electron-builder.yml missing required entry: ${needle}`);
  }
}

if (errors.length > 0) {
  console.error("Desktop packaging verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log("OK: Pincullis Desktop packaging configuration, icons, engine staging, UI bundle, and Electron security invariants verified.");
