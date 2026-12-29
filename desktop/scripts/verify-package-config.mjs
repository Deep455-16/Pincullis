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
requireFile("electron/preload.cjs");
requireFile("ui/index.html");
requireFile("ui/styles.css");
requireFile("ui/dist/app.js");
requireFile("ui/dist/api.js");
requireFile("build/icon.svg");
requireFile("build/entitlements.mac.plist");
requireFile("dist/p12.js", repoRoot);
requireFile("dist/cli.js", repoRoot);

if (errors.length === 0) {
  const mainSrc = readFileSync(resolve(desktopRoot, "electron/main.mjs"), "utf8");
  if (!mainSrc.includes("contextIsolation: true")) errors.push("Electron main.mjs must set contextIsolation: true");
  if (!mainSrc.includes("nodeIntegration: false")) errors.push("Electron main.mjs must set nodeIntegration: false");
  if (!mainSrc.includes("sandbox: true")) errors.push("Electron main.mjs must set sandbox: true");
  if (!mainSrc.includes("webSecurity: true")) errors.push("Electron main.mjs must set webSecurity: true");

  const preloadSrc = readFileSync(resolve(desktopRoot, "electron/preload.cjs"), "utf8");
  if (!preloadSrc.includes("contextBridge.exposeInMainWorld")) errors.push("preload.cjs must use contextBridge.exposeInMainWorld");
  if (!preloadSrc.includes("ALLOWED_METHODS")) errors.push("preload.cjs must enforce ALLOWED_METHODS allowlist");

  const builderCfg = readFileSync(resolve(desktopRoot, "electron-builder.yml"), "utf8");
  for (const needle of ["mac:", "win:", "linux:", "hardenedRuntime: true", "nsis:", "dmg", "zip"]) {
    if (!builderCfg.includes(needle)) errors.push(`electron-builder.yml missing required entry: ${needle}`);
  }
}

if (errors.length > 0) {
  console.error("Desktop packaging verification FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log("OK: Pincullis Desktop packaging configuration, UI bundle, and Electron security invariants verified.");
