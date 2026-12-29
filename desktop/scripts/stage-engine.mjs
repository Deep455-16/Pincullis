import { execFileSync } from "node:child_process";
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, mkdirSync, unlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const desktopRoot = resolve(here, "..");
const repoRoot = resolve(desktopRoot, "..");
const bundleDir = resolve(desktopRoot, "engine-bundle");

const rootDist = resolve(repoRoot, "dist");
const rootPkg = resolve(repoRoot, "package.json");
const rootLock = resolve(repoRoot, "package-lock.json");

if (!existsSync(join(rootDist, "p12.js")) || !existsSync(join(rootDist, "cli.js"))) {
  console.error("ERROR: root dist/ is missing p12.js or cli.js. Run `npm run build` at repo root first.");
  process.exit(1);
}
if (!existsSync(rootPkg) || !existsSync(rootLock)) {
  console.error("ERROR: root package.json or package-lock.json is missing.");
  process.exit(1);
}

// Recreate clean staging directory.
if (existsSync(bundleDir)) {
  rmSync(bundleDir, { recursive: true, force: true });
}
mkdirSync(bundleDir, { recursive: true });

cpSync(rootDist, join(bundleDir, "dist"), { recursive: true });
cpSync(rootPkg, join(bundleDir, "package.json"));
cpSync(rootLock, join(bundleDir, "package-lock.json"));
const skillSrc = resolve(repoRoot, "skill", "pincullis");
if (existsSync(skillSrc)) {
  cpSync(skillSrc, join(bundleDir, "skill", "pincullis"), { recursive: true });
}

// Install production-only dependencies into the staged engine bundle.
const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
execFileSync(
  npmCmd,
  ["ci", "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund"],
  {
    cwd: bundleDir,
    stdio: "inherit",
    shell: process.platform === "win32",
  },
);

// Remove lockfile from the packaged bundle (not needed at runtime).
unlinkSync(join(bundleDir, "package-lock.json"));

// Verify required runtime files and production deps exist.
const requiredPaths = [
  join(bundleDir, "dist", "p12.js"),
  join(bundleDir, "dist", "cli.js"),
  join(bundleDir, "package.json"),
  join(bundleDir, "node_modules", "@modelcontextprotocol", "sdk"),
];
for (const p of requiredPaths) {
  if (!existsSync(p)) {
    console.error(`ERROR: staged engine bundle is missing required path: ${p}`);
    process.exit(1);
  }
}

// Ensure dev-only packages were NOT bundled.
const forbiddenDevPkgs = ["typescript", "vitest", "electron", "electron-builder"];
for (const pkg of forbiddenDevPkgs) {
  const pkgPath = join(bundleDir, "node_modules", pkg);
  if (existsSync(pkgPath)) {
    console.error(`ERROR: dev dependency "${pkg}" was unexpectedly bundled into engine-bundle/node_modules.`);
    process.exit(1);
  }
}

// Scan staged dist/ for accidental developer machine absolute home paths.
const devPathPatterns = [
  /\/Users\/[A-Za-z0-9._-]+\//,
  /[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\/,
];
const violations = [];
function scanDir(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      scanDir(full);
    } else if (/\.(js|mjs|cjs|json)$/i.test(entry.name)) {
      const content = readFileSync(full, "utf8");
      for (const re of devPathPatterns) {
        if (re.test(content)) {
          violations.push(`${full} matched ${re}`);
        }
      }
    }
  }
}
scanDir(join(bundleDir, "dist"));

if (violations.length > 0) {
  console.error("ERROR: staged engine dist/ contains hardcoded developer home paths:");
  for (const v of violations) console.error(`  - ${v}`);
  process.exit(1);
}

console.log(`OK: staged production Pincullis engine bundle at ${bundleDir}`);
