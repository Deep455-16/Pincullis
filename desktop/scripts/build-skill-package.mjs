#!/usr/bin/env node
/**
 * Builds the independently installable Pincullis Skill Edition archives:
 *   - pincullis-skill-<version>.tar.gz
 *   - pincullis-skill-<version>.zip
 * Outputs to desktop/release/ (gitignored) with SHA-256 digests.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..", "..");
const SKILL_SRC = join(REPO_ROOT, "skill", "pincullis");
const OUT_DIR = process.env.PINCULLIS_SKILL_OUT_DIR
  ? resolve(process.env.PINCULLIS_SKILL_OUT_DIR)
  : join(REPO_ROOT, "desktop", "release");

const manifest = JSON.parse(readFileSync(join(SKILL_SRC, "manifest.json"), "utf8"));
const version = manifest.version;
const baseName = `pincullis-skill-${version}`;

mkdirSync(OUT_DIR, { recursive: true });

const tarPath = join(OUT_DIR, `${baseName}.tar.gz`);
const zipPath = join(OUT_DIR, `${baseName}.zip`);
const sumsPath = join(OUT_DIR, `${baseName}.SHA256SUMS.txt`);

if (existsSync(tarPath)) rmSync(tarPath, { force: true });
if (existsSync(zipPath)) rmSync(zipPath, { force: true });

// 1. Build .tar.gz using system tar (macOS, Linux, Windows 10+)
execFileSync("tar", ["-czf", tarPath, "-C", join(REPO_ROOT, "skill"), "pincullis"], {
  stdio: "inherit",
});

// 2. Build .zip (zip on POSIX, Compress-Archive on Windows)
if (process.platform === "win32") {
  execFileSync(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      `Compress-Archive -Path '${SKILL_SRC.replace(/'/g, "''")}' -DestinationPath '${zipPath.replace(/'/g, "''")}' -Force`,
    ],
    { stdio: "inherit" },
  );
} else {
  execFileSync("zip", ["-rq", zipPath, "pincullis"], {
    cwd: join(REPO_ROOT, "skill"),
    stdio: "inherit",
  });
}

const sha256 = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const tarSha = sha256(tarPath);
const zipSha = sha256(zipPath);

writeFileSync(
  sumsPath,
  `${tarSha}  ${baseName}.tar.gz\n${zipSha}  ${baseName}.zip\n`,
  "utf8",
);

console.log(
  JSON.stringify(
    {
      ok: true,
      version,
      artifacts: [
        { name: `${baseName}.tar.gz`, path: tarPath, sha256: tarSha },
        { name: `${baseName}.zip`, path: zipPath, sha256: zipSha },
      ],
      checksums: sumsPath,
    },
    null,
    2,
  ),
);
