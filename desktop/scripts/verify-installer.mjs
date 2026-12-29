import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const releaseDirArg = process.argv[2] ?? "desktop/release";
const releaseDir = resolve(releaseDirArg);

if (!existsSync(releaseDir)) {
  console.error(`ERROR: release directory not found: ${releaseDir}`);
  process.exit(1);
}

const entries = readdirSync(releaseDir).filter((f) => !f.startsWith(".")).sort();
const artifacts = [];
for (const name of entries) {
  const full = join(releaseDir, name);
  const st = statSync(full);
  if (!st.isFile()) continue;
  if (/\.(dmg|zip|exe|AppImage|deb)$/i.test(name)) {
    const sha256 = createHash("sha256").update(readFileSync(full)).digest("hex");
    artifacts.push({ name, bytes: st.size, sha256 });
  }
}

if (artifacts.length === 0) {
  console.error(`ERROR: no installer artifacts (.dmg/.zip/.exe/.AppImage/.deb) found in ${releaseDir}`);
  process.exit(1);
}

const checksumLines = artifacts.map((a) => `${a.sha256}  ${a.name}`).join("\n") + "\n";
writeFileSync(join(releaseDir, "SHA256SUMS.txt"), checksumLines, "utf8");

console.log(JSON.stringify({ ok: true, releaseDir, count: artifacts.length, artifacts }, null, 2));
