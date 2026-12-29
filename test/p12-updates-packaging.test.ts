import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateGatewayKeyPair } from "../src/p9/types.js";
import { getUpdateStatus, recordUpdateRollback, stageUpdatePlan, verifyUpdateManifest } from "../src/p12/updates.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-pkg-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Milestone G: Update Manifest Signing, Rollback & Installer Verification", () => {
  it("generates a signed update manifest via CLI script and verifies it cleanly", () => {
    const dir = makeTmp();
    const fakeDmg = join(dir, "Pincullis-0.2.0.dmg");
    writeFileSync(fakeDmg, "fake-installer-bytes");
    const outManifest = join(dir, "update-manifest.json");
    const kp = generateGatewayKeyPair();
    const arch = process.arch === "arm64" ? "arm64" : "x64";

    execFileSync(
      process.execPath,
      [
        resolve(process.cwd(), "desktop/scripts/generate-update-manifest.mjs"),
        "--artifact", fakeDmg,
        "--version", "0.2.0",
        "--url", "https://github.com/Deep455-16/Pincullis/releases/download/v0.2.0/Pincullis-0.2.0.dmg",
        "--platform", process.platform,
        "--arch", arch,
        "--out", outManifest,
      ],
      { env: { ...process.env, PINCULLIS_RELEASE_SIGNING_KEY: kp.privateKeyPem } },
    );

    const raw = readFileSync(outManifest, "utf8");
    const checked = verifyUpdateManifest(raw, kp.publicKeyPem, { currentVersion: "0.1.0", arch });
    expect(checked.verified).toBe(true);
    expect(checked.updateAvailable).toBe(true);

    const plan = stageUpdatePlan(checked);
    expect(plan.targetVersion).toBe("0.2.0");
    expect(plan.requiresUserConsent).toBe(true);

    const rb = recordUpdateRollback("0.2.0", "0.1.0", "startup check failed");
    expect(rb.integrityHash).toMatch(/^[0-9a-f]{64}$/);
    expect(getUpdateStatus({ trustedKeyConfigured: false }).autoUpdateEnabled).toBe(false);
  });

  it("verifies installer artifacts with verify-installer.mjs", () => {
    const dir = makeTmp();
    writeFileSync(join(dir, "Pincullis-0.1.0.dmg"), "installer-data");
    const out = execFileSync(process.execPath, [resolve(process.cwd(), "desktop/scripts/verify-installer.mjs"), dir], { encoding: "utf8" });
    const parsed = JSON.parse(out) as { ok: boolean; count: number; artifacts: Array<{ name: string; sha256: string }> };
    expect(parsed.ok).toBe(true);
    expect(parsed.count).toBe(1);
    expect(parsed.artifacts[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
