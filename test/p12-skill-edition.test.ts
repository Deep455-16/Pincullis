import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
import { checkVersionCompatibility, executeSkillIntent, PincullisSkillManager } from "../src/p12/skill-manager.js";
import { ALLOWED_DESKTOP_METHODS } from "../src/p12/types.js";

const dirs: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "pincullis-skill-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("Pincullis Skill Edition (/pincullis) & Shared Backend Parity", () => {
  it("keeps preload.cjs ALLOWED_METHODS in exact 1:1 parity with ALLOWED_DESKTOP_METHODS", () => {
    const preload = readFileSync(resolve(process.cwd(), "desktop/electron/preload.cjs"), "utf8");
    const match = preload.match(/ALLOWED_METHODS = new Set\(\[([\s\S]*?)\]\);/);
    expect(match).not.toBeNull();
    const preloadMethods = [...match![1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    expect(preloadMethods).toEqual([...ALLOWED_DESKTOP_METHODS]);
    expect(ALLOWED_DESKTOP_METHODS).toContain("inspectServerSecurity");
    expect(ALLOWED_DESKTOP_METHODS).toContain("compareToolDefinitions");
    expect(ALLOWED_DESKTOP_METHODS).toContain("approveToolDefinition");
    expect(ALLOWED_DESKTOP_METHODS).toContain("listToolPins");
    expect(ALLOWED_DESKTOP_METHODS).toContain("getSkillStatus");
    expect(ALLOWED_DESKTOP_METHODS).toContain("installSkill");
    expect(ALLOWED_DESKTOP_METHODS).toContain("removeSkill");
    expect(ALLOWED_DESKTOP_METHODS).toContain("runSkillCommand");
    expect(ALLOWED_DESKTOP_METHODS).toContain("checkVersionCompatibility");
    expect(ALLOWED_DESKTOP_METHODS).toContain("getInterceptionCenter");
    expect(ALLOWED_DESKTOP_METHODS).toContain("resetSettingsToDefaults");
    expect(ALLOWED_DESKTOP_METHODS).toContain("reconcileRegistry");
    expect(ALLOWED_DESKTOP_METHODS).toHaveLength(65);
  });

  it("installs, verifies SHA-256, backs up on reinstall, and removes /pincullis skill safely", () => {
    const home = tempDir();
    const mgr = new PincullisSkillManager({ home });

    const before = mgr.getStatus();
    expect(before.sourceAvailable).toBe(true);
    expect(before.authorizationModel).toBe("shared-gateway-only");
    expect(before.installedCount).toBe(0);

    // Requires explicit confirmation
    expect(() => mgr.install("antigravity", false)).toThrow(/Explicit confirmation/);

    // Install for Antigravity
    const inst = mgr.install("antigravity", true);
    expect(inst.results).toHaveLength(1);
    expect(existsSync(join(inst.results[0].path, "SKILL.md"))).toBe(true);
    expect(existsSync(join(inst.results[0].path, "manifest.json"))).toBe(true);

    const after = mgr.getStatus();
    expect(after.installedCount).toBe(1);
    const ag = after.hosts.find((h) => h.hostId === "antigravity")!;
    expect(ag.installed).toBe(true);
    expect(ag.sha256Match).toBe(true);
    expect(ag.compatible).toBe(true);

    // Reinstall creates backup
    const reinst = mgr.install("antigravity", true);
    expect(reinst.results[0].backupPath).toBeTruthy();
    expect(existsSync(reinst.results[0].backupPath!)).toBe(true);

    // Remove requires confirmation
    expect(() => mgr.remove("antigravity", false)).toThrow(/Explicit confirmation/);
    const rm = mgr.remove("antigravity", true);
    expect(rm.results[0].removed).toBe(true);
    expect(mgr.getStatus().installedCount).toBe(0);
  });

  it("checks semantic version compatibility honestly", () => {
    expect(checkVersionCompatibility({ engineVersion: "0.1.0", desktopVersion: "0.1.0", skillVersion: "0.1.0" }).compatible).toBe(true);
    expect(checkVersionCompatibility({ engineVersion: "0.1.0", minEngineVersion: "0.2.0" }).compatible).toBe(false);
    expect(checkVersionCompatibility({ engineVersion: "1.0.0", desktopVersion: "2.0.0" }).compatible).toBe(false);
  });

  it("executes conversational /pincullis intents through the shared backend and blocks unconfirmed mutations", async () => {
    const home = tempDir();
    const stateDir = tempDir();
    const backend = new PincullisDesktopBackend({ home, stateDir, cwd: home });
    try {
      const statusRes = await executeSkillIntent(backend, "/pincullis status");
      expect(statusRes.ok).toBe(true);
      expect(statusRes.executedVia).toBe("shared-pincullis-backend");
      expect(statusRes.summary).toContain("Gate=");

      const diagRes = await executeSkillIntent(backend, "diagnostics");
      expect(diagRes.intent).toBe("diagnostics");
      expect(diagRes.summary).toContain("Diagnostics:");

      const pinRes = await executeSkillIntent(backend, "pins");
      expect(pinRes.ok).toBe(true);
      expect(pinRes.intent).toBe("list-tool-pins");

      const mutBlocked = await executeSkillIntent(backend, "protect filesystem", { confirm: false });
      expect(mutBlocked.ok).toBe(false);
      expect(mutBlocked.requiresConfirmation).toBe(true);
    } finally {
      await backend.shutdown();
    }
  });
});
