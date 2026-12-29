#!/usr/bin/env node
/**
 * Standalone installer for the Pincullis Skill Edition (/pincullis).
 * Zero external dependencies — runs with Node.js >= 20 or bundled Electron Node.
 */
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = resolve(__dirname, "..");
const MANIFEST_PATH = join(SKILL_ROOT, "manifest.json");
const SKILL_MD_PATH = join(SKILL_ROOT, "SKILL.md");

function parseArgs(argv) {
  const opts = { host: "all", home: homedir(), action: "install", json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--host") opts.host = argv[++i] ?? "all";
    else if (a === "--home") opts.home = argv[++i] ?? homedir();
    else if (a === "--uninstall") opts.action = "uninstall";
    else if (a === "--status") opts.action = "status";
    else if (a === "--json") opts.json = true;
    else if (a === "--help" || a === "-h") opts.action = "help";
  }
  return opts;
}

function sha256File(p) {
  return createHash("sha256").update(readFileSync(p)).digest("hex");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.action === "help") {
    console.log("Usage: node install-skill.mjs [--host all|antigravity|cursor|claude-desktop|vscode] [--home <dir>] [--status|--uninstall] [--json]");
    return;
  }

  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));
  const hosts =
    opts.host === "all"
      ? manifest.supportedHosts
      : manifest.supportedHosts.filter((h) => h.id === opts.host || (opts.host === "claude" && h.id === "claude-desktop"));

  if (hosts.length === 0) {
    throw new Error(`Unsupported host "${opts.host}". Supported: ${manifest.supportedHosts.map((h) => h.id).join(", ")}, all`);
  }

  const results = [];
  for (const h of hosts) {
    const targetDir = join(opts.home, h.skillSubpath);
    const targetMd = join(targetDir, "SKILL.md");
    const targetManifest = join(targetDir, "manifest.json");

    if (opts.action === "status") {
      const installed = existsSync(targetMd) && existsSync(targetManifest);
      let version = null;
      if (installed) {
        try {
          version = JSON.parse(readFileSync(targetManifest, "utf8")).version ?? null;
        } catch {
          version = "invalid";
        }
      }
      results.push({ host: h.id, displayName: h.displayName, installed, version, path: targetDir });
      continue;
    }

    if (opts.action === "uninstall") {
      if (existsSync(targetDir)) {
        rmSync(targetDir, { recursive: true, force: true });
        results.push({ host: h.id, displayName: h.displayName, action: "removed", path: targetDir });
      } else {
        results.push({ host: h.id, displayName: h.displayName, action: "not-installed", path: targetDir });
      }
      continue;
    }

    // Install with backup of existing Pincullis skill directory (never touches unrelated skills).
    let backupPath = null;
    if (existsSync(targetDir)) {
      backupPath = `${targetDir}.backup-${Date.now()}`;
      cpSync(targetDir, backupPath, { recursive: true });
    }
    mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    writeFileSync(targetMd, readFileSync(SKILL_MD_PATH, "utf8"), { mode: 0o600 });
    const installedManifest = {
      ...manifest,
      installedAt: new Date().toISOString(),
      skillSha256: sha256File(SKILL_MD_PATH),
    };
    writeFileSync(targetManifest, JSON.stringify(installedManifest, null, 2) + "\n", { mode: 0o600 });
    results.push({
      host: h.id,
      displayName: h.displayName,
      action: "installed",
      version: manifest.version,
      path: targetDir,
      backupPath,
    });
  }

  if (opts.json) {
    console.log(JSON.stringify({ ok: true, version: manifest.version, action: opts.action, results }, null, 2));
  } else {
    for (const r of results) {
      if (opts.action === "status") {
        console.log(`${r.displayName}: ${r.installed ? `installed (${r.version})` : "not installed"} -> ${r.path}`);
      } else {
        console.log(`${r.displayName}: ${r.action} -> ${r.path}`);
      }
    }
  }
}

try {
  main();
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
