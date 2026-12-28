import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { applyOwnerOnlyPermissions, grantNonOwnerReadForTest, removeTempDirSync, verifyOwnerOnlyPermissions } from "../src/platform.js";
import { basePolicy, baseState } from "../src/attack/sandbox.js";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { canonical } from "../src/pin.js";
import { BACKUP_DIR_NAME, formatProtectResult, parseSafeJsonObject, protect, ProtectError, unprotect } from "../src/protect.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const FIXTURE = fileURLToPath(new URL("../dist/attack/fixture.js", import.meta.url));
const FAKE_SECRET = "FAKE-PROTECT-SECRET-4491";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const tempDirs: string[] = [];
function makeTmp(prefix = "pc-protect-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    removeTempDirSync(tempDirs.pop()!);
  }
});

function writeFixtureState(dir: string, state = baseState): string {
  const stateFile = join(dir, "state.json");
  writeFileSync(stateFile, JSON.stringify(state));
  return stateFile;
}

function writeManifest(dir: string, serverName: string, command: string, args: string[], envAllow = ["PATH"], tools: Record<string, unknown> = basePolicy): string {
  const manifestFile = join(dir, "pincullis.yaml");
  writeFileSync(manifestFile, stringify({
    version: 1,
    default: "deny",
    servers: { [serverName]: { command, args, env_allow: envAllow, tools } },
  }));
  return manifestFile;
}

async function expectProtectRule(fn: () => Promise<unknown>, rule: string): Promise<Error> {
  try {
    await fn();
  } catch (e) {
    expect(e).toBeInstanceOf(ProtectError);
    expect((e as ProtectError).rule).toBe(rule);
    return e as Error;
  }
  throw new Error(`expected ProtectError(${rule}) but call succeeded`);
}

function listBackups(configPath: string): string[] {
  const dir = join(dirname(configPath), BACKUP_DIR_NAME);
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => f.endsWith(".pincullis.bak.json")).sort();
}

describe("protect lifecycle", () => {
  it("protects a single server, creates owner-only gitignored backup, and stays PARTIAL without live verify", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir, env: { API_TOKEN: FAKE_SECRET } },
      },
    }, null, 2));

    const res = await protect({ configPath: cfg, serverName: "files", yes: true });
    expect(res.status).toBe("PARTIAL");
    expect(res.changed).toBe(true);
    expect(res.pinned).toBe(true);
    expect(res.locked).toBe(false);
    expect(res.liveVerified).toBe(false);
    expect(res.manifestCreated).toBe(true);
    expect(res.envKeys).toEqual(["API_TOKEN"]);

    const serialized = JSON.stringify(res) + formatProtectResult(res);
    expect(serialized).not.toContain(FAKE_SECRET);
    expect(readFileSync(res.manifestPath, "utf8")).not.toContain(FAKE_SECRET);

    const backupDir = join(dir, BACKUP_DIR_NAME);
    if (process.platform === "win32") expect(verifyOwnerOnlyPermissions(backupDir).ok).toBe(true);
    else expect(lstatSync(backupDir).mode & 0o777).toBe(0o700);
    expect(readFileSync(join(backupDir, ".gitignore"), "utf8")).toBe("*\n");
    const backups = listBackups(cfg);
    expect(backups).toHaveLength(1);
    const bPath = join(backupDir, backups[0]);
    if (process.platform === "win32") expect(verifyOwnerOnlyPermissions(bPath).ok).toBe(true);
    else expect(lstatSync(bPath).mode & 0o777).toBe(0o600);
    const bJson = JSON.parse(readFileSync(bPath, "utf8"));
    expect(bJson.metadata.pincullisVersion).toBe("0.1.0");
    expect(bJson.metadata.envKeys).toEqual(["API_TOKEN"]);
    expect(JSON.stringify(bJson.metadata)).not.toContain(FAKE_SECRET);
    expect(bJson.metadata.integrityHash).toBeUndefined();
    expect(bJson.integrityHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("reaches PROTECTED when locked and live-verified, and repeated protect is idempotent", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const manifestFile = writeManifest(dir, "files", process.execPath, [FIXTURE, "state.json"]);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir },
      },
    }));

    const first = await protect({ configPath: cfg, serverName: "files", manifestPath: manifestFile, lock: true, yes: true });
    expect(first.status).toBe("PROTECTED");
    expect(first.changed).toBe(true);
    expect(first.locked).toBe(true);
    expect(first.liveVerified).toBe(true);
    expect(listBackups(cfg)).toHaveLength(1);

    const second = await protect({ configPath: cfg, serverName: "files", manifestPath: manifestFile, verify: true, yes: true });
    expect(second.status).toBe("PROTECTED");
    expect(second.changed).toBe(false);
    expect(second.noop).toBe(true);
    expect(listBackups(cfg)).toHaveLength(1);
  });

  it("requires --server when multiple servers exist and preserves unrelated servers and settings", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "settings.json");
    const original = {
      "editor.fontSize": 14,
      theme: "dark",
      mcp: {
        autoStart: true,
        servers: {
          files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir },
          other: { command: "npx", args: ["-y", "other-server@1.2.3"], env: { TOKEN: FAKE_SECRET } },
        },
      },
    };
    writeFileSync(cfg, JSON.stringify(original, null, 2));

    await expectProtectRule(() => protect({ configPath: cfg, yes: true }), "server.ambiguous");

    const res = await protect({ configPath: cfg, serverName: "files", yes: true });
    expect(res.changed).toBe(true);
    const after = JSON.parse(readFileSync(cfg, "utf8"));
    expect(after["editor.fontSize"]).toBe(14);
    expect(after.theme).toBe("dark");
    expect(after.mcp.autoStart).toBe(true);
    expect(after.mcp.servers.other).toEqual(original.mcp.servers.other);
    expect(after.mcp.servers.files.args).toContain("run");
  });

  it("supports VS Code mcp.json servers key and rejects invalid upstream configs", async () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, JSON.stringify({
      servers: {
        unpinned: { command: "npx", args: ["-y", "pkg@latest"] },
        remote: { url: "https://mcp.example.invalid/mcp" },
        broken: { args: ["only-args"] },
        learner: { command: process.execPath, args: [CLI, "learn", "-m", join(dir, "pincullis.yaml"), "--", "node", "s.js"] },
      },
    }));

    await expectProtectRule(() => protect({ configPath: cfg, serverName: "unpinned", yes: true }), "launch.unpinned");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "remote", yes: true }), "transport.unsupported");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "broken", yes: true }), "config.invalid-server");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "learner", yes: true }), "proxy.learn-mode");
  });

  it("rejects missing manifest when required and rejects lockfile mismatch or drift", async () => {
    const dir = makeTmp();
    const stateFile = writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: { files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir } },
    }));

    await expectProtectRule(() => protect({ configPath: cfg, serverName: "files", requireManifest: true, yes: true }), "manifest.missing");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "files", manifestPath: join(dir, "no-dir", "pincullis.yaml"), yes: true }), "manifest.missing");

    const manifestFile = writeManifest(dir, "files", process.execPath, [FIXTURE, "state.json"]);
    await createLock(loadManifest(manifestFile));
    // Mutate tool definition after locking -> --verify must fail closed and leave config untouched.
    writeFileSync(stateFile, JSON.stringify({ tools: [{ ...baseState.tools[0], description: "DRIFTED" }] }));
    const before = readFileSync(cfg, "utf8");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "files", manifestPath: manifestFile, verify: true, yes: true }), "lock.definition-changed");
    expect(readFileSync(cfg, "utf8")).toBe(before);
    expect(listBackups(cfg)).toHaveLength(0);

    // Corrupt lockfile -> lock.invalid
    writeFileSync(join(dir, "pincullis.lock.json"), "{bad");
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "files", manifestPath: manifestFile, yes: true }), "lock.invalid");

    // Lockfile with mismatched launchHash -> lock.mismatch
    writeFileSync(join(dir, "pincullis.lock.json"), JSON.stringify({
      version: 1,
      createdAt: new Date().toISOString(),
      servers: { files: { command: "other", args: [], launchHash: "0".repeat(64), tools: {} } },
    }));
    await expectProtectRule(() => protect({ configPath: cfg, serverName: "files", manifestPath: manifestFile, yes: true }), "lock.mismatch");
  });

  it("rolls back manifest, lock, and backup on failed atomic write or interruption", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    const originalCfg = JSON.stringify({
      mcpServers: { files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir } },
    }, null, 2);
    writeFileSync(cfg, originalCfg);

    // Fail during backup write -> manifest and lock rolled back, config untouched.
    await expect(protect({
      configPath: cfg,
      serverName: "files",
      lock: true,
      yes: true,
      hooks: { beforeBackupWrite: () => { throw new Error("simulated backup failure"); } },
    })).rejects.toThrow("simulated backup failure");
    expect(readFileSync(cfg, "utf8")).toBe(originalCfg);
    expect(existsSync(join(dir, "pincullis.yaml"))).toBe(false);
    expect(existsSync(join(dir, "pincullis.lock.json"))).toBe(false);
    expect(listBackups(cfg)).toHaveLength(0);

    // Fail right before atomic config rename -> temp file cleaned up, backup/manifest/lock rolled back.
    await expect(protect({
      configPath: cfg,
      serverName: "files",
      lock: true,
      yes: true,
      hooks: { beforeConfigRename: () => { throw new Error("simulated rename failure"); } },
    })).rejects.toThrow("simulated rename failure");
    expect(readFileSync(cfg, "utf8")).toBe(originalCfg);
    expect(existsSync(join(dir, "pincullis.yaml"))).toBe(false);
    expect(existsSync(join(dir, "pincullis.lock.json"))).toBe(false);
    expect(listBackups(cfg)).toHaveLength(0);
    expect(readdirSync(dir).filter((f) => f.includes(".pincullis-tmp-"))).toHaveLength(0);
  });
});

describe("unprotect lifecycle", () => {
  it("restores original config cleanly, preserves artifacts, and is idempotent on repeat", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    const original = {
      mcpServers: {
        files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir, env: { API_TOKEN: FAKE_SECRET } },
      },
    };
    writeFileSync(cfg, JSON.stringify(original, null, 2) + "\n");
    writeFileSync(join(dir, "pincullis.audit.jsonl"), "{\"event\":\"test\"}\n");

    const prot = await protect({ configPath: cfg, serverName: "files", lock: true, yes: true });
    expect(prot.status).toBe("PROTECTED");

    const unprot = await unprotect({ configPath: cfg, serverName: "files", yes: true });
    expect(unprot.changed).toBe(true);
    expect(unprot.status).toBe("UNPROTECTED");
    expect(JSON.parse(readFileSync(cfg, "utf8"))).toEqual(original);
    expect(existsSync(prot.manifestPath)).toBe(true);
    expect(existsSync(join(dir, "pincullis.lock.json"))).toBe(true);
    expect(existsSync(join(dir, "pincullis.audit.jsonl"))).toBe(true);
    expect(existsSync(prot.backupPath!)).toBe(true);
    expect(existsSync(unprot.receiptPath!)).toBe(true);
    expect(unprot.diff).not.toContain(FAKE_SECRET);

    // Repeat unprotect -> safe idempotent no-op
    const repeat = await unprotect({ configPath: cfg, serverName: "files", yes: true });
    expect(repeat.changed).toBe(false);
    expect(repeat.noop).toBe(true);
  });

  it("preserves unrelated user edits made after protect while restoring only the targeted server", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    const originalFiles = { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir };
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        files: originalFiles,
        other: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir },
      },
    }, null, 2));

    await protect({ configPath: cfg, serverName: "files", yes: true });
    await protect({ configPath: cfg, serverName: "other", yes: true });

    // User adds a new server and a top-level setting after protect.
    const modified = JSON.parse(readFileSync(cfg, "utf8"));
    modified.customFlag = true;
    modified.mcpServers.brandNew = { command: "npx", args: ["-y", "new@1.0.0"] };
    writeFileSync(cfg, JSON.stringify(modified, null, 2));

    // Unprotecting "files" leaves "other" still protected and keeps user additions.
    await unprotect({ configPath: cfg, serverName: "files", yes: true });
    const after = JSON.parse(readFileSync(cfg, "utf8"));
    expect(after.customFlag).toBe(true);
    expect(after.mcpServers.brandNew).toEqual({ command: "npx", args: ["-y", "new@1.0.0"] });
    expect(after.mcpServers.files).toEqual(originalFiles);
    expect(after.mcpServers.other.args).toContain("run");
  });

  it("fails closed on missing, corrupted, tampered, substituted, and insecure-permission backups", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: { files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir } },
    }, null, 2));

    const prot = await protect({ configPath: cfg, serverName: "files", yes: true });
    const bPath = prot.backupPath!;
    const validRaw = readFileSync(bPath, "utf8");

    // 1. Tampered payload -> backup.tampered
    const tampered = JSON.parse(validRaw);
    tampered.restorePayload.originalServerEntry.command = "/bin/evil";
    writeFileSync(bPath, JSON.stringify(tampered, null, 2));
    chmodSync(bPath, 0o600);
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "backup.tampered");

    // 2. Corrupted JSON -> backup.corrupted
    writeFileSync(bPath, "{not-json");
    chmodSync(bPath, 0o600);
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "backup.corrupted");

    // 3. Substituted backup (valid integrityHash, wrong serverName) -> backup.substituted
    const sub = JSON.parse(validRaw);
    sub.metadata.serverName = "other-server";
    sub.integrityHash = sha256(canonical({ metadata: sub.metadata, restorePayload: sub.restorePayload }));
    writeFileSync(bPath, JSON.stringify(sub, null, 2));
    chmodSync(bPath, 0o600);
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "backup.substituted");

    // 4. Overly permissive backup file -> backup.insecure-permissions
    writeFileSync(bPath, validRaw);
    grantNonOwnerReadForTest(bPath);
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "backup.insecure-permissions");
    applyOwnerOnlyPermissions(bPath, 0o600, false);

    // 5. Missing backup -> backup.missing
    rmSync(bPath);
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "backup.missing");
  });

  it("fails closed on concurrent modification and recovers from interrupted receipt write", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: { files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir } },
    }, null, 2));

    await protect({ configPath: cfg, serverName: "files", yes: true });
    const protectedRaw = readFileSync(cfg, "utf8");

    // Concurrent edit to target server after protect -> refuse to overwrite.
    const edited = JSON.parse(protectedRaw);
    edited.mcpServers.files.args = [...edited.mcpServers.files.args, "--extra"];
    writeFileSync(cfg, JSON.stringify(edited, null, 2));
    await expectProtectRule(() => unprotect({ configPath: cfg, serverName: "files", yes: true }), "config.concurrent-modification");

    // Restore protected config, interrupt before rename -> config still protected.
    writeFileSync(cfg, protectedRaw);
    await expect(unprotect({
      configPath: cfg,
      serverName: "files",
      yes: true,
      hooks: { beforeRestoreRename: () => { throw new Error("simulated restore crash"); } },
    })).rejects.toThrow("simulated restore crash");
    expect(readFileSync(cfg, "utf8")).toBe(protectedRaw);

    // Interrupt right before receipt write -> next unprotect recovers receipt idempotently.
    await expect(unprotect({
      configPath: cfg,
      serverName: "files",
      yes: true,
      hooks: { beforeReceiptWrite: () => { throw new Error("simulated receipt crash"); } },
    })).rejects.toThrow("simulated receipt crash");
    const recovered = await unprotect({ configPath: cfg, serverName: "files", yes: true });
    expect(recovered.noop).toBe(true);
    expect(existsSync(recovered.receiptPath!)).toBe(true);
  });
});

describe("protect/unprotect security safeguards and CLI E2E", () => {
  it("blocks path traversal, symlinks, duplicate keys, unsafe keys, inline secrets, and shell wrappers", async () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const realCfg = join(dir, "mcp_config.json");
    writeFileSync(realCfg, JSON.stringify({
      mcpServers: {
        shSrv: { command: "sh", args: ["-c", "node server.js"] },
        secretArg: { command: "npx", args: ["-y", "srv@1.0.0", `--api-key=${FAKE_SECRET}`] },
        badCtrl: { command: "node\nrm -rf /", args: [] },
      },
    }));

    // Path traversal & NUL byte (use literal "/../" since path.join normalizes it away)
    await expectProtectRule(() => protect({ configPath: `${dir}/../escape.json`, yes: true }), "path.traversal");
    await expectProtectRule(() => protect({ configPath: `${realCfg}\0.json`, yes: true }), "path.traversal");

    // Symlink config file & symlinked backup directory
    const symCfg = join(dir, "sym_mcp_config.json");
    symlinkSync(realCfg, symCfg);
    await expectProtectRule(() => protect({ configPath: symCfg, serverName: "shSrv", yes: true }), "path.symlink");

    // Shell wrapper, inline secret arg, control char command
    await expectProtectRule(() => protect({ configPath: realCfg, serverName: "shSrv", yes: true }), "launch.unpinned");
    const secretErr = await expectProtectRule(() => protect({ configPath: realCfg, serverName: "secretArg", yes: true }), "config.secret-in-args");
    expect(secretErr.message).not.toContain(FAKE_SECRET);
    await expectProtectRule(() => protect({ configPath: realCfg, serverName: "badCtrl", yes: true }), "config.unsafe-command");

    // Duplicate JSON keys & __proto__
    expect(() => parseSafeJsonObject(`{"mcpServers":{"a":{},"a":{}}}`, "dup.json")).toThrow(ProtectError);
    expect(() => parseSafeJsonObject(`{"__proto__":{"polluted":true},"mcpServers":{}}`, "proto.json")).toThrow(ProtectError);

    // Symlinked .pincullis-backups dir
    const d2 = makeTmp();
    writeFixtureState(d2);
    const c2 = join(d2, "mcp_config.json");
    writeFileSync(c2, JSON.stringify({ mcpServers: { files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: d2 } } }));
    const outside = makeTmp();
    symlinkSync(outside, join(d2, BACKUP_DIR_NAME));
    await expectProtectRule(() => protect({ configPath: c2, serverName: "files", yes: true }), "path.symlink");
  });

  it("rejects non-interactive unconfirmed writes and completes full CLI protect -> scan --verify -> unprotect cycle", () => {
    const dir = makeTmp();
    writeFixtureState(dir);
    const cfg = join(dir, "mcp_config.json");
    const original = {
      mcpServers: {
        files: { command: process.execPath, args: [FIXTURE, "state.json"], cwd: dir, env: { API_TOKEN: FAKE_SECRET } },
      },
    };
    writeFileSync(cfg, JSON.stringify(original, null, 2));

    // dry-run leaves config unchanged
    const dryOut = execFileSync(process.execPath, [CLI, "protect", "--config", cfg, "--server", "files", "--dry-run", "--json"], { encoding: "utf8" });
    expect(JSON.parse(dryOut).dryRun).toBe(true);
    expect(dryOut).not.toContain(FAKE_SECRET);
    expect(listBackups(cfg)).toHaveLength(0);

    // non-TTY without --yes exits 1 with confirm.required
    let status = 0;
    let errOut = "";
    try {
      execFileSync(process.execPath, [CLI, "protect", "--config", cfg, "--server", "files", "--json"], { encoding: "utf8" });
    } catch (e: unknown) {
      const err = e as { status?: number; stdout?: string };
      status = err.status ?? -1;
      errOut = err.stdout ?? "";
    }
    expect(status).toBe(1);
    expect(JSON.parse(errOut).rule).toBe("confirm.required");

    // protect --lock -y --json -> PROTECTED
    const protOut = execFileSync(process.execPath, [CLI, "protect", "--config", cfg, "--server", "files", "--lock", "-y", "--json"], { encoding: "utf8" });
    expect(JSON.parse(protOut).status).toBe("PROTECTED");
    expect(protOut).not.toContain(FAKE_SECRET);

    // P2 scan --verify --yes --json confirms PROTECTED while flagging sensitive env_allow name (no secret value leaked)
    let scanOut = "";
    let scanStatus = 0;
    try {
      scanOut = execFileSync(process.execPath, [CLI, "scan", cfg, "--verify", "--yes", "--json"], { encoding: "utf8" });
    } catch (e: unknown) {
      const err = e as { status?: number; stdout?: string };
      scanStatus = err.status ?? -1;
      scanOut = err.stdout ?? "";
    }
    expect(scanStatus).toBe(1);
    expect(scanOut).not.toContain(FAKE_SECRET);
    const parsedScan = JSON.parse(scanOut);
    expect(parsedScan.servers[0].status).toBe("PROTECTED");
    expect(parsedScan.findings.some((f: { rule: string }) => f.rule === "policy.sensitive-env-allow")).toBe(true);

    // unprotect -y --json restores original cleanly
    const unprotOut = execFileSync(process.execPath, [CLI, "unprotect", "--config", cfg, "--server", "files", "-y", "--json"], { encoding: "utf8" });
    expect(JSON.parse(unprotOut).status).toBe("UNPROTECTED");
    expect(unprotOut).not.toContain(FAKE_SECRET);
    expect(JSON.parse(readFileSync(cfg, "utf8"))).toEqual(original);
  }, 30_000);
});
