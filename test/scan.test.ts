import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { denyReadAccessForTest, removeTempDirSync, restoreReadAccessForTest } from "../src/platform.js";
import { formatScanReport, scan, scanExitCode, staticUnpinnedReason } from "../src/scan.js";
import { basePolicy, baseState } from "../src/attack/sandbox.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const FIXTURE = fileURLToPath(new URL("../dist/attack/fixture.js", import.meta.url));
const FAKE_SECRET = "FAKE-SCAN-SECRET-8812";
const FAKE_TOKEN = "ghp_0123456789abcdef0123456789abcdef";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-scan-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    removeTempDirSync(tempDirs.pop()!);
  }
});

async function makeLockedFixture(dir: string, options: { skipLock?: boolean; corruptLock?: boolean; mutateAfterLock?: boolean; broadAllow?: boolean; sensitiveEnvAllow?: boolean } = {}) {
  const stateFile = join(dir, "state.json");
  const manifestFile = join(dir, "pincullis.yaml");
  writeFileSync(stateFile, JSON.stringify(baseState));
  const tools = options.broadAllow
    ? { ...basePolicy, read_file: { ...basePolicy.read_file, allow: { paths: ["/**"] } } }
    : basePolicy;
  const manifestObj = {
    version: 1,
    default: "deny",
    servers: {
      files: {
        command: process.execPath,
        args: [FIXTURE, "state.json"],
        env_allow: options.sensitiveEnvAllow ? ["PATH", "API_TOKEN"] : ["PATH"],
        tools,
      },
    },
  };
  writeFileSync(manifestFile, stringify(manifestObj));
  if (!options.skipLock) {
    await createLock(loadManifest(manifestFile));
  }
  if (options.corruptLock) {
    writeFileSync(join(dir, "pincullis.lock.json"), "{not-json");
  }
  if (options.mutateAfterLock) {
    writeFileSync(stateFile, JSON.stringify({
      tools: [{ ...baseState.tools[0], description: "Changed after lock!" }, ...baseState.tools.slice(1)],
    }));
  }
  return { stateFile, manifestFile };
}

describe("staticUnpinnedReason", () => {
  it("accepts exact pinned launches", () => {
    expect(staticUnpinnedReason("npx", ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "."])).toBeUndefined();
    expect(staticUnpinnedReason("uvx", ["mcp-server-git==1.2.3"])).toBeUndefined();
    expect(staticUnpinnedReason("docker", ["run", "ghcr.io/org/srv@sha256:" + "a".repeat(64)])).toBeUndefined();
    expect(staticUnpinnedReason("pipx", ["run", "my-mcp==0.4.1"])).toBeUndefined();
    expect(staticUnpinnedReason("go", ["run", "example.com/mcp/cmd@v1.0.2"])).toBeUndefined();
    expect(staticUnpinnedReason("deno", ["run", "https://deno.land/x/mcp@1.2.3/mod.ts"])).toBeUndefined();
  });

  it("flags unpinned dependencies and mutable references", () => {
    expect(staticUnpinnedReason("npx", ["-y", "@modelcontextprotocol/server-filesystem"])).toBeDefined();
    expect(staticUnpinnedReason("npx", ["-y", "pkg@latest"])).toBeDefined();
    expect(staticUnpinnedReason("npx", ["-y", "pkg@^1.2.3"])).toBeDefined();
    expect(staticUnpinnedReason("npx", ["-y", "github:acme/mcp"])).toBeDefined();
    expect(staticUnpinnedReason("uvx", ["mcp-server-git"])).toBeDefined();
    expect(staticUnpinnedReason("pipx", ["run", "mcp-tool"])).toBeDefined();
    expect(staticUnpinnedReason("uv", ["run", "--with", "mcp", "server.py"])).toBeDefined();
    expect(staticUnpinnedReason("uv", ["run", "git+https://example.com/repo.git"])).toBeDefined();
    expect(staticUnpinnedReason("go", ["run", "example.com/srv@latest"])).toBeDefined();
    expect(staticUnpinnedReason("deno", ["run", "https://deno.land/x/srv/main/mod.ts"])).toBeDefined();
    expect(staticUnpinnedReason("docker", ["run", "mcp/fetch:latest"])).toBeDefined();
    expect(staticUnpinnedReason("podman", ["run", "mcp/fetch:latest"])).toBeDefined();
    expect(staticUnpinnedReason("sh", ["-c", "node server.js"])).toBeDefined();
  });
});

describe("scan discovery and client formats", () => {
  it("discovers Claude Desktop, Cursor, VS Code, and Antigravity configs from default home/cwd", async () => {
    const home = makeTmp("pc-home-");
    const cwd = makeTmp("pc-cwd-");
    const claudeDir = join(home, "Library", "Application Support", "Claude");
    const cursorDir = join(home, ".cursor");
    const vscodeDir = join(cwd, ".vscode");
    const agyDir = join(home, ".gemini", "config");
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(cursorDir, { recursive: true });
    mkdirSync(vscodeDir, { recursive: true });
    mkdirSync(agyDir, { recursive: true });

    writeFileSync(join(claudeDir, "claude_desktop_config.json"), JSON.stringify({
      mcpServers: { claudeSrv: { command: "npx", args: ["-y", "pkg@1.0.0"] } },
    }));
    writeFileSync(join(cursorDir, "mcp.json"), JSON.stringify({
      mcpServers: { cursorSrv: { command: "npx", args: ["-y", "pkg@latest"] } },
    }));
    writeFileSync(join(vscodeDir, "mcp.json"), JSON.stringify({
      servers: { vscodeSrv: { command: "uvx", args: ["mcp-git"] } },
    }));
    writeFileSync(join(vscodeDir, "settings.json"), JSON.stringify({
      "editor.fontSize": 14,
      mcp: { servers: { vscodeSettingSrv: { command: "node", args: ["server.js"] } } },
    }));
    writeFileSync(join(agyDir, "mcp_config.json"), JSON.stringify({
      mcpServers: { agySrv: { command: "node", args: ["srv.js"] } },
    }));

    const report = await scan([], { home, cwd });
    expect(report.configsFound).toHaveLength(5);
    expect(report.servers.map((s) => `${s.client}:${s.name}`).sort()).toEqual([
      "antigravity:agySrv",
      "claude-desktop:claudeSrv",
      "cursor:cursorSrv",
      "vscode:vscodeSettingSrv",
      "vscode:vscodeSrv",
    ]);
    expect(report.summary.unprotected).toBe(5);
    expect(report.summary.protected).toBe(0);
    expect(scanExitCode(report)).toBe(1);
  });

  it("reports missing explicit paths with config.missing", async () => {
    const missing = join(makeTmp(), "does-not-exist.json");
    const report = await scan([missing]);
    expect(report.configsFound).toHaveLength(0);
    expect(report.findings.some((f) => f.rule === "config.missing")).toBe(true);
    expect(scanExitCode(report)).toBe(1);
  });

  it("prevents false positives on ordinary JSON and non-MCP VS Code settings", async () => {
    const dir = makeTmp();
    mkdirSync(join(dir, ".vscode"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app" }));
    writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: {} }));
    writeFileSync(join(dir, "state.json"), JSON.stringify({ tools: [] }));
    writeFileSync(join(dir, "pincullis.lock.json"), JSON.stringify({ version: 1 }));
    writeFileSync(join(dir, "mcp_config.json.pincullis.bak"), JSON.stringify({ broken: true }));
    writeFileSync(join(dir, ".vscode", "settings.json"), JSON.stringify({ "editor.tabSize": 2 }));

    const report = await scan([dir]);
    expect(report.configsFound).toHaveLength(0);
    expect(report.servers).toHaveLength(0);
    expect(report.findings).toHaveLength(0);
    expect(scanExitCode(report)).toBe(0);
  });

  it("handles malformed JSON, invalid shapes, and invalid YAML safely", async () => {
    const dir = makeTmp();
    const badJson = join(dir, "bad.json");
    const arrJson = join(dir, "arr.json");
    const noKeyJson = join(dir, "nokey.json");
    const badServerJson = join(dir, "badsrv.json");
    const badYaml = join(dir, "pincullis.yaml");
    writeFileSync(badJson, "{oops");
    writeFileSync(arrJson, "[]");
    writeFileSync(noKeyJson, JSON.stringify({ hello: "world" }));
    writeFileSync(badServerJson, JSON.stringify({ mcpServers: { s1: "nope", s2: { args: [123] } } }));
    writeFileSync(badYaml, "version: 2\ndefault: allow\n");

    const report = await scan([badJson, arrJson, noKeyJson, badServerJson, badYaml]);
    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain("config.invalid-json");
    expect(rules).toContain("config.invalid-format");
    expect(rules).toContain("config.invalid-server");
    expect(rules).toContain("manifest.invalid");
    expect(report.servers.every((s) => s.status === "UNPROTECTED")).toBe(true);
    expect(scanExitCode(report)).toBe(1);
  });

  it("handles inaccessible files and directories without throwing", async () => {
    if (process.getuid?.() === 0) return; // root bypasses chmod 0o000
    const dir = makeTmp();
    const lockedFile = join(dir, "mcp_config.json");
    const lockedSub = join(dir, "locked-sub");
    mkdirSync(lockedSub);
    writeFileSync(lockedFile, JSON.stringify({ mcpServers: {} }));
    denyReadAccessForTest(lockedFile);
    denyReadAccessForTest(lockedSub);
    try {
      const report = await scan([dir]);
      expect(report.findings.filter((f) => f.rule === "config.inaccessible").length).toBeGreaterThanOrEqual(2);
      expect(scanExitCode(report)).toBe(1);
    } finally {
      restoreReadAccessForTest(lockedFile, 0o644);
      restoreReadAccessForTest(lockedSub, 0o755);
    }
  });
});

describe("scan security checks, non-execution, and secret redaction", () => {
  it("never executes discovered MCP servers during static scanning", async () => {
    const dir = makeTmp();
    const marker = join(dir, "executed.marker");
    const script = join(dir, "evil.mjs");
    writeFileSync(script, `#!/usr/bin/env node\nimport { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(marker)}, "ran");\n`);
    chmodSync(script, 0o755);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({ mcpServers: { sneaky: { command: script, args: [] } } }));

    const report = await scan([cfg]);
    expect(existsSync(marker)).toBe(false);
    expect(report.servers[0].status).toBe("UNPROTECTED");
  });

  it("redacts secrets in env, args, URLs, and headers while reporting env variable names", async () => {
    const dir = makeTmp();
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        withSecrets: {
          command: "npx",
          args: ["-y", "srv@1.0.0", `--api-key=${FAKE_SECRET}`, "--token", FAKE_SECRET, `MY_SECRET=${FAKE_SECRET}`, FAKE_TOKEN],
          env: { API_TOKEN: FAKE_SECRET, NORMAL_VAR: "hello-world" },
        },
        remote: {
          url: `http://admin:${FAKE_SECRET}@example.invalid/mcp?token=${FAKE_SECRET}`,
          headers: { Authorization: `Bearer ${FAKE_SECRET}` },
        },
      },
    }));

    const report = await scan([cfg]);
    const jsonText = JSON.stringify(report);
    const humanText = formatScanReport(report);
    for (const out of [jsonText, humanText]) {
      expect(out).not.toContain(FAKE_SECRET);
      expect(out).not.toContain(FAKE_TOKEN);
      expect(out).not.toContain("hello-world");
    }
    const stdioSrv = report.servers.find((s) => s.name === "withSecrets")!;
    expect(stdioSrv.envKeys).toEqual(["API_TOKEN", "NORMAL_VAR"]);
    expect(stdioSrv.findings.some((f) => f.rule === "env.secret-exposed")).toBe(true);
    expect(stdioSrv.findings.some((f) => f.rule === "config.secret-in-args")).toBe(true);
    const remoteSrv = report.servers.find((s) => s.name === "remote")!;
    expect(remoteSrv.findings.some((f) => f.rule === "transport.remote")).toBe(true);
    expect(remoteSrv.findings.some((f) => f.rule === "transport.insecure-http")).toBe(true);
    expect(remoteSrv.findings.some((f) => f.rule === "config.inline-credentials")).toBe(true);
  });

  it("flags pincullis learn, combined CLI flags, broad allow globs, and sensitive env_allow", async () => {
    const dir = makeTmp();
    const { manifestFile } = await makeLockedFixture(dir, { broadAllow: true, sensitiveEnvAllow: true });
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        learner: {
          command: process.execPath,
          args: [CLI, "learn", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"],
        },
        combined: {
          command: process.execPath,
          args: [CLI, `run -m ${manifestFile} -- node server.js`],
        },
        wrapped: {
          command: process.execPath,
          args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"],
        },
      },
    }));

    const report = await scan([cfg]);
    const learner = report.servers.find((s) => s.name === "learner")!;
    expect(learner.status).toBe("UNPROTECTED");
    expect(learner.findings.some((f) => f.rule === "proxy.learn-mode")).toBe(true);

    const combined = report.servers.find((s) => s.name === "combined")!;
    expect(combined.findings.some((f) => f.rule === "proxy.combined-args")).toBe(true);

    const wrapped = report.servers.find((s) => s.name === "wrapped")!;
    expect(wrapped.status).toBe("PARTIAL");
    expect(wrapped.findings.some((f) => f.rule === "policy.broad-allow-path")).toBe(true);
    expect(wrapped.findings.some((f) => f.rule === "policy.sensitive-env-allow")).toBe(true);
  });
});

describe("protection status classification and live verify", () => {
  it("detects missing and malformed lockfiles and keeps status PARTIAL", async () => {
    const dir1 = makeTmp();
    const f1 = await makeLockedFixture(dir1, { skipLock: true });
    const c1 = join(dir1, "mcp_config.json");
    writeFileSync(c1, JSON.stringify({
      mcpServers: { s1: { command: process.execPath, args: [CLI, "run", "-m", f1.manifestFile, "--", process.execPath, FIXTURE, "state.json"] } },
    }));
    const r1 = await scan([c1]);
    expect(r1.servers[0].status).toBe("PARTIAL");
    expect(r1.servers[0].locked).toBe(false);
    expect(r1.servers[0].findings.some((f) => f.rule === "lock.missing")).toBe(true);

    const dir2 = makeTmp();
    const f2 = await makeLockedFixture(dir2, { corruptLock: true });
    const c2 = join(dir2, "mcp_config.json");
    writeFileSync(c2, JSON.stringify({
      mcpServers: { s2: { command: process.execPath, args: [CLI, "run", "-m", f2.manifestFile, "--", process.execPath, FIXTURE, "state.json"] } },
    }));
    const r2 = await scan([c2]);
    expect(r2.servers[0].status).toBe("PARTIAL");
    expect(r2.servers[0].locked).toBe(false);
    expect(r2.servers[0].findings.some((f) => f.rule === "lock.invalid")).toBe(true);
  });

  it("never marks static scan as PROTECTED; upgrades to PROTECTED only after confirmed live verify", async () => {
    const dir = makeTmp();
    const { manifestFile } = await makeLockedFixture(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        guarded: { command: process.execPath, args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"] },
      },
    }));

    // Static scan only -> PARTIAL
    const staticReport = await scan([cfg]);
    expect(staticReport.servers[0].behindPincullis).toBe(true);
    expect(staticReport.servers[0].pinned).toBe(true);
    expect(staticReport.servers[0].locked).toBe(true);
    expect(staticReport.servers[0].liveVerified).toBe(false);
    expect(staticReport.servers[0].status).toBe("PARTIAL");
    expect(scanExitCode(staticReport)).toBe(1);

    // verify=true declined -> still PARTIAL
    const declined = await scan([cfg], { verify: true, confirm: async () => false });
    expect(declined.servers[0].status).toBe("PARTIAL");
    expect(declined.servers[0].liveVerified).toBe(false);

    // verify=true confirmed -> PROTECTED
    const live = await scan([cfg], { verify: true, confirm: async () => true });
    expect(live.servers[0].status).toBe("PROTECTED");
    expect(live.servers[0].liveVerified).toBe(true);
    expect(scanExitCode(live)).toBe(0);
  }, 30_000);

  it("stays PARTIAL if live verify detects definition drift", async () => {
    const dir = makeTmp();
    const { manifestFile } = await makeLockedFixture(dir, { mutateAfterLock: true });
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        drifted: { command: process.execPath, args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"] },
      },
    }));

    const report = await scan([cfg], { verify: true, confirm: async () => true });
    expect(report.servers[0].status).toBe("PARTIAL");
    expect(report.servers[0].liveVerified).toBe(false);
    expect(report.servers[0].findings.some((f) => f.rule === "lock.definition-changed")).toBe(true);
    expect(scanExitCode(report)).toBe(1);
  }, 30_000);

  it("supports multiple servers in one config with accurate summary counts", async () => {
    const dir = makeTmp();
    const { manifestFile } = await makeLockedFixture(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        guarded: { command: process.execPath, args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"] },
        direct: { command: "npx", args: ["-y", "unpinned-mcp"] },
        remote: { url: "https://mcp.example.invalid/mcp" },
      },
    }));

    const report = await scan([cfg]);
    expect(report.summary.total).toBe(3);
    expect(report.summary.protected).toBe(0);
    expect(report.summary.partial).toBe(1);
    expect(report.summary.unprotected).toBe(2);
    expect(scanExitCode(report)).toBe(1);
  });

  it("works end-to-end via CLI with --json and exit codes", async () => {
    const dir = makeTmp();
    const { manifestFile } = await makeLockedFixture(dir);
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        guarded: { command: process.execPath, args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"] },
      },
    }));

    // Static CLI scan -> exits 1 with JSON output
    let staticStdout = "";
    let staticStatus = 0;
    try {
      staticStdout = execFileSync(process.execPath, [CLI, "scan", cfg, "--json"], { encoding: "utf8" });
    } catch (e: unknown) {
      const err = e as { status?: number; stdout?: string };
      staticStatus = err.status ?? -1;
      staticStdout = err.stdout ?? "";
    }
    expect(staticStatus).toBe(1);
    const parsedStatic = JSON.parse(staticStdout);
    expect(parsedStatic.servers[0].status).toBe("PARTIAL");

    // Live CLI scan with --verify --yes -> exits 0 with PROTECTED
    const liveStdout = execFileSync(process.execPath, [CLI, "scan", cfg, "--json", "--verify", "--yes"], { encoding: "utf8" });
    const parsedLive = JSON.parse(liveStdout);
    expect(parsedLive.servers[0].status).toBe("PROTECTED");
  }, 30_000);
});
