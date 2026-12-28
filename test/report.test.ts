import { execFileSync, spawn } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { removeTempDirSync, verifyOwnerOnlyPermissions } from "../src/platform.js";
import { connectManagedStdioClient } from "../src/upstream.js";
import { basePolicy, baseState } from "../src/attack/sandbox.js";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { probePlatformSandbox } from "../src/sandbox.js";
import { runRedteamSuite } from "../dist/redteam.js";
import {
  generateReport,
  renderHtmlReport,
  renderJsonReport,
  renderMarkdownReport,
  reportExitCode,
  ReportError,
  sanitizeTextForReport,
  validateReport,
  writeReportFile,
} from "../dist/report.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const FIXTURE = fileURLToPath(new URL("../dist/attack/fixture.js", import.meta.url));
const FAKE_SECRET = "FAKE-REPORT-SECRET-7721";
const FAKE_TOKEN = "ghp_0123456789abcdef0123456789abcdef";
const FIXED_TIME = "2026-12-27T15:00:00.000Z";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-rpt-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    removeTempDirSync(tempDirs.pop()!);
  }
});

let suitePromise: ReturnType<typeof runRedteamSuite> | undefined;
function getSuite() {
  if (!suitePromise) {
    suitePromise = runRedteamSuite().catch((err) => {
      suitePromise = undefined;
      throw err;
    });
  }
  return suitePromise;
}

describe("P5/P6 report schema, formats, and integrity", () => {
  it("generates a valid JSON report v1.1.0 with all 72 attack IDs (54 original + 18 P6), honest P6 status, and all 6 limitations", async () => {
    const dir = makeTmp();
    const suite = await getSuite();
    const sb = probePlatformSandbox({ forceRefresh: true });
    const report = await generateReport({ paths: [dir], home: dir, cwd: dir, generatedAt: FIXED_TIME, redteamReport: suite });

    const jsonText = renderJsonReport(report);
    const parsed = JSON.parse(jsonText);
    const validated = validateReport(parsed);

    expect(validated.schemaVersion).toBe("1.1.0");
    expect(validated.reportId).toMatch(/^rpt-[0-9a-f]{16}$/);
    expect(validated.generatedAt).toBe(FIXED_TIME);
    expect(validated.nonAttributionNotice.toLowerCase()).toContain("cannot identify");
    expect(validated.attackResults).toHaveLength(72);
    expect(new Set(validated.attackResults.map((a) => a.id)).size).toBe(72);
    expect(validated.enforcementHardening.phase).toBe("P6");

    for (const id of ["RT-A01", "RT-B09", "RT-D01"]) {
      const atk = validated.attackResults.find((a) => a.id === id);
      expect(atk?.classification).toBe("PASS");
      expect(atk?.knownLimitation).toBe(false);
      const rem = validated.enforcementHardening.remediations.find((r) => r.id === id);
      expect(rem?.status).toBe("REMEDIATED_VERIFIED");
    }

    const b01 = validated.attackResults.find((a) => a.id === "RT-B01");
    const b01Rem = validated.enforcementHardening.remediations.find((r) => r.id === "RT-B01");
    if (sb.available) {
      expect(b01?.classification).toBe("PASS");
      expect(b01Rem?.status).toBe("REMEDIATED_VERIFIED");
    } else {
      expect(b01?.classification).toBe("NOT_SUPPORTED");
      expect(b01Rem?.status).toBe("PLATFORM_LIMITED");
      const finding = validated.findings.find((f) => f.reproductionReference === "redteam:RT-B01");
      expect(finding?.status).toBe("Open (Platform Limitation)");
    }

    expect(validated.limitations).toHaveLength(6);
    expect(validated.verificationEvidence.evidenceBundleSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(validated.verificationEvidence.missingEvidence.length).toBeGreaterThan(0);
    expect(validated.summary.overallPosture).toBe("PARTIAL");
    expect(reportExitCode(validated, true)).toBe(1);
  }, 180_000);

  it("produces deterministic, byte-identical reports for equivalent inputs and timestamps", async () => {
    const dir = makeTmp();
    const suite = await getSuite();
    const r1 = await generateReport({ paths: [dir], home: dir, cwd: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    const r2 = await generateReport({ paths: [dir], home: dir, cwd: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    expect(r1.reportId).toBe(r2.reportId);
    expect(renderJsonReport(r1)).toBe(renderJsonReport(r2));
    expect(renderMarkdownReport(r1)).toBe(renderMarkdownReport(r2));
    expect(renderHtmlReport(r1)).toBe(renderHtmlReport(r2));
  }, 180_000);

  it("renders complete Markdown and self-contained escaped HTML with zero external scripts", async () => {
    const dir = makeTmp();
    const xssName = `<script>alert(1)</script>" onload="evil()`;
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        [xssName]: { command: "npx", args: ["-y", "pkg@latest", `--api-key=${FAKE_SECRET}`], env: { API_TOKEN: FAKE_SECRET } },
      },
    }));

    const suite = await getSuite();
    const report = await generateReport({ paths: [cfg], home: dir, cwd: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    const md = renderMarkdownReport(report);
    const html = renderHtmlReport(report);

    for (const heading of [
      "## A. Executive Security Summary",
      "## B. MCP Server Inventory",
      "## C. Policy Enforcement and Audit Analysis",
      "## D. Red-Team Results",
      "## E. Vulnerability Register",
      "## F. Verification Evidence",
      "## G. Architectural Limitations",
      "## H. P6 Enforcement Hardening Status",
    ]) {
      expect(md).toContain(heading);
    }
    for (const id of ["RT-A01", "RT-B01", "RT-B09", "RT-D01"]) {
      expect(md).toContain(id);
      expect(html).toContain(id);
    }

    // HTML escaping and strict CSP
    expect(html).toContain(`content="default-src 'none'; style-src 'unsafe-inline'"`);
    expect(html).not.toContain("<script");
    expect(html).not.toContain(`" onload="evil()`);
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain(`src="http`);
    expect(html).not.toContain(`href="http`);

    // Zero secret leakage across all formats
    for (const out of [renderJsonReport(report), md, html]) {
      expect(out).not.toContain(FAKE_SECRET);
      expect(out).not.toContain(FAKE_TOKEN);
    }
  }, 180_000);

  it("handles missing manifests, missing locks, unverified servers, malformed evidence, and audit probing", async () => {
    const dir = makeTmp();
    const marker = join(dir, "never-spawned");
    const script = join(dir, "canary.mjs");
    writeFileSync(script, `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(marker)}, "ran");`);
    const manifestFile = join(dir, "pincullis.yaml");
    const manifestContent = stringify({
      version: 1,
      default: "deny",
      servers: {
        files: {
          command: process.execPath,
          args: [FIXTURE, "state.json"],
          env_allow: ["PATH"],
          tools: basePolicy,
        },
      },
    });
    writeFileSync(join(dir, "state.json"), JSON.stringify(baseState));
    writeFileSync(manifestFile, manifestContent);

    // 1. Missing lockfile reported honestly
    const suite = await getSuite();
    const rNoLock = await generateReport({ paths: [dir], manifestPath: manifestFile, cwd: dir, home: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    expect(rNoLock.verificationEvidence.missingEvidence.some((m) => m.includes("Lockfile missing"))).toBe(true);

    // 2. Missing explicit manifest
    const rMissingManifest = await generateReport({ paths: [dir], manifestPath: join(dir, "absent.yaml"), cwd: dir, home: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    expect(rMissingManifest.findings.some((f) => f.title.includes("Missing or inaccessible Pincullis manifest"))).toBe(true);

    // 3. Valid lock + passive config + audit log with probing, malformed lines, and secret literal
    await createLock(loadManifest(manifestFile));
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: {
        guarded: { command: process.execPath, args: [CLI, "run", "-m", manifestFile, "--", process.execPath, FIXTURE, "state.json"] },
      },
    }));
    const auditFile = join(dir, "pincullis.audit.jsonl");
    writeFileSync(auditFile, [
      JSON.stringify({ timestamp: FIXED_TIME, server: "files", tool: "read_file", decision: "allow", rule: "servers.files.tools.read_file", reason: "all arguments passed" }),
      JSON.stringify({ timestamp: FIXED_TIME, server: "files", tool: "read_file", decision: "block", rule: "servers.files.tools.read_file.path.protected", reason: `path "pincullis.yaml" token=${FAKE_SECRET}` }),
      JSON.stringify({ timestamp: FIXED_TIME, server: "files", tool: "read_file", decision: "block", rule: "servers.files.tools.read_file.deny.paths[0]", reason: `path "~/.ssh/id_rsa"` }),
      JSON.stringify({ timestamp: FIXED_TIME, server: "files", tool: "read_file", decision: "block", rule: "servers.files.tools.read_file.deny.paths[0]", reason: `path "~/.ssh/id_rsa"` }),
      JSON.stringify({ timestamp: FIXED_TIME, server: "files", tool: "read_file", decision: "block", rule: "servers.files.tools.read_file.deny.paths[0]", reason: `path "~/.ssh/id_rsa"` }),
      "{CORRUPT-LINE",
    ].join("\n") + "\n");

    const rFull = await generateReport({ paths: [cfg], auditPath: auditFile, cwd: dir, home: dir, generatedAt: FIXED_TIME, redteamReport: suite });
    expect(existsSync(marker)).toBe(false);
    expect(rFull.serverInventory[0].protectionStatus).toBe("PARTIAL");
    expect(rFull.serverInventory[0].verificationEvidence.level).toBe("STATIC_ONLY");
    expect(rFull.policyEnforcement.auditAnalysis.auditFilesInspected[0].malformedLines).toBe(1);
    const sigKinds = rFull.policyEnforcement.auditAnalysis.probingSignals.map((s) => s.kind);
    expect(sigKinds).toContain("protected-file-attempt");
    expect(sigKinds).toContain("repeated-blocks");
    expect(sigKinds).toContain("secret-path-attempt");
    expect(rFull.policyEnforcement.manifestsEvaluated[0].servers[0].unusedPermissions.some((u) => u.toolName === "fetch")).toBe(true);
    // Manifest must remain unmodified by read-only unused-permission suggestions
    expect(readFileSync(manifestFile, "utf8")).toBe(manifestContent);
    expect(renderJsonReport(rFull)).not.toContain(FAKE_SECRET);
  }, 180_000);

  it("rejects invalid report schemas and attempts to hide unresolved FAIL attacks", async () => {
    const dir = makeTmp();
    const suite = await getSuite();
    const valid = await generateReport({ paths: [dir], home: dir, cwd: dir, generatedAt: FIXED_TIME, redteamReport: suite });

    expect(() => validateReport({ ...valid, schemaVersion: "9.9.9" })).toThrow(ReportError);
    expect(() => validateReport({ ...valid, reportId: "not-valid" })).toThrow(ReportError);
    // Simulate unresolved RT-A01 without an Open finding -> validateReport must reject.
    const hidden = structuredClone(valid);
    hidden.attackResults.find((a) => a.id === "RT-A01")!.classification = "FAIL";
    hidden.findings = hidden.findings.filter((f) => f.reproductionReference !== "redteam:RT-A01");
    expect(() => validateReport(hidden)).toThrow(ReportError);
    expect(sanitizeTextForReport(`Bearer ${FAKE_TOKEN} --secret=${FAKE_SECRET} https://u:${FAKE_SECRET}@h/x?token=${FAKE_SECRET}`)).not.toContain(FAKE_SECRET);
  }, 180_000);

  it("writes reports atomically with 0600 permissions and blocks traversal, symlinks, and protected files", () => {
    const dir = makeTmp();
    const out = join(dir, "report.html");
    const written = writeReportFile(out, "<html>ok</html>");
    expect(written).toBe(out);
    if (process.platform === "win32") expect(verifyOwnerOnlyPermissions(out).ok).toBe(true);
    else expect(lstatSync(out).mode & 0o777).toBe(0o600);

    expect(() => writeReportFile(`${dir}/../escape.json`, "{}")).toThrow(ReportError);
    expect(() => writeReportFile(`${out}\0.html`, "{}")).toThrow(ReportError);
    expect(() => writeReportFile(join(dir, "pincullis.yaml"), "{}")).toThrow(ReportError);
    expect(() => writeReportFile(join(dir, "pincullis.lock.json"), "{}")).toThrow(ReportError);
    expect(() => writeReportFile(join(dir, "pincullis.audit.jsonl"), "{}")).toThrow(ReportError);
    mkdirSync(join(dir, ".pincullis-backups"));
    expect(() => writeReportFile(join(dir, ".pincullis-backups", "out.json"), "{}")).toThrow(ReportError);

    const sym = join(dir, "sym-report.json");
    symlinkSync(out, sym);
    expect(() => writeReportFile(sym, "{}")).toThrow(ReportError);
  });

  it("works end-to-end via CLI for json, markdown, html, --output, and --strict", () => {
    const dir = makeTmp();
    const htmlOut = join(dir, "out.html");
    const jsonText = execFileSync(process.execPath, [CLI, "report", dir, "--format", "json", "--no-suite"], { encoding: "utf8" });
    const parsed = JSON.parse(jsonText);
    expect(validateReport(parsed).schemaVersion).toBe("1.1.0");

    const mdText = execFileSync(process.execPath, [CLI, "report", dir, "--format", "markdown", "--no-suite"], { encoding: "utf8" });
    expect(mdText).toContain("# Pincullis Security Posture Report");

    execFileSync(process.execPath, [CLI, "report", dir, "--format", "html", "--output", htmlOut, "--no-suite"], { encoding: "utf8" });
    if (process.platform === "win32") expect(verifyOwnerOnlyPermissions(htmlOut).ok).toBe(true);
    else expect(lstatSync(htmlOut).mode & 0o777).toBe(0o600);
    expect(readFileSync(htmlOut, "utf8")).toContain("<!DOCTYPE html>");

    let strictExit = 0;
    try {
      execFileSync(process.execPath, [CLI, "report", dir, "--format", "json", "--no-suite", "--strict"], { encoding: "utf8" });
    } catch (e: unknown) {
      strictExit = (e as { status?: number }).status ?? -1;
    }
    expect(strictExit).toBe(1);
  });
});

describe("report & test process/temp-directory lifecycle regressions", () => {
  it("awaits child-process completion before temp-dir cleanup and leaves no orphan", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-rpt-lc-")));
    const marker = join(dir, "done.txt");
    const child = spawn(
      process.execPath,
      ["-e", `import("node:fs").then(({ writeFileSync }) => setTimeout(() => { writeFileSync(${JSON.stringify(marker)}, "ok"); process.exit(0); }, 50))`],
      { cwd: dir, stdio: ["ignore", "pipe", "pipe"] },
    );
    const pid = child.pid!;
    let out = "";
    let err = "";
    child.stdout?.on("data", (c) => { out += String(c); });
    child.stderr?.on("data", (c) => { err += String(c); });
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) => resolve(code));
    });
    child.stdout?.destroy();
    child.stderr?.destroy();
    expect(exitCode).toBe(0);
    expect(err).toBe("");
    expect(out).toBe("");
    expect(readFileSync(marker, "utf8")).toBe("ok");
    expect(() => process.kill(pid, 0)).toThrow();
    removeTempDirSync(dir);
    expect(existsSync(dir)).toBe(false);
  });

  it("cleans up temp dir after child-process failure without leaving orphans", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-rpt-fail-")));
    const child = spawn(
      process.execPath,
      ["-e", "process.stderr.write('boom'); process.exit(7);"],
      { cwd: dir, stdio: ["ignore", "pipe", "pipe"] },
    );
    const pid = child.pid!;
    let err = "";
    child.stderr?.on("data", (c) => { err += String(c); });
    const exitCode = await new Promise<number | null>((resolve) => {
      child.once("close", (code) => resolve(code));
    });
    child.stdout?.destroy();
    child.stderr?.destroy();
    expect(exitCode).toBe(7);
    expect(err).toContain("boom");
    expect(() => process.kill(pid, 0)).toThrow();
    removeTempDirSync(dir);
    expect(existsSync(dir)).toBe(false);
  });

  it("retries transient Windows lock errors (EBUSY/EPERM/ENOTEMPTY) with bounded backoff", () => {
    const dir = makeTmp("pc-rpt-retry-");
    const transientCodes = ["EBUSY", "EPERM", "ENOTEMPTY"];
    let calls = 0;
    const sleeps: number[] = [];
    removeTempDirSync(dir, {
      maxAttempts: 5,
      retryDelayMs: 10,
      sleepFn: (ms) => sleeps.push(ms),
      rmFn: () => {
        calls++;
        if (calls <= transientCodes.length) {
          throw Object.assign(new Error("locked"), { code: transientCodes[calls - 1] });
        }
      },
    });
    expect(calls).toBe(4);
    expect(sleeps).toEqual([10, 20, 30]);
  });

  it("reports persistent cleanup failures visibly instead of suppressing them", () => {
    const dir = makeTmp("pc-rpt-persist-");
    let calls = 0;
    expect(() => removeTempDirSync(dir, {
      maxAttempts: 3,
      retryDelayMs: 5,
      sleepFn: () => {},
      rmFn: () => {
        calls++;
        throw Object.assign(new Error("still locked"), { code: "EBUSY" });
      },
    })).toThrow(/still locked/);
    expect(calls).toBe(3);
  });

  it("refuses to delete paths outside the designated temporary root or without allowed prefix", () => {
    expect(() => removeTempDirSync(process.cwd())).toThrow(/outside designated temporary root/);
    expect(() => removeTempDirSync(join(tmpdir(), "unrelated-dir"))).toThrow(/allowed prefix/);
  });

  it("leaves no orphaned child process after managed MCP connection failure", async () => {
    const dir = makeTmp("pc-rpt-orphan-");
    const pidFile = join(dir, "child.pid");
    const script = join(dir, "die-after-pid.mjs");
    writeFileSync(script, `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setTimeout(() => process.exit(1), 50);`);
    await expect(
      connectManagedStdioClient(
        { command: process.execPath, args: [script], cwd: dir, stderr: "pipe" },
        { name: "orphan-check", version: "1" },
        5_000,
      ),
    ).rejects.toThrow();
    if (existsSync(pidFile)) {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      expect(() => process.kill(pid, 0)).toThrow();
    }
  });
});
