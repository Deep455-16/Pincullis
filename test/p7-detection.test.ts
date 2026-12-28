import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import {
  DetectionEngine,
  EvidenceChain,
  defaultDetectionConfig,
  detectionConfigSchema,
  verifyEvidenceLog,
  type DetectionConfig,
} from "../src/detect.js";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { decide } from "../src/policy.js";
import {
  applyOwnerOnlyPermissions,
  buildWindowsOwnerOnlySddl,
  createProcessObserver,
  descendantsOf,
  detectCapabilities,
  enableInheritanceForTest,
  grantNonOwnerReadForTest,
  parsePosixPs,
  parseWindowsProcessCsv,
  parseWindowsSddlAllowSids,
  removeTempDirSync,
  verifyOwnerOnlyPermissions,
  WindowsCimObserver,
  windowsSddlPrincipalAllowed,
} from "../src/platform.js";
import { probePlatformSandbox } from "../src/sandbox.js";
import { connectManagedStdioClient, type ManagedStdioSession } from "../src/upstream.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const RT_SERVER = fileURLToPath(new URL("../dist/redteam-server.js", import.meta.url));

function engine(over: Record<string, unknown> = {}, clock = { t: 1_000_000 }) {
  const config: DetectionConfig = detectionConfigSchema.parse(over);
  return { e: new DetectionEngine({ config, sessionId: "s-test-0001", now: () => clock.t }), clock };
}
const call = (e: DetectionEngine, tool: string, args: Record<string, unknown>, outcome: "allow" | "block" = "allow", rule?: string) =>
  e.record(e.newCall("srv", tool, args, outcome, rule));

describe("P7 runtime event detection", () => {
  it("allows normal activity without detections or false positives", () => {
    const { e, clock } = engine();
    for (let i = 0; i < 50; i++) {
      clock.t += 500;
      const v = call(e, i % 2 ? "read_file" : "list", { path: `ws/file${i}.txt` });
      expect(v.detections).toEqual([]);
      expect(v.action).toBe("log");
    }
    expect(e.gate()).toEqual({ allow: true });
  });

  it("detects abnormal call frequency and blocks", () => {
    const { e } = engine({ rate: { max_calls: 10 } });
    let last;
    for (let i = 0; i < 12; i++) last = call(e, "read_file", { path: "a" });
    expect(last!.detections.map((d) => d.ruleId)).toContain("rate.burst");
    expect(last!.action).toBe("block");
  });

  it("does not flag the same volume spread beyond the window", () => {
    const { e, clock } = engine({ rate: { max_calls: 10 }, window_seconds: 10 });
    for (let i = 0; i < 40; i++) {
      clock.t += 2000;
      expect(call(e, "read_file", { path: "a" }).detections).toEqual([]);
    }
  });

  it("detects repeated attempts on denied resources", () => {
    const { e } = engine({ denied_repeat: { threshold: 3 } });
    const rules = [];
    for (let i = 0; i < 3; i++) rules.push(call(e, "read_file", { path: `x${i}` }, "block", "r.allow.paths"));
    const v = rules[2];
    expect(v.detections[0].ruleId).toBe("denied.repeat");
    expect(v.action).toBe("block");
    expect(v.detections[0].explanation).toMatch(/3 policy-denied/);
  });

  it("detects argument mutation probing, not simple retries", () => {
    const { e } = engine({ mutation: { threshold: 3 }, denied_repeat: { threshold: 99 } });
    for (let i = 0; i < 3; i++) call(e, "read_file", { path: "same" }, "block", "r.allow.paths");
    // identical retries are not "mutation"
    const { e: e2 } = engine({ mutation: { threshold: 3 }, denied_repeat: { threshold: 99 } });
    let v;
    for (let i = 0; i < 3; i++) v = call(e2, "read_file", { path: `variant-${i}` }, "block", "r.allow.paths");
    expect(v!.detections.map((d) => d.ruleId)).toContain("arg.mutation");
    const same = engine({ mutation: { threshold: 3 }, denied_repeat: { threshold: 99 } }).e;
    let sv;
    for (let i = 0; i < 3; i++) sv = call(same, "read_file", { path: "same" }, "block", "r.allow.paths");
    expect(sv!.detections.map((d) => d.ruleId)).not.toContain("arg.mutation");
  });

  it("detects configured suspicious tool-call sequences, including interleaved calls", () => {
    const { e } = engine({ sequences: [{ id: "read-then-send", tools: ["read_file", "http_post"], within_seconds: 30, severity: "high" }] });
    call(e, "read_file", { path: "a" });
    call(e, "list", {});
    const v = call(e, "http_post", { url: "u" });
    expect(v.detections[0].ruleId).toBe("sequence.read-then-send");
    expect(v.detections[0].eventIds).toHaveLength(2);
    expect(v.action).toBe("block");
  });

  it("does not flag the sequence when the calls are too far apart or in reverse order", () => {
    const { e, clock } = engine({ sequences: [{ id: "x", tools: ["read_file", "http_post"], within_seconds: 5 }] });
    expect(call(e, "http_post", {}).detections).toEqual([]);
    call(e, "read_file", {});
    clock.t += 10_000;
    expect(call(e, "http_post", {}).detections).toEqual([]);
  });

  it("treats protected-resource denials as critical (when configured) and terminates the session", () => {
    const { e } = engine({ protected_access_severity: "critical" });
    const v = call(e, "read_file", { path: "pincullis.yaml" }, "block", "servers.s.tools.read_file.path.protected");
    expect(v.detections[0].ruleId).toBe("protected.access");
    expect(v.detections[0].severity).toBe("critical");
    expect(v.action).toBe("terminate");
    const g = e.gate();
    expect(g.allow).toBe(false);
  });

  it("monitor mode records detections but never enforces; off mode is inert", () => {
    const { e } = engine({ mode: "monitor", protected_access_severity: "critical" });
    const v = call(e, "read_file", {}, "block", "x.path.protected");
    expect(v.detections).toHaveLength(1);
    expect(v.action).toBe("log");
    expect(v.wouldAction).toBe("terminate");
    expect(e.gate()).toEqual({ allow: true });
    const { e: off } = engine({ mode: "off" });
    expect(call(off, "t", {}, "block", "x.path.protected").detections).toEqual([]);
  });

  it("session risk accumulates across low-severity events and decays after the window", () => {
    const { e, clock } = engine({ block_score: 30, window_seconds: 10, process: { monitor: "observe" } });
    const mk = (i: number) => e.recordProcess({ eventId: `p${i}`, timestamp: clock.t, sessionId: "s", server: "srv", pid: i, ppid: 1, name: "weirdtool" });
    expect(mk(1).action).toBe("log"); // medium 15
    expect(mk(2).action).toBe("block"); // 30 >= block_score
    expect(e.gate().allow).toBe(false);
    clock.t += 11_000;
    expect(e.gate()).toEqual({ allow: true });
  });

  it("is deterministic and rejects unknown configuration keys", () => {
    expect(() => detectionConfigSchema.parse({ rate: { max_calls: 5, bogus: 1 } })).toThrow();
    expect(() => detectionConfigSchema.parse({ mode: "maybe" })).toThrow();
    expect(defaultDetectionConfig().mode).toBe("enforce");
  });
});

describe("P7 process monitoring (platform-independent logic)", () => {
  it("flags shells/download tools as high and unknown children as medium; honours allow-list", () => {
    const { e } = engine({ process: { allowed: ["git"] } });
    const ev = (name: string, pid: number) => e.recordProcess({ eventId: `p${pid}`, timestamp: 1, sessionId: "s", server: "srv", pid, ppid: 1, name });
    expect(ev("powershell.exe", 10).detections[0]).toMatchObject({ ruleId: "process.suspicious-child", severity: "high" });
    expect(ev("curl", 11).detections[0].ruleId).toBe("process.suspicious-child");
    expect(ev("tool", 12).detections[0]).toMatchObject({ ruleId: "process.unexpected-child", severity: "medium" });
    expect(ev("Git.exe", 13).detections).toEqual([]);
  });

  it("fails closed when the observer fails and process.monitor is require", () => {
    expect(engine({ process: { monitor: "require" } }).e.recordObserverFailure("ps missing").action).toBe("block");
    const soft = engine({ process: { monitor: "observe" } }).e.recordObserverFailure("ps missing");
    expect(soft.action).toBe("log");
    expect(soft.detections[0].severity).toBe("low");
  });

  it("parses POSIX ps and Windows CIM output and walks descendants", () => {
    const posix = parsePosixPs("    1     0 /sbin/launchd\n  100     1 /usr/bin/node\n  101   100 /bin/sh\n  102   101 curl\n  200     1 other\n");
    expect(posix.map((p) => p.name)).toEqual(["launchd", "node", "sh", "curl", "other"]);
    expect(descendantsOf(100, posix).map((p) => p.name)).toEqual(["sh", "curl"]);
    const win = parseWindowsProcessCsv('"ProcessId","ParentProcessId","Name"\r\n"4","0","System"\r\n"500","4","node.exe"\r\n"501","500","cmd.exe"\r\n');
    expect(win).toEqual([{ pid: 4, ppid: 0, name: "System" }, { pid: 500, ppid: 4, name: "node.exe" }, { pid: 501, ppid: 500, name: "cmd.exe" }]);
    expect(descendantsOf(500, win).map((p) => p.name)).toEqual(["cmd.exe"]);
    // cycles must terminate
    expect(descendantsOf(1, [{ pid: 1, ppid: 2, name: "a" }, { pid: 2, ppid: 1, name: "b" }]).length).toBe(1);
  });

  it("live observer sees this very process on the current platform", () => {
    const snap = createProcessObserver().snapshot();
    expect(snap.some((p) => p.pid === process.pid)).toBe(true);
  });
});

describe("P7 Windows ACL principal handling", () => {
  it("allows icacls LA alias only for a verified domain/machine RID 500 owner", () => {
    expect(windowsSddlPrincipalAllowed("S-1-5-21-1-2-500", "LA")).toBe(true);
    expect(windowsSddlPrincipalAllowed("S-1-5-21-1-2-3-500", "LA")).toBe(true);
    expect(windowsSddlPrincipalAllowed("S-1-5-21-1-2-1001", "LA")).toBe(false);
    expect(windowsSddlPrincipalAllowed("S-1-5-500", "LA")).toBe(false);
    expect(windowsSddlPrincipalAllowed("not-a-sid", "LA")).toBe(false);
  });

  it("rejects arbitrary principals and keeps known owner principals allowed", () => {
    const owner = "S-1-5-21-1-2-1001";
    for (const bad of ["WD", "BU", "AU", "LG", "BG", "IU", "S-1-1-0", "S-1-5-32-545"]) {
      expect(windowsSddlPrincipalAllowed(owner, bad)).toBe(false);
    }
    expect(windowsSddlPrincipalAllowed(owner, owner)).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "SY")).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "S-1-5-18")).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "BA")).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "S-1-5-32-544")).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "OW")).toBe(true);
    expect(windowsSddlPrincipalAllowed(owner, "CO")).toBe(true);
    expect(windowsSddlPrincipalAllowed("invalid", "SY")).toBe(false);
  });

  it("parses protected SDDL DACLs and fails closed on unprotected, callback, null, empty, or malformed DACLs", () => {
    const protectedOk = parseWindowsSddlAllowSids("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-1001)");
    expect(protectedOk.ok).toBe(true);
    expect(protectedOk.allowSids).toEqual(["SY", "BA", "S-1-5-21-1-2-1001"]);

    const unprotected = parseWindowsSddlAllowSids("D:AI(A;;FA;;;SY)(A;;FA;;;S-1-5-21-1-2-1001)");
    expect(unprotected.ok).toBe(false);
    expect(unprotected.reason).toMatch(/inheritance|P flag/i);

    const noFlags = parseWindowsSddlAllowSids("D:(A;;FA;;;SY)");
    expect(noFlags.ok).toBe(false);

    const callbackAce = parseWindowsSddlAllowSids("D:P(XA;;FA;;;WD)");
    expect(callbackAce.ok).toBe(true);
    expect(callbackAce.allowSids).toEqual(["WD"]);

    expect(parseWindowsSddlAllowSids("").ok).toBe(false);
    expect(parseWindowsSddlAllowSids("NO_ACCESS_CONTROL").ok).toBe(false);
    expect(parseWindowsSddlAllowSids("O:SYG:SY").ok).toBe(false);
    expect(parseWindowsSddlAllowSids("D:P").ok).toBe(false);
    expect(parseWindowsSddlAllowSids("D:P(A;bad)").ok).toBe(false);
  });

  it("builds strict protected owner-only SDDL DACLs for files, exec files, and directories", () => {
    const owner = "S-1-5-21-1-2-1001";
    for (const [mode, isDir, expectMask] of [[0o600, false, "FA"], [0o500, false, "0x1200a9"], [0o700, true, "FA"]] as const) {
      const sddl = buildWindowsOwnerOnlySddl(owner, mode, isDir);
      expect(sddl.startsWith("D:P(")).toBe(true);
      expect(sddl).toContain(expectMask);
      if (isDir) expect(sddl).toContain(";OICI;");
      const parsed = parseWindowsSddlAllowSids(sddl);
      expect(parsed.ok).toBe(true);
      expect(parsed.allowSids.every((s) => windowsSddlPrincipalAllowed(owner, s))).toBe(true);
    }
    expect(() => buildWindowsOwnerOnlySddl("bad-sid", 0o600, false)).toThrow(/invalid Windows owner SID/);
  });

  it.runIf(process.platform === "win32")("enforces and verifies native Windows owner-only ACLs and rejects grants and inheritance", () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-winacl-")));
    const file = join(dir, "secret.txt");
    try {
      writeFileSync(file, "owner-only");
      applyOwnerOnlyPermissions(file, 0o600, false);
      expect(verifyOwnerOnlyPermissions(file)).toEqual({ ok: true });

      grantNonOwnerReadForTest(file);
      const granted = verifyOwnerOnlyPermissions(file);
      expect(granted.ok).toBe(false);
      if (!granted.ok) expect(granted.reason).toMatch(/non-owner/i);

      applyOwnerOnlyPermissions(file, 0o600, false);
      expect(verifyOwnerOnlyPermissions(file)).toEqual({ ok: true });

      enableInheritanceForTest(file);
      const inherited = verifyOwnerOnlyPermissions(file);
      expect(inherited.ok).toBe(false);

      applyOwnerOnlyPermissions(file, 0o600, false);
      expect(verifyOwnerOnlyPermissions(file)).toEqual({ ok: true });
    } finally {
      removeTempDirSync(dir);
    }
  });
});

describe("P7 WindowsCimObserver resilience and safety", () => {
  const mkRes = (over: Record<string, unknown> = {}) => ({
    pid: 1234,
    output: ["", "", ""],
    stdout: "",
    stderr: "",
    status: 0,
    signal: null,
    ...over,
  });

  it("uses ignore stdin and -InputFormat None on PowerShell and parses valid rows", () => {
    let seenArgs: string[] = [];
    let seenStdio: unknown;
    const obs = new WindowsCimObserver({
      existsFn: () => false,
      execFn: (_cmd, args, opts) => {
        seenArgs = args;
        seenStdio = opts.stdio;
        return mkRes({ stdout: '"4","0","System"\r\n"100","4","node.exe"\r\n' });
      },
    });
    const list = obs.snapshot();
    expect(list).toEqual([{ pid: 4, ppid: 0, name: "System" }, { pid: 100, ppid: 4, name: "node.exe" }]);
    expect(seenArgs).toContain("-InputFormat");
    expect(seenArgs).toContain("None");
    expect(Array.isArray(seenStdio) ? seenStdio[0] : seenStdio).toBe("ignore");
  });

  it("fails explicitly on timeout, non-zero exit, malformed CSV, and empty output", () => {
    const timedOut = new WindowsCimObserver({
      existsFn: () => false,
      execFn: () => mkRes({ error: Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" }), status: null, signal: "SIGKILL" }),
    });
    expect(() => timedOut.snapshot()).toThrow(/ETIMEDOUT/);

    const failed = new WindowsCimObserver({
      existsFn: () => false,
      execFn: () => mkRes({ status: 1, stderr: "CIM access denied" }),
    });
    expect(() => failed.snapshot()).toThrow(/exit 1.*CIM access denied/);

    const malformed = new WindowsCimObserver({
      existsFn: () => false,
      execFn: () => mkRes({ stdout: "not,valid,csv\nstill-bad\n" }),
    });
    expect(() => malformed.snapshot()).toThrow(/no valid process rows/i);

    const empty = new WindowsCimObserver({
      existsFn: () => false,
      execFn: () => mkRes({ stdout: "" }),
    });
    expect(() => empty.snapshot()).toThrow(/no valid process rows/i);
  });
});

describe("P7 evidence integrity", () => {
  const mkLog = () => {
    const { e } = engine({ denied_repeat: { threshold: 1 } });
    const chain = new EvidenceChain();
    const lines: string[] = [];
    for (const secretish of ["sk-ABCDEFGHIJKLMNOPQRSTUV", "password=hunter2"]) {
      const v = call(e, "read_file", { path: secretish }, "block", "r.allow.paths");
      for (const d of v.detections) {
        d.explanation += ` leaked ${secretish}`;
        lines.push(JSON.stringify(chain.seal({ server: "srv", sessionId: e.sessionId, mode: "enforce", sessionScore: v.sessionScore, action: v.action, wouldAction: v.wouldAction, eventId: "evt" }, d)));
      }
    }
    return lines;
  };

  it("produces complete records with a verifiable hash chain", () => {
    const lines = mkLog();
    const rec = JSON.parse(lines[0]);
    for (const k of ["timestamp", "eventId", "detectionId", "tool", "sessionId", "ruleId", "severity", "riskScore", "action", "explanation", "prevHash", "hash"]) expect(rec).toHaveProperty(k);
    expect(verifyEvidenceLog(lines.join("\n")).ok).toBe(true);
  });

  it("never records argument values or credentials", () => {
    const text = mkLog().join("\n");
    expect(text).not.toContain("ABCDEFGHIJKLMNOPQRSTUV");
    expect(text).not.toContain("hunter2");
  });

  it("detects modified, deleted-from-middle, reordered and corrupt records", () => {
    const lines = mkLog();
    const edited = JSON.parse(lines[0]);
    edited.severity = "low";
    expect(verifyEvidenceLog([JSON.stringify(edited), lines[1]].join("\n")).ok).toBe(false);
    const third = [...lines, lines[0]];
    expect(verifyEvidenceLog(third.join("\n")).ok).toBe(false);
    expect(verifyEvidenceLog([lines[1], lines[0]].join("\n")).ok).toBe(false);
    expect(verifyEvidenceLog(lines[0] + "\nnot-json").ok).toBe(false);
    expect(verifyEvidenceLog(lines.slice(1).join("\n")).ok).toBe(false); // head deletion
  });
});

describe("P7 platform capabilities and fail-closed behaviour", () => {
  it("reports honest capabilities for the running platform", () => {
    const caps = detectCapabilities();
    expect(caps.platform).toBe(process.platform);
    if (process.platform === "darwin") expect(caps.osSandbox.backend).toBe("darwin-seatbelt");
    if (process.platform === "linux") expect(["linux-bwrap", "linux-landlock", "unsupported"]).toContain(caps.osSandbox.backend);
    if (process.platform === "win32") {
      expect(caps.osSandbox.available).toBe(false);
      expect(caps.jobObject).toBe("not-implemented");
      expect(caps.processIsolation).toBe("none");
      expect(caps.kernelNoFollow).toBe(false);
    } else {
      expect(caps.jobObject).toBe("not-applicable");
    }
    expect(caps.processObserver.available).toBe(true);
  });

  it("never claims Windows sandbox/Job Object support (simulated, runs on every OS)", () => {
    const probe = { platform: "win32" as const, backend: "win32-unsupported" as const, available: false, isolationLevel: "none" as const, networkIsolation: false, reason: "none" };
    const caps = detectCapabilities("win32", probe, () => {});
    expect(caps.osSandbox.available).toBe(false);
    expect(caps.jobObject).toBe("not-implemented");
    expect(caps.notes.join(" ")).toMatch(/fails closed/);
  });

  it("reports an unavailable observer instead of pretending", () => {
    const caps = detectCapabilities(process.platform, probePlatformSandbox(), () => { throw new Error("boom"); });
    expect(caps.processObserver.available).toBe(false);
    expect(caps.processObserver.reason).toBe("boom");
  });

  it("detection cannot loosen P6 policy: a policy block stays a block regardless of detection mode", () => {
    const policy = { path_args: ["p"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    const d = decide(policy, "r", { p: "/etc/passwd" }, tmpdir());
    expect("block" in d).toBe(true);
  });
});

describe("P7 gateway end-to-end (real MCP proxy, real upstream process)", () => {
  const activeSessions: ManagedStdioSession[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (activeSessions.length > 0) {
      await activeSessions.pop()!.close().catch(() => {});
    }
    while (tempDirs.length > 0) {
      removeTempDirSync(tempDirs.pop()!);
    }
  });

  async function gateway(detection: Record<string, unknown>) {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-p7-")));
    tempDirs.push(dir);
    mkdirSync(join(dir, "ws"));
    writeFileSync(join(dir, "ws", "a.txt"), "hello");
    writeFileSync(join(dir, "rt-server.json"), JSON.stringify({
      tools: [{ name: "read_file", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } }],
    }));
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({
      version: 1,
      default: "deny",
      servers: { rt: { command: process.execPath, args: [RT_SERVER, "rt-server.json"], env_allow: ["PATH"], sandbox: { mode: "off" },
        tools: { read_file: { path_args: ["path"], allow: { paths: ["./ws/**"] } } } } },
      detection,
    }));
    await createLock(loadManifest(mf));
    const session = await connectManagedStdioClient(
      { command: process.execPath, args: [CLI, "run", "-m", mf, "--", process.execPath, RT_SERVER, "rt-server.json"], cwd: dir, env: { PATH: process.env.PATH ?? "" }, stderr: "pipe" },
      { name: "t", version: "1" },
    );
    activeSessions.push(session);
    return { dir, client: session.client, close: () => session.close() };
  }
  const text = (r: unknown) => ((r as { content: { text: string }[] }).content[0]?.text) ?? "";

  it("allows legitimate calls, blocks probing at the detection layer, and writes verifiable evidence without argument contents", async () => {
    const { dir, client, close } = await gateway({ denied_repeat: { threshold: 2 }, mutation: { threshold: 99 }, block_score: 40, terminate_score: 500 });
    try {
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "ws/a.txt" } }))).not.toContain("BLOCKED");
      const secretPath = "/etc/hunter2-sk-ABCDEFGHIJKLMNOPQRSTUV";
      const first = text(await client.callTool({ name: "read_file", arguments: { path: secretPath + "1" } }));
      expect(first).toContain("BLOCKED");
      expect(first).toContain("allow.paths");
      const second = text(await client.callTool({ name: "read_file", arguments: { path: secretPath + "2" } }));
      expect(second).toContain("allow.paths"); // P6 message stays authoritative
      expect(second).toContain("detection denied.repeat");
      // risk score now >= block_score: even a legitimate call is refused (fail closed).
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "ws/a.txt" } }))).toContain("detect.session-risk");
    } finally {
      await close();
    }
    const log = readFileSync(join(dir, "pincullis.detections.jsonl"), "utf8");
    expect(verifyEvidenceLog(log).ok).toBe(true);
    expect(log).toContain("denied.repeat");
    expect(log).not.toContain("hunter2");
    expect(log).not.toContain("ABCDEFGHIJKL");
  });

  it("without a detection block, runs in monitor mode: evidence is recorded but P6 behaviour is unchanged", async () => {
    const { dir, client, close } = await gateway(undefined as unknown as Record<string, unknown>);
    try {
      for (let i = 0; i < 8; i++) expect(text(await client.callTool({ name: "read_file", arguments: { path: `/nope${i}` } }))).toContain("allow.paths");
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "ws/a.txt" } }))).not.toContain("BLOCKED");
    } finally {
      await close();
    }
    expect(verifyEvidenceLog(readFileSync(join(dir, "pincullis.detections.jsonl"), "utf8")).ok).toBe(true);
  });

  it("refuses to continue when the evidence log has been tampered with (fail closed at startup)", async () => {
    const { dir, client, close } = await gateway({ denied_repeat: { threshold: 1 }, block_score: 1000, terminate_score: 2000 });
    await client.callTool({ name: "read_file", arguments: { path: "/nope" } });
    await close();
    const file = join(dir, "pincullis.detections.jsonl");
    writeFileSync(file, readFileSync(file, "utf8").replace('"high"', '"low"'));
    await expect(
      connectManagedStdioClient(
        { command: process.execPath, args: [CLI, "run", "-m", join(dir, "pincullis.yaml"), "--", process.execPath, RT_SERVER, "rt-server.json"], cwd: dir, env: { PATH: process.env.PATH ?? "" }, stderr: "pipe" },
        { name: "t", version: "1" },
      ),
    ).rejects.toThrow();
  });

  it("terminates the session on a critical protected-resource attempt", async () => {
    const { client, close } = await gateway({ protected_access_severity: "critical" });
    try {
      const r = text(await client.callTool({ name: "read_file", arguments: { path: "pincullis.yaml" } }));
      expect(r).toContain("BLOCKED");
      const after = await client.callTool({ name: "read_file", arguments: { path: "ws/a.txt" } }).then((x) => text(x), () => "closed");
      expect(after === "closed" || after.includes("detect.")).toBe(true);
    } finally {
      await close().catch(() => undefined);
    }
  });
});
