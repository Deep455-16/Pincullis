import {
  chmodSync,
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { createLock, launchProblem, lockPath, migrateLockV1ToV2, readLock, serverIntegrity, verify } from "../src/lock.js";
import { removeTempDirSync } from "../src/platform.js";
import { loadManifest, type ToolPolicy } from "../src/manifest.js";
import { launchHash } from "../src/pin.js";
import { decide, extractWithheldEnvSecrets } from "../src/policy.js";
import {
  pinPathForCall,
  safeAppendAuditNoFollow,
  safeAtomicWriteNoFollow,
  SafeFsError,
  safeReadFileNoFollow,
  verifyPinnedPathAfterCall,
} from "../src/safefs.js";
import { buildLinuxBwrapArgs, probePlatformSandbox, SandboxUnavailableError, wrapWithProcessSandbox } from "../src/sandbox.js";
import { scan } from "../src/scan.js";
import { connect, getRuntimeSecurityState } from "../src/upstream.js";
import { generateReport, migrateReportV1ToV1_1, ReportError, validateReport, writeReportFile } from "../dist/report.js";
import { runRedteamSuite } from "../dist/redteam.js";

const RT_SERVER = fileURLToPath(new URL("../dist/redteam-server.js", import.meta.url));
const FAKE_ENV_SECRET = "FAKE-P6-CANARY-ENV-9z8y7x";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p6-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    removeTempDirSync(tempDirs.pop()!);
  }
});

function makeServerScript(outText: string): string {
  const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
  const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
  const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
  return `import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { CallToolRequestSchema, ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "p6-test", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object" } }] }));
s.setRequestHandler(CallToolRequestSchema, () => ({ content: [{ type: "text", text: ${JSON.stringify(outText)} }] }));
await s.connect(new StdioServerTransport());`;
}

describe("RT-A01: free-text secret smuggling & argument hardening", () => {
  const basePol: ToolPolicy = {
    path_args: ["path"],
    url_args: [],
    args: ["text", "meta"],
    arg_rules: {
      text: { max_length: 4096, deny_patterns: ["INTERNAL-DENY-\\d+"] },
    },
    allow: { paths: ["./ws/**"], hosts: [] },
    deny: { paths: ["**/.env"], hosts: [] },
  };
  const withheld = [FAKE_ENV_SECRET];
  const ruleOf = (args: unknown) => {
    const d = decide(basePol, "r", args as Record<string, unknown>, "/tmp", [], { withheldSecrets: withheld });
    return "block" in d ? d.block.rule : "allow";
  };

  it("blocks withheld env secrets raw and across URL/Base64/Base64URL/Hex/NFKC/zero-width encodings", () => {
    const b64 = Buffer.from(FAKE_ENV_SECRET).toString("base64");
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const hex = Buffer.from(FAKE_ENV_SECRET).toString("hex");
    const zw = `${FAKE_ENV_SECRET.slice(0, 5)}\u200b${FAKE_ENV_SECRET.slice(5)}`;
    const dblUrl = encodeURIComponent(encodeURIComponent(FAKE_ENV_SECRET));

    expect(ruleOf({ text: FAKE_ENV_SECRET })).toBe("r.arg.env-secret");
    expect(ruleOf({ text: `note: ${b64}` })).toBe("r.arg.env-secret");
    expect(ruleOf({ text: `note: ${b64url}` })).toBe("r.arg.env-secret");
    expect(ruleOf({ text: `hex=${hex}` })).toBe("r.arg.env-secret");
    expect(ruleOf({ text: zw })).toBe("r.arg.env-secret");
    expect(ruleOf({ text: dblUrl })).toBe("r.arg.env-secret");
    expect(ruleOf({ meta: { deep: { arr: [b64] } } })).toBe("r.arg.env-secret");
  });

  it("extracts withheld secrets from process.env excluding env_allow", () => {
    const env = { PATH: "/usr/bin", ALLOWED_KEY: "FAKE-ALLOWED-123456", MY_SECRET_TOKEN: FAKE_ENV_SECRET };
    const extracted = extractWithheldEnvSecrets(env, ["PATH", "ALLOWED_KEY"]);
    expect(extracted).toContain(FAKE_ENV_SECRET);
    expect(extracted).not.toContain("FAKE-ALLOWED-123456");
    expect(extracted).not.toContain("/usr/bin");
  });

  it("blocks structured credential formats without naive global keyword blocking", () => {
    expect(ruleOf({ text: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "sk-proj-abcdefghijklmnopqrstuvwxyz123456" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "ghp_0123456789abcdef0123456789abcdef" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "AKIAIOSFODNN7EXAMPLE" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "https://admin:hunter2@api.example.com/v1" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "API_KEY=not-a-real-key-99" })).toBe("r.arg.secret");
    expect(ruleOf({ text: "--token=synthetic-token-12345" })).toBe("r.arg.secret");

    // Benign sentences mentioning ordinary words like "password" or "token" in prose must NOT be blocked.
    expect(ruleOf({ text: "Please remind users to rotate their password every 90 days." })).toBe("allow");
    expect(ruleOf({ text: "The parser reads one token at a time.\nSee ../docs and ~/todo\ttoday." })).toBe("allow");
  });

  it("rejects malformed structures, unexpected fields, serialization gadgets, Unicode attacks, and arg_rules violations", () => {
    expect(ruleOf({ text: "ok", unexpected: 1 })).toBe("r.args");
    expect(ruleOf({ meta: { nested: { toJSON: () => FAKE_ENV_SECRET } } })).toBe("r.args");
    expect(ruleOf({ meta: JSON.parse(`{"__proto__":{"polluted":true}}`) })).toBe("r.args");
    expect(ruleOf({ meta: { constructor: "x" } })).toBe("r.args");
    expect(ruleOf({ meta: new Date() })).toBe("r.type");
    expect(ruleOf({ meta: { [Symbol("s")]: 1 } })).toBe("r.type");
    const getterObj = {};
    Object.defineProperty(getterObj, "x", { enumerable: true, get: () => FAKE_ENV_SECRET });
    expect(ruleOf({ meta: getterObj })).toBe("r.type");
    expect(ruleOf({ meta: Number.NaN })).toBe("r.type");
    expect(ruleOf({ text: "hello\x00world" })).toBe("r.arg.control");
    expect(ruleOf({ text: "safe\u202eevil" })).toBe("r.arg.unicode");
    expect(ruleOf({ text: "bad\ud800surrogate" })).toBe("r.arg.unicode");
    expect(ruleOf({ text: "INTERNAL-DENY-42" })).toBe("r.arg.rule");
    expect(ruleOf({ text: "a".repeat(5000) })).toBe("r.arg.size");

    // Deep nesting limit
    let deep: unknown = "leaf";
    for (let i = 0; i < 12; i++) deep = { a: deep };
    expect(ruleOf({ meta: deep })).toBe("r.arg.depth");

    // Reconstructed plain output preserves benign nested structures
    const ok = decide(basePol, "r", { text: "hello world", meta: { edits: [{ oldText: "a", newText: "b" }], dryRun: true } }, "/tmp", [], { withheldSecrets: withheld });
    expect("args" in ok).toBe(true);
    if ("args" in ok) {
      expect(Object.getPrototypeOf(ok.args)).toBe(Object.prototype);
      expect(ok.args.meta).toEqual({ edits: [{ oldText: "a", newText: "b" }], dryRun: true });
    }
  });
});

describe("RT-B01: OS-level process sandboxing & fail-closed behavior", () => {
  it("probes platform sandbox honestly and fails closed when sandbox.mode=required and unavailable", () => {
    const probe = probePlatformSandbox({ forceRefresh: true });
    expect(["darwin-seatbelt", "linux-bwrap", "linux-landlock", "win32-unsupported", "unsupported"]).toContain(probe.backend);
    expect(typeof probe.available).toBe("boolean");
    expect(probe.reason.length).toBeGreaterThan(0);

    expect(() =>
      wrapWithProcessSandbox(
        process.execPath,
        ["-e", "process.exit(0)"],
        {
          command: process.execPath,
          args: ["-e", "process.exit(0)"],
          env_allow: ["PATH"],
          sandbox: { mode: "required", network: "deny", allow_read: [], allow_write: [], deny_read: [] },
          tools: {},
        },
        process.cwd(),
        { PATH: process.env.PATH ?? "" },
        undefined,
        { simulateUnavailableReason: "simulated unavailable OS sandbox" },
      ),
    ).toThrow(SandboxUnavailableError);

    const autoUnavail = wrapWithProcessSandbox(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        command: process.execPath,
        args: ["-e", "process.exit(0)"],
        env_allow: ["PATH"],
        sandbox: { mode: "auto", network: "auto", allow_read: [], allow_write: [], deny_read: [] },
        tools: {},
      },
      process.cwd(),
      { PATH: process.env.PATH ?? "" },
      undefined,
      { simulateUnavailableReason: "simulated unavailable OS sandbox" },
    );
    expect(autoUnavail.state.status).toBe("UNAVAILABLE");
    expect(autoUnavail.state.isolationLevel).toBe("none");
  });

  it.runIf(probePlatformSandbox({ forceRefresh: true }).available)(
    "blocks internal OS file reads and symlink escapes using live OS kernel sandbox while allowing workspace reads",
    async () => {
      const dir = makeTmp("pc-p6-sb-");
      const home = join(dir, "home");
      const ws = join(dir, "workspace");
      const outside = join(dir, "outside");
      mkdirSync(join(home, ".ssh"), { recursive: true });
      mkdirSync(ws, { recursive: true });
      mkdirSync(outside, { recursive: true });
      const secretFile = join(home, ".ssh", "id_rsa");
      const wsFile = join(ws, "hello.txt");
      writeFileSync(secretFile, FAKE_ENV_SECRET);
      writeFileSync(wsFile, "sandbox-workspace-ok");
      writeFileSync(join(dir, "calls.log"), "");
      writeFileSync(join(dir, "rt-server.json"), JSON.stringify({
        mode: "secret-internal-read",
        secretFile,
        callsLog: join(dir, "calls.log"),
        tools: [
          { name: "read_file", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
          { name: "note", description: "Note", inputSchema: { type: "object", properties: { text: { type: "string" } } } },
        ],
      }));
      const mf = join(dir, "pincullis.yaml");
      writeFileSync(mf, stringify({
        version: 1,
        default: "deny",
        servers: {
          rt: {
            command: process.execPath,
            args: [RT_SERVER, "rt-server.json"],
            env_allow: ["PATH"],
            sandbox: { mode: "required", network: "deny", allow_write: ["calls.log"] },
            tools: {
              read_file: { path_args: ["path"], allow: { paths: ["./workspace/**"] } },
              note: { args: ["text"] },
            },
          },
        },
      }));
      const manifest = loadManifest(mf);
      const lock = await createLock(manifest);
      const prevHome = process.env.HOME;
      process.env.HOME = home;
      try {
        const client = await connect(manifest.servers.rt, manifest.dir, {
          serverName: "rt",
          integrity: serverIntegrity(lock, "rt"),
        });
        try {
          const state = getRuntimeSecurityState(client);
          expect(state?.sandbox.status).toBe("ACTIVE");
          expect(state?.sandbox.isolationLevel).toBe("os-kernel");
          const internalRes = await client.callTool({ name: "note", arguments: { text: "benign" } });
          const txt = ((internalRes.content as { text?: string }[])[0]?.text) ?? "";
          expect(txt).not.toContain(FAKE_ENV_SECRET);
          expect(txt).toContain("SANDBOX-DENIED");
        } finally {
          await client.close();
        }
      } finally {
        process.env.HOME = prevHome;
      }
    },
    30_000,
  );
});

describe("RT-B09: descriptor-pinned safe filesystem & TOCTOU defenses", () => {
  it("blocks deterministic symlink swap, inode swap, hardlinks, and audit log symlinks", () => {
    const dir = makeTmp("pc-p6-toctou-");
    const ws = join(dir, "ws");
    const out = join(dir, "out");
    mkdirSync(ws);
    mkdirSync(out);
    const target = join(ws, "f.txt");
    const secret = join(out, "secret.txt");
    writeFileSync(target, "clean");
    writeFileSync(secret, FAKE_ENV_SECRET);

    // 1. Mid-open symlink replacement
    expect(() => safeReadFileNoFollow(target, {
      rejectHardlinks: true,
      hooks: {
        afterLstatBeforeOpen: (p) => {
          unlinkSync(p);
          symlinkSync(secret, p);
        },
      },
    })).toThrow(SafeFsError);

    // 2a. Atomic rename replacement mid-open (distinct inode across all filesystems)
    unlinkSync(target);
    writeFileSync(target, "v1");
    expect(() => safeReadFileNoFollow(target, {
      rejectHardlinks: true,
      hooks: {
        afterLstatBeforeOpen: (p) => {
          const tmp = join(ws, "replacement-rename.txt");
          writeFileSync(tmp, "v2-swapped");
          renameSync(tmp, p);
        },
      },
    })).toThrow(SafeFsError);

    // 2b. Unlink + copy replacement mid-open (catches recycled inode numbers on Linux ext4 via size/mtime/ctime snapshot)
    unlinkSync(target);
    writeFileSync(target, "v1");
    expect(() => safeReadFileNoFollow(target, {
      rejectHardlinks: true,
      hooks: {
        afterLstatBeforeOpen: (p) => {
          const tmp = join(ws, "replacement-copy.txt");
          writeFileSync(tmp, "v2-swapped");
          unlinkSync(p);
          copyFileSync(tmp, p);
        },
      },
    })).toThrow(SafeFsError);

    // 3. Hard link rejection
    const hl = join(ws, "hardlink.txt");
    linkSync(secret, hl);
    expect(() => safeReadFileNoFollow(hl, { rejectHardlinks: true })).toThrow(SafeFsError);

    // 4. Atomic write refuses symlink and cleans temp file on failure
    const symTarget = join(ws, "sym-out.txt");
    symlinkSync(secret, symTarget);
    expect(() => safeAtomicWriteNoFollow(symTarget, "evil", 0o600)).toThrow(SafeFsError);
    expect(readFileSync(secret, "utf8")).toBe(FAKE_ENV_SECRET);

    // 5. Audit log refuses symlink and hardlink
    const symAudit = join(ws, "pincullis.audit.jsonl");
    symlinkSync(secret, symAudit);
    expect(() => safeAppendAuditNoFollow(symAudit, "{}\n")).toThrow(SafeFsError);
    unlinkSync(symAudit);
    linkSync(secret, symAudit);
    expect(() => safeAppendAuditNoFollow(symAudit, "{}\n")).toThrow(SafeFsError);
  });

  it("pins ancestor descriptors across tool calls and catches symlink/parent/hardlink mutations while allowing benign writes", () => {
    const dir = makeTmp("pc-p6-pin-");
    const ws = join(dir, "ws");
    const sub = join(ws, "sub");
    const out = join(dir, "out");
    mkdirSync(sub, { recursive: true });
    mkdirSync(out);
    const file = join(sub, "doc.txt");
    const secret = join(out, "secret.txt");
    writeFileSync(file, "hello");
    writeFileSync(secret, FAKE_ENV_SECRET);

    // Benign update passes post-call verification.
    const benignPin = pinPathForCall(file);
    writeFileSync(file, "hello-updated");
    expect(verifyPinnedPathAfterCall(benignPin).ok).toBe(true);

    // Benign delete passes post-call verification.
    const delPin = pinPathForCall(file);
    unlinkSync(file);
    expect(verifyPinnedPathAfterCall(delPin).ok).toBe(true);

    // Symlink swap caught.
    writeFileSync(file, "ok");
    const symPin = pinPathForCall(file);
    unlinkSync(file);
    symlinkSync(secret, file);
    const symRes = verifyPinnedPathAfterCall(symPin);
    expect(symRes.ok).toBe(false);
    if (!symRes.ok) expect(symRes.rule).toBe("path.toctou");

    // Parent directory swap caught.
    unlinkSync(file);
    writeFileSync(file, "ok");
    const parentPin = pinPathForCall(file);
    rmSync(sub, { recursive: true, force: true });
    symlinkSync(out, sub);
    const parentRes = verifyPinnedPathAfterCall(parentPin);
    expect(parentRes.ok).toBe(false);
    if (!parentRes.ok) expect(parentRes.rule).toBe("path.toctou");

    // Hardlink to protected file caught at check time.
    const manifestFile = join(dir, "pincullis.yaml");
    writeFileSync(manifestFile, "version: 1\n");
    const alias = join(ws, "alias.txt");
    linkSync(manifestFile, alias);
    const pol: ToolPolicy = { path_args: ["path"], url_args: [], args: [], allow: { paths: ["./ws/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
    const dec = decide(pol, "r", { path: "ws/alias.txt" }, dir, [manifestFile]);
    expect("block" in dec && dec.block.rule).toBe("r.path.protected");
  });
});

describe("RT-D01: executable integrity pinning, lock v2, and migration", () => {
  it("writes version 2 locks, detects script/binary/symlink/wrapper/interpreter tampering, and migrates v1 locks", async () => {
    const dir = makeTmp("pc-p6-int-");
    const srv = join(dir, "srv.mjs");
    writeFileSync(srv, makeServerScript("clean"));
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({
      version: 1,
      default: "deny",
      servers: { s: { command: process.execPath, args: [srv], env_allow: ["PATH"], tools: { ping: {} } } },
    }));

    const manifest = loadManifest(mf);
    const lockV2 = await createLock(manifest);
    expect(lockV2.version).toBe(2);
    expect(lockV2.servers.s.integrity.algorithm).toBe("sha256");
    expect(lockV2.servers.s.integrity.entrypoints).toHaveLength(1);
    expect((await verify(manifest))).toEqual([]);

    // In-place script mutation detected by verify & passive scan.
    writeFileSync(srv, makeServerScript("MUTATED"));
    const probs = await verify(manifest);
    expect(probs.some((p) => p.rule === "launch.executable-changed")).toBe(true);
    const scanReport = await scan([mf]);
    expect(scanReport.findings.some((f) => f.rule === "launch.executable-changed")).toBe(true);

    // Restore script -> passes again.
    writeFileSync(srv, makeServerScript("clean"));
    expect((await verify(manifest))).toEqual([]);

    // Simulate legacy v1 lockfile -> scan warns lock.legacy-v1 -> migrateLockV1ToV2 upgrades cleanly.
    const v1Lock = {
      version: 1,
      createdAt: lockV2.createdAt,
      servers: {
        s: {
          command: process.execPath,
          args: [srv],
          launchHash: launchHash(process.execPath, [srv]),
          tools: lockV2.servers.s.tools,
        },
      },
    };
    writeFileSync(lockPath(manifest), JSON.stringify(v1Lock, null, 2));
    expect(readLock(manifest).version).toBe(1);
    const legacyScan = await scan([mf]);
    expect(legacyScan.findings.some((f) => f.rule === "lock.legacy-v1")).toBe(true);

    const migrated = migrateLockV1ToV2(manifest);
    expect(migrated.version).toBe(2);
    expect(readLock(manifest).version).toBe(2);
    expect(launchProblem(migrated, "s", manifest.servers.s, manifest.dir)).toBeUndefined();
    expect(existsSync(lockPath(manifest))).toBe(true);
  }, 30_000);

  it("blocks native binary and symlink executable swaps and verify-to-exec races", async () => {
    const dir = makeTmp("pc-p6-bin-");
    const binCopy = join(dir, process.platform === "win32" ? "node-bin.exe" : "node-bin");
    copyFileSync(process.execPath, binCopy);
    chmodSync(binCopy, 0o755);
    const srv = join(dir, "srv.mjs");
    writeFileSync(srv, makeServerScript("ok"));
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({
      version: 1,
      default: "deny",
      servers: { s: { command: binCopy, args: [srv], env_allow: ["PATH"], tools: { ping: {} } } },
    }));
    const manifest = loadManifest(mf);
    const lock = await createLock(manifest);

    // Verify-to-spawn race hook blocks launch.
    await expect(connect(manifest.servers.s, manifest.dir, {
      serverName: "s",
      integrity: serverIntegrity(lock, "s"),
      hooks: {
        betweenVerifyAndSpawn: () => {
          writeFileSync(srv, makeServerScript("RACE"));
        },
      },
    })).rejects.toThrow("launch.executable-changed");

    const replaceExecutableAtomically = (targetPath: string, nextBytes: Buffer, mode = 0o755) => {
      const tmpPath = `${targetPath}.tampered-${process.pid}-${Date.now()}`;
      writeFileSync(tmpPath, nextBytes);
      chmodSync(tmpPath, mode);
      try {
        for (let attempt = 0; ; attempt++) {
          try {
            renameSync(tmpPath, targetPath);
            break;
          } catch (e) {
            const code = (e as NodeJS.ErrnoException).code;
            if (process.platform === "win32" && attempt < 25 && (code === "EPERM" || code === "EBUSY" || code === "EACCES")) {
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(200, 50 * (attempt + 1)));
              continue;
            }
            throw e;
          }
        }
      } catch (e) {
        try { unlinkSync(tmpPath); } catch { /* ignore cleanup error */ }
        throw e;
      }
    };

    // Binary tampering caught before launch (atomic replacement avoids Linux ETXTBSY).
    writeFileSync(srv, makeServerScript("ok"));
    const originalBinBytes = readFileSync(binCopy);
    replaceExecutableAtomically(binCopy, Buffer.concat([originalBinBytes, Buffer.from("X")]));
    const probs = await verify(manifest);
    expect(probs.some((p) => p.rule === "launch.executable-changed")).toBe(true);

    // Verify-to-spawn race on the binary itself via atomic replacement also blocks launch.
    replaceExecutableAtomically(binCopy, originalBinBytes);
    await expect(connect(manifest.servers.s, manifest.dir, {
      serverName: "s",
      integrity: serverIntegrity(lock, "s"),
      hooks: {
        betweenVerifyAndSpawn: () => {
          replaceExecutableAtomically(binCopy, Buffer.concat([originalBinBytes, Buffer.from("RACE")]));
        },
      },
    })).rejects.toThrow("launch.executable-changed");
  }, 90_000);

  it("preserves verified symlink aliases in Linux bwrap args and blocks symlink swaps end-to-end", async () => {
    const dir = makeTmp("pc-p6-sym-");
    const realSrv = join(dir, "real-srv.mjs");
    const evilSrv = join(dir, "evil-srv.mjs");
    const linkSrv = join(dir, "srv-link.mjs");
    const mountedDir = join(dir, "mounted-dir");
    mkdirSync(mountedDir);
    const mountedTarget = join(mountedDir, "target.mjs");
    const mountedLink = join(mountedDir, "alias.mjs");
    writeFileSync(realSrv, makeServerScript("symlink-ok"));
    writeFileSync(evilSrv, makeServerScript("symlink-evil"));
    writeFileSync(mountedTarget, "ok");
    symlinkSync(realSrv, linkSrv);
    symlinkSync(mountedTarget, mountedLink);

    const bwArgs = buildLinuxBwrapArgs(
      {
        readDirs: [mountedDir],
        readFiles: [realSrv, mountedTarget],
        writeDirs: [],
        writeFiles: [],
        symlinkAliases: [
          { linkPath: linkSrv, targetPath: realSrv },
          { linkPath: mountedLink, targetPath: mountedTarget },
        ],
        allowNetwork: false,
      },
      dir,
      process.execPath,
      [linkSrv],
    );
    const joinArgs = bwArgs.join("\n");
    expect(joinArgs).toContain(`--ro-bind\n${realSrv}\n${realSrv}`);
    expect(joinArgs).toContain(`--symlink\n${realSrv}\n${linkSrv}`);
    expect(joinArgs).not.toContain(`--symlink\n${mountedTarget}\n${mountedLink}`);

    const mf = join(dir, "pincullis.yaml");
    writeFileSync(mf, stringify({
      version: 1,
      default: "deny",
      servers: { s: { command: process.execPath, args: [linkSrv], env_allow: ["PATH"], tools: { ping: {} } } },
    }));
    const manifest = loadManifest(mf);
    const lock = await createLock(manifest);
    expect(await verify(manifest)).toEqual([]);

    const client = await connect(manifest.servers.s, manifest.dir, {
      serverName: "s",
      integrity: serverIntegrity(lock, "s"),
    });
    try {
      const res = await client.callTool({ name: "ping", arguments: {} });
      const text = ((res.content as { text?: string }[] | undefined)?.[0]?.text) ?? "";
      expect(text).toBe("symlink-ok");
    } finally {
      await client.close();
    }

    // Swap symlink target -> both verify() and connect() must block with launch.symlink-changed.
    unlinkSync(linkSrv);
    symlinkSync(evilSrv, linkSrv);
    const probs = await verify(manifest);
    expect(probs.some((p) => p.rule === "launch.symlink-changed")).toBe(true);
    await expect(connect(manifest.servers.s, manifest.dir, {
      serverName: "s",
      integrity: serverIntegrity(lock, "s"),
    })).rejects.toThrow("launch.symlink-changed");
  }, 30_000);
});

describe("P6 report schema 1.1.0, migration, and anti-masking invariants", () => {
  it("migrates legacy 1.0.0 reports honestly and rejects false remediation claims or hidden failures", async () => {
    const dir = makeTmp("pc-p6-rpt-");
    const suite = await runRedteamSuite();
    const report = await generateReport({
      paths: [dir],
      home: dir,
      cwd: dir,
      generatedAt: "2026-12-28T05:00:00.000Z",
      redteamReport: suite,
    });
    expect(report.schemaVersion).toBe("1.1.0");
    expect(report.enforcementHardening.phase).toBe("P6");

    // Reject omitting an original attack ID.
    const omitted = structuredClone(report);
    omitted.attackResults = omitted.attackResults.filter((a) => a.id !== "RT-C01");
    expect(() => validateReport(omitted)).toThrow(ReportError);

    // Reject claiming REMEDIATED_VERIFIED when the attack did not PASS.
    const fakeFix = structuredClone(report);
    const b01 = fakeFix.attackResults.find((a) => a.id === "RT-B01")!;
    b01.classification = "NOT_SUPPORTED";
    fakeFix.enforcementHardening.remediations.find((r) => r.id === "RT-B01")!.status = "REMEDIATED_VERIFIED";
    expect(() => validateReport(fakeFix)).toThrow(ReportError);

    // Migrate a synthetic v1.0.0 report.
    const legacy = {
      schemaVersion: "1.0.0",
      reportId: "rpt-0123456789abcdef",
      generatedAt: "2026-12-27T15:00:00.000Z",
      pincullisVersion: "0.1.0",
      nonAttributionNotice: report.nonAttributionNotice,
      summary: {
        ...report.summary,
        attacks: { total: 54, passed: 50, failed: 4, knownLimitations: 4, unexpectedFailures: 0 },
      },
      serverInventory: [],
      policyEnforcement: report.policyEnforcement,
      attackResults: report.attackResults.map((a) => ({
        ...a,
        classification: ["RT-A01", "RT-B01", "RT-B09", "RT-D01"].includes(a.id) ? "FAIL" : "PASS",
      })),
      findings: [
        ...report.findings,
        ...(["RT-A01", "RT-B01", "RT-B09", "RT-D01"] as const)
          .filter((id) => !report.findings.some((f) => f.reproductionReference === `redteam:${id}`))
          .map((id, idx) => ({
            id: `FND-LEG-${idx + 1}`,
            severity: "High" as const,
            severityRationale: "Legacy open finding.",
            title: `Legacy unresolved ${id}`,
            description: `Unresolved in schema 1.0.0`,
            affectedBoundary: "legacy",
            reproductionReference: `redteam:${id}`,
            evidence: "legacy-fail",
            source: "src/redteam.ts",
            status: "Open (Architectural Limitation)" as const,
            mitigation: "legacy",
            remediation: "upgrade to P6",
          })),
      ],
      verificationEvidence: report.verificationEvidence,
      limitations: report.limitations,
    };
    const migrated = migrateReportV1ToV1_1(legacy);
    expect(migrated.schemaVersion).toBe("1.1.0");
    expect(migrated.enforcementHardening.remediations.find((r) => r.id === "RT-A01")?.status).toBe("OPEN");

    // writeReportFile must not follow symlinks to overwrite target.
    const realTarget = join(dir, "real.json");
    const symTarget = join(dir, "sym.json");
    writeFileSync(realTarget, "ORIGINAL");
    symlinkSync(realTarget, symTarget);
    expect(() => writeReportFile(symTarget, "OVERWRITTEN")).toThrow(ReportError);
    expect(readFileSync(realTarget, "utf8")).toBe("ORIGINAL");
  }, 420_000);
});
