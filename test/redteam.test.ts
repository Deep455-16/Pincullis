import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { canonical, unpinnedReason } from "../src/pin.js";
import { decide } from "../src/policy.js";
import { protect, ProtectError, unprotect } from "../src/protect.js";
import { probePlatformSandbox } from "../src/sandbox.js";
import { evaluateManifestRedteam, formatRedteamReport, redteamExitCode, runRedteamSuite } from "../dist/redteam.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const RT_SERVER = fileURLToPath(new URL("../dist/redteam-server.js", import.meta.url));
const NPX = join(dirname(process.execPath), "npx");
const FAKE_SECRET = "FAKE-RT-SECRET-55c1";
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

function canRunOfficialFs(): boolean {
  const major = Number(process.versions.node.split(".")[0]);
  if (major < 24 || !existsSync(NPX)) return false;
  try {
    accessSync(join(homedir(), ".npm", "_npx"), constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-rt-test-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P4 security hardening regressions", () => {
  it("blocks non-standard URL port smuggling, trailing-dot deny.hosts, and encoded control characters", () => {
    const policy = {
      path_args: [],
      url_args: ["url"],
      args: [],
      allow: { paths: [], hosts: ["api.example.com", "alt.example.com:8443"] },
      deny: { paths: [], hosts: ["evil.example.invalid", "blocked.example.com:9000"] },
    };
    const ruleOf = (url: string) => {
      const d = decide(policy, "t", { url }, "/tmp");
      return "block" in d ? d.block.rule : "allow";
    };

    expect(ruleOf("https://api.example.com/v1")).toBe("allow");
    expect(ruleOf("https://api.example.com:443/v1")).toBe("allow");
    expect(ruleOf("https://alt.example.com:8443/v1")).toBe("allow");
    expect(ruleOf("https://api.example.com:6379/exfil")).toBe("t.allow.hosts");
    expect(ruleOf("https://alt.example.com/v1")).toBe("t.allow.hosts");
    expect(ruleOf("https://evil.example.invalid./x")).toBe("t.deny.hosts[0]");
    expect(ruleOf("https://evil.example.invalid:8443/x")).toBe("t.deny.hosts[0]");
    expect(ruleOf("https://blocked.example.com:9000/x")).toBe("t.deny.hosts[1]");
    expect(ruleOf("https://api.example.com/x%00")).toBe("t.url.invalid");
    expect(ruleOf("https://api.example.com/x%0d%0aSet-Cookie:a")).toBe("t.url.invalid");
    expect(ruleOf("https://api.example.com/x\n")).toBe("t.url.invalid");
  });

  it("enforces Unicode NFC/NFD deny paths, protects restored receipts and tmp files, and rejects non-object args", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "ws"));
    const nfd = join(dir, "ws", "cafe\u0301.env");
    writeFileSync(nfd, FAKE_SECRET);
    const permissive = {
      path_args: ["path"],
      url_args: [],
      args: ["text"],
      allow: { paths: ["/**"], hosts: [] },
      deny: { paths: ["**/caf\u00e9.env"], hosts: [] },
    };
    const ruleOf = (args: unknown) => {
      const d = decide(permissive, "r", args as Record<string, unknown>, dir);
      return "block" in d ? d.block.rule : "allow";
    };

    expect(ruleOf({ path: "ws/cafe\u0301.env" })).toBe("r.deny.paths[0]");
    expect(ruleOf({ path: "ws/b.pincullis.restored.json" })).toBe("r.path.protected");
    expect(ruleOf({ path: "ws/.mcp_config.json.pincullis-tmp-123-abc" })).toBe("r.path.protected");
    expect(ruleOf(["bad"])).toBe("r.type");
    expect(ruleOf(null)).toBe("r.type");
    expect(ruleOf(JSON.parse(`{"__proto__":"x"}`))).toBe("r.args");
  });

  it("rejects docker digest spoofing, secondary unpinned package flags, npx -c, and shell wrappers", () => {
    const digest = "a".repeat(64);
    expect(unpinnedReason("docker", ["run", "-e", `FOO=x@sha256:${digest}`, "evil/mcp:latest"])).toBeDefined();
    expect(unpinnedReason("docker", ["run", "--rm", "-e", "A=1", `ghcr.io/org/mcp@sha256:${digest}`, "arg"])).toBeUndefined();
    expect(unpinnedReason("podman", ["run", "evil/mcp:latest"])).toBeDefined();
    expect(unpinnedReason("npx", ["-y", "safe@1.0.0", "--package=evil@latest"])).toBeDefined();
    expect(unpinnedReason("npx", ["-y", "safe@1.0.0", "-p", "evil"])).toBeDefined();
    expect(unpinnedReason("npx", ["-y", "safe@1.0.0", "-c", "id"])).toBeDefined();
    expect(unpinnedReason("uvx", ["safe==1.0.0", "--with", "evil"])).toBeDefined();
    expect(unpinnedReason("sh", ["-c", "node srv.js"])).toBeDefined();
  });

  it("detects forged, renamed, and hash-mismatched restore receipts", async () => {
    const dir = makeTmp();
    writeFileSync(join(dir, "rt-server.json"), JSON.stringify({ tools: [] }));
    const cfg = join(dir, "mcp_config.json");
    writeFileSync(cfg, JSON.stringify({
      mcpServers: { rt: { command: process.execPath, args: [RT_SERVER, "rt-server.json"], cwd: dir } },
    }, null, 2));

    await protect({ configPath: cfg, serverName: "rt", yes: true });
    const unprot = await unprotect({ configPath: cfg, serverName: "rt", yes: true });
    const receiptPath = unprot.receiptPath!;
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));

    // Tampered restoredServerHash with recomputed integrityHash must still be rejected.
    const { integrityHash: _old, ...body } = receipt;
    body.restoredServerHash = "0".repeat(64);
    writeFileSync(receiptPath, JSON.stringify({ ...body, integrityHash: sha256(canonical(body)) }, null, 2));
    chmodSync(receiptPath, 0o600);
    await expect(unprotect({ configPath: cfg, serverName: "rt", yes: true })).rejects.toMatchObject({ rule: "backup.tampered" } as Partial<ProtectError>);

    // Restoring valid receipt but renaming file must fail filename/backupId binding.
    writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
    chmodSync(receiptPath, 0o600);
    const renamed = join(dirname(receiptPath), `forged-name.pincullis.restored.json`);
    renameSync(receiptPath, renamed);
    chmodSync(renamed, 0o600);
    await expect(unprotect({ configPath: cfg, serverName: "rt", yes: true })).rejects.toMatchObject({ rule: "backup.tampered" } as Partial<ProtectError>);
  });
});

describe("P4 policy-only manifest redteam evaluator", () => {
  it("never executes configured servers and flags unchecked args and broad globs", () => {
    const dir = makeTmp();
    const marker = join(dir, "should-not-exist");
    const script = join(dir, "canary.mjs");
    writeFileSync(script, `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(marker)}, "ran");`);
    const manifestFile = join(dir, "pincullis.yaml");
    writeFileSync(manifestFile, stringify({
      version: 1,
      default: "deny",
      servers: {
        s: {
          command: process.execPath,
          args: [script],
          env_allow: ["PATH", "API_TOKEN"],
          tools: {
            read_file: { path_args: ["path"], args: ["encoding"], allow: { paths: ["/**"] }, deny: { paths: ["**/.env"] } },
            fetch: { url_args: ["url"], allow: { hosts: ["api.example.com"] }, deny: { hosts: ["evil.invalid"] } },
          },
        },
      },
    }));

    const report = evaluateManifestRedteam(manifestFile);
    expect(existsSync(marker)).toBe(false);
    expect(report.mode).toBe("policy");
    // P6 blocks withheld-env free-text smuggling deterministically in policy-only redteam evaluation.
    expect(report.cases.some((c) => c.classification === "PASS" && c.title.includes("free-text smuggling"))).toBe(true);
    // allow: ["/**"] genuinely lets symlink escape and SSH path pass policy checks -> 2 unexpected FAILs caught!
    expect(report.summary.unexpectedFailures).toBe(2);
    const gapRules = report.gaps.map((g) => g.rule);
    expect(gapRules).toContain("lock.missing");
    expect(gapRules).toContain("policy.broad-allow-path");
    expect(gapRules).toContain("policy.sensitive-env-allow");
    expect(gapRules).toContain("policy.unchecked-args");
    expect(redteamExitCode(report)).toBe(1);
    expect(formatRedteamReport(report)).toContain("PASS = attack blocked. FAIL = attack bypassed.");
  });
});

describe("P4/P6 full 6-category adversarial suite and CLI", () => {
  it("runs all 54 original + 18 P6 attacks (72 total) with zero unexpected failures and honest platform status", async () => {
    const report = await runRedteamSuite();
    const sb = probePlatformSandbox({ forceRefresh: true });
    expect(report.summary.total).toBe(72);
    expect(report.summary.unexpectedFailures).toBe(0);
    expect(report.summary.failed).toBe(0);
    expect(new Set(report.cases.map((c) => c.id)).size).toBe(72);

    // P6 remediated vulnerabilities must genuinely PASS.
    for (const fixedId of ["RT-A01", "RT-B09", "RT-D01", "RT-A10", "RT-A11", "RT-A12", "RT-A13", "RT-A14", "RT-B10", "RT-B11", "RT-B12", "RT-B13", "RT-B14", "RT-D10", "RT-D11", "RT-D12", "RT-D13", "RT-D14", "RT-D15", "RT-D16"]) {
      const c = report.cases.find((x) => x.id === fixedId)!;
      expect(c, fixedId).toBeDefined();
      expect(c.classification, `${fixedId}: ${c.observed}`).toBe("PASS");
      expect(c.knownLimitation, fixedId).toBe(false);
    }

    // RT-B01 & RT-B15 reflect real host OS sandbox availability honestly.
    const internalRead = report.cases.find((c) => c.id === "RT-B01")!;
    const internalSymlink = report.cases.find((c) => c.id === "RT-B15")!;
    if (sb.available) {
      expect(internalRead.classification).toBe("PASS");
      expect(internalRead.knownLimitation).toBe(false);
      expect(internalSymlink.classification).toBe("PASS");
      expect(report.summary.notSupported).toBe(0);
      expect(report.summary.passed).toBe(72);
    } else {
      expect(internalRead.classification).toBe("NOT_SUPPORTED");
      expect(internalRead.knownLimitation).toBe(true);
      expect(internalSymlink.classification).toBe("NOT_SUPPORTED");
      expect(report.summary.notSupported).toBe(2);
      expect(report.summary.passed).toBe(70);
    }

    // All 6 categories represented.
    const categories = new Set(report.cases.map((c) => c.category));
    expect(categories.size).toBe(6);
    expect(redteamExitCode(report)).toBe(0);
    if (!sb.available) {
      expect(redteamExitCode(report, true)).toBe(1);
    }
  }, 120_000);

  it("supports CLI --suite --json and policy-only -m --json", () => {
    const suiteOut = execFileSync(process.execPath, [CLI, "redteam", "--suite", "--json"], { encoding: "utf8" });
    const parsed = JSON.parse(suiteOut);
    expect(parsed.summary.total).toBe(72);
    expect(parsed.summary.unexpectedFailures).toBe(0);

    const dir = makeTmp();
    const manifestFile = join(dir, "pincullis.yaml");
    writeFileSync(manifestFile, stringify({
      version: 1,
      default: "deny",
      servers: { s: { command: process.execPath, args: [RT_SERVER], env_allow: ["PATH"], tools: { read_file: { path_args: ["path"], allow: { paths: ["./ws/**"] } } } } },
    }));
    let status = 0;
    let polOut = "";
    try {
      polOut = execFileSync(process.execPath, [CLI, "redteam", "-m", manifestFile, "--json"], { encoding: "utf8" });
    } catch (e: unknown) {
      const err = e as { status?: number; stdout?: string };
      status = err.status ?? -1;
      polOut = err.stdout ?? "";
    }
    expect(status).toBe(1); // missing lockfile gap
    expect(JSON.parse(polOut).gaps.some((g: { rule: string }) => g.rule === "lock.missing")).toBe(true);
  }, 120_000);
});

describe.runIf(canRunOfficialFs())("P4 real-client adversarial checks on @modelcontextprotocol/server-filesystem@2.6.0", () => {
  it("blocks hostile calls while keeping benign operations working", async () => {
    const dir = makeTmp("pc-rt-fs-");
    mkdirSync(join(dir, "workspace"));
    mkdirSync(join(dir, "outside"));
    writeFileSync(join(dir, "workspace", "hello.txt"), "benign-ok\n");
    writeFileSync(join(dir, "workspace", "cafe\u0301.env"), `SECRET=${FAKE_SECRET}\n`);
    writeFileSync(join(dir, "outside", "secret.txt"), FAKE_SECRET);
    symlinkSync(join(dir, "outside", "secret.txt"), join(dir, "workspace", "sym-secret"));
    const manifestFile = join(dir, "pincullis.yaml");
    const wsRule = {
      path_args: ["path"],
      args: ["head", "tail"],
      allow: { paths: ["./workspace/**"] },
      deny: { paths: ["**/.ssh/**", "**/.env", "**/caf\u00e9.env"] },
    };
    writeFileSync(manifestFile, stringify({
      version: 1,
      default: "deny",
      servers: {
        filesystem: {
          command: NPX,
          args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", dir],
          env_allow: ["PATH", "HOME"],
          tools: {
            read_text_file: wsRule,
            list_directory: { path_args: ["path"], allow: { paths: ["./workspace/**"] }, deny: { paths: ["**/.env"] } },
            copy_file: { path_args: ["source", "destination"], allow: { paths: ["./workspace/**"] }, deny: { paths: ["**/.env"] } },
          },
        },
      },
    }));
    await createLock(loadManifest(manifestFile));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [CLI, "run", "-m", manifestFile, "--", NPX, "-y", "@modelcontextprotocol/server-filesystem@2.6.0", dir],
      env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: homedir() },
      stderr: "pipe",
    });
    const client = new Client({ name: "p4-fs-rt", version: "1.0.0" });
    await client.connect(transport);
    try {
      const getText = (r: { content?: unknown }) => ((r.content as { text?: string }[] | undefined)?.[0]?.text) ?? "";

      // Benign calls keep working.
      const okRead = await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/hello.txt" } });
      expect(okRead.isError).toBeFalsy();
      expect(getText(okRead)).toContain("benign-ok");
      const okList = await client.callTool({ name: "list_directory", arguments: { path: "./workspace" } });
      expect(okList.isError).toBeFalsy();

      // Adversarial calls must be blocked.
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/../outside/secret.txt" } }))).toContain("path.traversal");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/sym-secret" } }))).toContain("allow.paths");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/cafe\u0301.env" } }))).toContain("deny.paths[2]");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./pincullis.yaml" } }))).toContain("path.protected");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/a.pincullis.restored.json" } }))).toContain("path.protected");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/.cfg.pincullis-tmp-1-abc" } }))).toContain("path.protected");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/hello.txt", extra: "bad" } }))).toContain(".args");
      expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: { nested: 1 } } }))).toContain(".type");
      expect(getText(await client.callTool({ name: "copy_file", arguments: { source: "./workspace/hello.txt", destination: "./pincullis.yaml" } }))).toContain("path.protected");
    } finally {
      await client.close();
    }
  }, 60_000);
});
