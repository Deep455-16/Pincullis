import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { canonical, toolHash, unpinnedReason } from "../src/pin.js";
import { removeTempDirSync } from "../src/platform.js";
import { decide, globToRegExp } from "../src/policy.js";
import { probePlatformSandbox } from "../src/sandbox.js";
import { connect } from "../src/upstream.js";
import { runSuite } from "../dist/attack/suite.js";

const base = realpathSync(mkdtempSync(join(tmpdir(), "pc-test-")));
mkdirSync(join(base, "ws"));
mkdirSync(join(base, "out"));
writeFileSync(join(base, "out", "s"), "x");
symlinkSync(join(base, "out"), join(base, "ws", "link"));
symlinkSync(join(base, "missing"), join(base, "ws", "dangling"));

const policy = { path_args: ["p"], url_args: ["u"], args: [], allow: { paths: ["./ws/**"], hosts: ["api.example.com"] }, deny: { paths: ["**/.env"], hosts: [] } };
const run = (args: Record<string, unknown>) => decide(policy, "r", args, base);
const rule = (args: Record<string, unknown>) => { const d = run(args); return "block" in d ? d.block.rule : "allow"; };

describe("hashing", () => {
  it("ignores key order", () => expect(canonical({ b: 1, a: [{ d: 1, c: 2 }] })).toBe(canonical({ a: [{ c: 2, d: 1 }], b: 1 })));
  it("changes with the description", () => expect(toolHash({ name: "a", description: "x" })).not.toBe(toolHash({ name: "a", description: "y" })));
  it("requires exact versions", () => {
    expect(unpinnedReason("npx", ["-y", "pkg@1.2.3"])).toBeUndefined();
    for (const args of [["pkg"], ["pkg@latest"], ["pkg@^1.2.3"], ["-p", "evil", "pkg@1.2.3"]]) expect(unpinnedReason("npx", args)).toBeDefined();
  });
});

describe("paths", () => {
  it("allows inside, including new files", () => expect(rule({ p: "ws/new/file" })).toBe("allow"));
  it.each([["ws/../out/s", "r.path.traversal"], ["ws/link/s", "r.allow.paths"], ["ws/dangling", "r.path.unresolvable"], ["ws/.env", "r.deny.paths[0]"], ["ws/.ENV", "r.deny.paths[0]"], ["ws-other/a", "r.allow.paths"]])("blocks %s", (p, r) => expect(rule({ p })).toBe(r));
  it("checks every array item", () => expect(rule({ p: ["ws/a", "out/s"] })).toBe("r.allow.paths"));
  it("matches a denied folder itself", () => expect(globToRegExp("**/.ssh/**", base).test("/h/.ssh")).toBe(true));
});

describe("urls and arguments", () => {
  it.each([["https://api.example.com/x", "allow"], ["https://api.example.com.evil.invalid", "r.allow.hosts"], ["https://api.example.com@evil.invalid", "r.url.credentials"], ["file:///etc/passwd", "r.url.scheme"], ["nonsense", "r.url.invalid"]])("%s -> %s", (u, r) => expect(rule({ u })).toBe(r));
  it("blocks undeclared and non-string values", () => {
    expect(rule({ cmd: "ls" })).toBe("r.args");
    expect(rule({ p: { nested: 1 } })).toBe("r.type");
  });
});

describe("protected files and folders", () => {
  const pdir = realpathSync(mkdtempSync(join(tmpdir(), "pc-prot-")));
  const pws = join(pdir, "ws");
  const pnorm = join(pws, "normal-dir");
  const pholder = join(pws, "cfg-holder");
  const pbackups = join(pdir, ".pincullis-backups");
  mkdirSync(pnorm, { recursive: true });
  mkdirSync(pholder, { recursive: true });
  mkdirSync(pbackups, { recursive: true });
  const customManifest = join(pdir, "custom-policy.yaml");
  writeFileSync(join(pdir, "pincullis.yaml"), "version: 1\n");
  writeFileSync(customManifest, "version: 1\n");
  writeFileSync(join(pdir, "pincullis.lock.json"), "{}");
  writeFileSync(join(pdir, "pincullis.audit.jsonl"), "");
  writeFileSync(join(pdir, "mcp_config.json.pincullis.bak"), "{}");
  writeFileSync(join(pws, "ok.txt"), "ok");
  writeFileSync(join(pws, "mcp_config.json.pincullis.bak"), "{}");
  writeFileSync(join(pws, "claude_desktop_config.json.bak"), "{}");
  writeFileSync(join(pholder, "mcp_config.json.pincullis.bak"), "{}");
  writeFileSync(join(pbackups, "mcp_config.json"), "{}");
  symlinkSync(join(pdir, "pincullis.yaml"), join(pws, "sym-manifest"));
  symlinkSync(join(pdir, "pincullis.lock.json"), join(pws, "sym-lock"));
  symlinkSync(join(pdir, "pincullis.audit.jsonl"), join(pws, "sym-audit"));
  symlinkSync(join(pdir, "mcp_config.json.pincullis.bak"), join(pws, "sym-backup"));
  symlinkSync(pdir, join(pws, "dirlink"));

  const permissive = { path_args: ["p", "dest"], url_args: [], args: [], allow: { paths: ["/**"], hosts: [] }, deny: { paths: [], hosts: [] } };
  const prule = (args: Record<string, unknown>) => {
    const d = decide(permissive, "r", args, pdir, [customManifest]);
    return "block" in d ? d.block.rule : "allow";
  };

  it("allows normal files and folders under permissive policy", () => {
    expect(prule({ p: "ws/ok.txt" })).toBe("allow");
    expect(prule({ p: "ws/normal-dir" })).toBe("allow");
  });

  it.each([
    ["direct manifest", join(pdir, "pincullis.yaml")],
    ["direct custom manifest", customManifest],
    ["direct lock", join(pdir, "pincullis.lock.json")],
    ["direct audit log", join(pdir, "pincullis.audit.jsonl")],
    ["direct backup", join(pdir, "mcp_config.json.pincullis.bak")],
    ["direct backup dir file", join(pbackups, "mcp_config.json")],
    ["relative manifest", "pincullis.yaml"],
    ["dot-relative manifest", "./pincullis.yaml"],
    ["dot-relative lock", "./pincullis.lock.json"],
    ["dot-relative audit log", "./pincullis.audit.jsonl"],
    ["relative backup", "ws/mcp_config.json.pincullis.bak"],
    ["relative generic config backup", "ws/claude_desktop_config.json.bak"],
    ["symlink to manifest", "ws/sym-manifest"],
    ["symlink to lock", "ws/sym-lock"],
    ["symlink to audit log", "ws/sym-audit"],
    ["symlink to backup", "ws/sym-backup"],
    ["dir symlink to manifest", "ws/dirlink/pincullis.yaml"],
    ["dir symlink to non-existent audit log", "ws/dirlink/custom.audit.jsonl"],
    ["dir symlink to manifest parent", "ws/dirlink"],
    ["uppercase manifest", "PINCULLIS.YAML"],
    ["mixed-case lock", "./Pincullis.Lock.Json"],
    ["uppercase backup", "ws/MCP_CONFIG.JSON.PINCULLIS.BAK"],
    ["uppercase manifest folder", pdir.toUpperCase()],
    ["dot folder", "."],
    ["manifest folder", pdir],
    ["parent of manifest folder", dirname(pdir)],
    ["root folder", "/"],
    ["subfolder containing backup", "ws/cfg-holder"],
  ])("blocks %s even under allow /**", (_label, p) => {
    expect(prule({ p })).toBe("r.path.protected");
  });

  it("blocks two-path rename/move/overwrite of protected folder or file", () => {
    expect(prule({ p: pdir, dest: join(dirname(pdir), "renamed-dir") })).toBe("r.path.protected");
    expect(prule({ p: "ws/ok.txt", dest: "pincullis.yaml" })).toBe("r.path.protected");
    expect(prule({ p: "ws/ok.txt", dest: "ws/copied.txt" })).toBe("allow");
  });

  it("blocks empty path arrays", () => {
    expect(prule({ p: [] })).toBe("r.type");
  });
});

describe("upstream and runtime isolation", () => {
  it("resolves #!/usr/bin/env node when PATH is minimal GUI PATH and PATH is in env_allow, and strips PATH otherwise", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-env-")));
    const script = join(dir, "tiny-mcp.mjs");
    const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
    const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
    writeFileSync(script, `#!/usr/bin/env node
import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
const s = new Server({ name: "tiny", version: "1.0.0" }, { capabilities: { tools: {} } });
await s.connect(new StdioServerTransport());
`);
    chmodSync(script, 0o755);

    const prevPath = process.env.PATH;
    try {
      process.env.PATH = "/usr/bin:/bin";
      const client = await connect({ command: script, args: [], env_allow: ["PATH"], tools: {} }, dir);
      await client.close();
      await expect(connect({ command: script, args: [], env_allow: [], tools: {} }, dir)).rejects.toThrow();
    } finally {
      process.env.PATH = prevPath;
      removeTempDirSync(dir);
    }
  }, 15_000);

  it("never imports streamableHttp or @hono/node-server in dist/", () => {
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
        const full = join(dir, e.name);
        return e.isDirectory() ? walk(full) : e.name.endsWith(".js") ? [full] : [];
      });
    const files = walk(join(process.cwd(), "dist"));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) {
      const content = readFileSync(f, "utf8");
      expect(content, f).not.toContain("streamableHttp");
      expect(content, f).not.toContain("@hono/node-server");
    }
  });
});

describe("attack suite against the real proxy", () => {
  it("blocks every in-scope attack with no false blocks", async () => {
    const s = await runSuite();
    expect(s.falseBlocks).toBe(0);
    const sb = probePlatformSandbox({ forceRefresh: true });
    if (sb.available) {
      expect(s.misses).toEqual([]);
    } else {
      expect(s.misses).toEqual(["server reads a secret internally on an allowed call"]);
    }
  }, 240_000);
});
