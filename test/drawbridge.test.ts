import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canonical, toolHash, unpinnedReason } from "../src/pin.js";
import { decide, globToRegExp } from "../src/policy.js";
import { runSuite } from "../dist/attack/suite.js";

const base = realpathSync(mkdtempSync(join(tmpdir(), "db-test-")));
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

describe("attack suite against the real proxy", () => {
  it("blocks every in-scope attack with no false blocks", async () => {
    const s = await runSuite();
    expect(s.falseBlocks).toBe(0);
    expect(s.misses).toEqual(["secret smuggled through a declared text argument", "server reads a secret internally on an allowed call"]);
  }, 120_000);
});
