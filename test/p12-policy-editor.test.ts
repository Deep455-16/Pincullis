import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  generatePolicyFromPreset,
  PolicyHistoryStore,
  validatePolicyYaml,
} from "../src/p12/policy-editor.js";
import type { DiscoveredToolInfo } from "../src/p12/types.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-pol-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const sampleFsTools: DiscoveredToolInfo[] = [
  { name: "read_text_file", description: "Read text file", inputSchemaKeys: ["path", "head", "tail"], requiredArgs: ["path"], riskHint: "read" },
  { name: "write_file", description: "Write file", inputSchemaKeys: ["path", "content"], requiredArgs: ["path", "content"], riskHint: "write" },
  { name: "delete_file", description: "Delete file", inputSchemaKeys: ["path"], requiredArgs: ["path"], riskHint: "destructive" },
];

describe("P12 Visual Policy Editor backend", () => {
  it("generates valid Pincullis v1 manifests for all 5 presets", () => {
    for (const preset of ["strict", "balanced", "development", "read-only", "custom"] as const) {
      const res = generatePolicyFromPreset({
        serverName: "fs",
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/workspace"],
        envAllow: ["PATH", "HOME", "API_SECRET"],
        category: "filesystem",
        preset,
        workspacePaths: ["/workspace"],
        tools: sampleFsTools,
      });
      expect(res.validation.valid).toBe(true);
      expect(res.visual.interactiveApprovalsSupported).toBe(false);
      expect(res.yaml).toContain("default: deny");
      if (preset === "strict") {
        expect(res.visual.envAllow).not.toContain("API_SECRET");
        expect(res.visual.tools.find((t) => t.name === "delete_file")?.enabled).toBe(false);
        expect(res.visual.tools.find((t) => t.name === "write_file")?.enabled).toBe(false);
        expect(res.visual.tools.find((t) => t.name === "read_text_file")?.enabled).toBe(true);
      }
      if (preset === "balanced") {
        expect(res.visual.tools.find((t) => t.name === "write_file")?.enabled).toBe(true);
        expect(res.visual.tools.find((t) => t.name === "delete_file")?.enabled).toBe(false);
      }
    }
  });

  it("adds honest database limitations and write-blocking deny_patterns on read-only/strict", () => {
    const res = generatePolicyFromPreset({
      serverName: "pg",
      command: "npx",
      args: ["-y", "postgres-mcp@1.0.0"],
      category: "database",
      preset: "read-only",
      tools: [
        { name: "query", description: "Run SQL query", inputSchemaKeys: ["sql"], requiredArgs: ["sql"], riskHint: "read" },
      ],
    });
    expect(res.validation.valid).toBe(true);
    expect(res.visual.categoryLimitations.join(" ")).toContain("semantic.sql");
    expect(res.yaml).toContain("semantic:");
    expect(res.visual.tools[0].argRules?.sql?.deny_patterns?.length).toBeGreaterThan(0);
  });

  it("detects schema errors, broad globs, unpinned launches, sensitive env vars, and allow/deny conflicts", () => {
    const badYaml = `
version: 1
default: allow
servers: {}
`;
    const bad = validatePolicyYaml(badYaml);
    expect(bad.valid).toBe(false);
    expect(bad.schemaErrors.length).toBeGreaterThan(0);

    const riskyYaml = `
version: 1
default: deny
servers:
  risky:
    command: npx
    args: ["-y", "some-mcp@latest"]
    env_allow: ["OPENAI_API_KEY"]
    tools:
      read:
        path_args: ["path"]
        allow:
          paths: ["/**"]
        deny:
          paths: ["/**"]
      fetch:
        url_args: ["url"]
        allow:
          hosts: ["*"]
        deny:
          hosts: ["*"]
`;
    const risky = validatePolicyYaml(riskyYaml);
    expect(risky.valid).toBe(true);
    const rules = risky.conflicts.map((c) => c.rule);
    expect(rules).toContain("launch.unpinned");
    expect(rules).toContain("policy.sensitive-env-allow");
    expect(rules).toContain("policy.broad-allow-path");
    expect(rules).toContain("policy.deny-overrides-allow");
    expect(rules).toContain("policy.broad-allow-host");
    expect(rules).toContain("policy.deny-overrides-allow-host");
  });

  it("saves policy snapshots with SHA-256 integrity and rolls back cleanly", () => {
    const dir = makeTmp();
    const manifestPath = join(dir, "pincullis.yaml");
    const store = new PolicyHistoryStore(join(dir, "state"));

    const v1 = generatePolicyFromPreset({
      serverName: "fs",
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", dir],
      preset: "strict",
      workspacePaths: [dir],
      tools: sampleFsTools,
    }).yaml;

    const v2 = generatePolicyFromPreset({
      serverName: "fs",
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", dir],
      preset: "balanced",
      workspacePaths: [dir],
      tools: sampleFsTools,
    }).yaml;

    const snap1 = store.savePolicyWithHistory(manifestPath, v1, "Initial strict", "strict");
    const snap2 = store.savePolicyWithHistory(manifestPath, v2, "Relax to balanced", "balanced");
    expect(snap2.snapshotId).not.toBe(snap1.snapshotId);

    const history = store.list(manifestPath);
    expect(history.length).toBeGreaterThanOrEqual(2);

    const rolled = store.rollback(manifestPath, snap1.snapshotId);
    expect(rolled.reason).toContain(snap1.snapshotId);
    expect(store.getSnapshotContent(rolled.snapshotId).content).toBe(v1);

    // Tampered snapshot must be rejected.
    writeFileSync(join(store.historyDir, `${snap1.snapshotId}.json`), JSON.stringify({ ...store.getSnapshotContent(snap1.snapshotId), content: "tampered" }));
    expect(() => store.getSnapshotContent(snap1.snapshotId)).toThrow(/integrity/);
  });
});
