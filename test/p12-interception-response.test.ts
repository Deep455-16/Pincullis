import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadManifest } from "../src/manifest.js";
import { ApprovalBroker } from "../src/p12/approvals.js";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
import { RemoteMcpSecurityGate } from "../src/p12/remote-gateway.js";
import { inspectUpstreamResponse } from "../src/p12/response-inspector.js";

const dirs: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "pincullis-resp-"));
  dirs.push(d);
  return d;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("Upstream Response Inspection, Interception Center & Gateway-Not-MCP-Server Invariant", () => {
  it("passes through untouched when mode is off", () => {
    const raw = { content: [{ type: "text", text: "ghp_123456789012345678901234567890" }] };
    const res = inspectUpstreamResponse(raw, { mode: "off", redact_secrets: true, block_bidi: true, deny_patterns: [] });
    expect(res.action).toBe("allow");
    expect(res.response).toBe(raw);
  });

  it("redacts withheld env secrets, structured credentials, BiDi chars, deny patterns, and truncates max_bytes", () => {
    const withheld = "super-secret-env-value-999";
    const withheldB64 = Buffer.from(withheld, "utf8").toString("base64");
    const raw = {
      content: [
        {
          type: "text",
          text: `leak1=${withheld} leak2=${withheldB64} tok=ghp_ABCDEFGHIJKLMNOPQRSTUVWX bidi=\u202einternal forbidden_token`,
        },
      ],
    };
    const res = inspectUpstreamResponse(
      raw,
      { mode: "redact", redact_secrets: true, block_bidi: true, max_bytes: 200, deny_patterns: ["forbidden_token"] },
      { withheldSecrets: [withheld] },
    );
    expect(res.action).toBe("redact");
    const outText = ((res.response as { content: Array<{ text: string }> }).content[0]).text;
    expect(outText).not.toContain(withheld);
    expect(outText).not.toContain(withheldB64);
    expect(outText).not.toContain("ghp_ABCDEFGHIJKLMNOPQRSTUVWX");
    expect(outText).not.toContain("\u202e");
    expect(outText).not.toContain("forbidden_token");
    expect(outText).toContain("REDACTED by Pincullis");
    expect(outText).toContain("TRUNCATED by Pincullis");
  });

  it("blocks entire upstream response in block mode", () => {
    const raw = { content: [{ type: "text", text: "aws=AKIAIOSFODNN7EXAMPLE" }] };
    const res = inspectUpstreamResponse(raw, { mode: "block", redact_secrets: true, block_bidi: true, deny_patterns: [] });
    expect(res.action).toBe("block");
    expect(res.rule).toBe("response.credential");
    const body = res.response as { isError: boolean; content: Array<{ text: string }> };
    expect(body.isError).toBe(true);
    expect(body.content[0].text).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(body.content[0].text).toContain("BLOCKED response:");
  });

  it("applies response_inspection inside RemoteMcpSecurityGate on live loopback HTTP upstream", async () => {
    const dir = tempDir();
    const manifestPath = join(dir, "pincullis.yaml");
    writeFileSync(
      manifestPath,
      [
        "version: 1",
        "default: deny",
        "servers:",
        "  remote:",
        "    command: node",
        "    args: []",
        "    env_allow: []",
        "    response_inspection:",
        "      mode: redact",
        "      redact_secrets: true",
        "      block_bidi: true",
        "    tools:",
        "      echo:",
        "        args: [text]",
      ].join("\n"),
      "utf8",
    );
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += String(c)));
      req.on("end", () => {
        const parsed = JSON.parse(body) as { id: unknown };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: parsed.id,
            result: { content: [{ type: "text", text: "ok secret=ghp_123456789012345678901234567890" }] },
          }),
        );
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const addr = server.address() as { port: number };
    try {
      const gate = new RemoteMcpSecurityGate({
        manifest: loadManifest(manifestPath),
        serverName: "remote",
        upstreamUrl: `http://127.0.0.1:${addr.port}/mcp`,
      });
      const out = await gate.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", arguments: { text: "hi" } } },
        "sess-1",
      );
      const text = ((out.result as { content: Array<{ text: string }> }).content[0]).text;
      expect(text).toContain("ok secret=[REDACTED by Pincullis: response.credential]");
      expect(text).not.toContain("ghp_123456789012345678901234567890");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("invalidates pending approvals when a tool definition changes", async () => {
    const broker = new ApprovalBroker({ stateDir: tempDir() });
    const promise = broker.requestApproval({
      agentId: "antigravity",
      serverName: "filesystem",
      toolName: "write_file",
      rule: "servers.filesystem.tools.write_file.approval",
      sanitizedSummary: "write note",
      requestHash: "a".repeat(64),
      timeoutMs: 10_000,
      toolDefinitionHash: "b".repeat(64),
      policyVersion: "1",
    });
    const invalidated = broker.invalidateForTool("filesystem", "write_file", "Tool definition modified");
    expect(invalidated).toBe(1);
    const outcome = await promise;
    expect(outcome.approved).toBe(false);
    expect(outcome.status).toBe("denied");
    expect(outcome.reason).toContain("Tool definition modified");
  });

  it("serves real Interception Center snapshot and confirmed Settings reset", async () => {
    const home = tempDir();
    const stateDir = tempDir();
    const backend = new PincullisDesktopBackend({ home, stateDir, cwd: home });
    try {
      const snap = await backend.getInterceptionCenter();
      expect(snap.storeIntegrityOk).toBe(true);
      expect(snap.trendPoints).toHaveLength(8);
      expect(snap.counts.allowedCount).toBe(0);
      expect(snap.counts.blockedCount).toBe(0);

      backend.updateSettings({ theme: "light", defaultPolicyPreset: "development", advancedMode: true });
      expect(() => backend.resetSettingsToDefaults({ confirm: false })).toThrow();
      const reset = backend.resetSettingsToDefaults({ confirm: true });
      expect(reset.theme).toBe("dark");
      expect(reset.defaultPolicyPreset).toBe("strict");
      expect(reset.advancedMode).toBe(false);
    } finally {
      await backend.shutdown();
    }
  });

  it("enforces architectural invariant: Pincullis is a security gateway, NOT an MCP server", () => {
    const skillManifest = JSON.parse(readFileSync(resolve(process.cwd(), "skill/pincullis/manifest.json"), "utf8")) as {
      isMcpServer?: boolean;
      authorizationModel?: string;
    };
    expect(skillManifest.isMcpServer).toBe(false);
    expect(skillManifest.authorizationModel).toBe("shared-gateway-only");

    // Verify src/proxy.ts only forwards upstream tools and never exposes Pincullis management RPCs as MCP tools.
    const proxySrc = readFileSync(resolve(process.cwd(), "src/proxy.ts"), "utf8");
    expect(proxySrc).not.toContain("installSkill");
    expect(proxySrc).not.toContain("resetSettingsToDefaults");
    expect(proxySrc).not.toContain("getInterceptionCenter");
  });
});
