import { createServer, type Server } from "node:http";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { loadManifest } from "../src/manifest.js";
import { ApprovalBroker } from "../src/p12/approvals.js";
import { RemoteMcpSecurityGate } from "../src/p12/remote-gateway.js";

const tempDirs: string[] = [];
const servers: Server[] = [];
function makeTmp(prefix = "pc-p12-apr-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop()!;
    await new Promise<void>((r) => s.close(() => r()));
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Milestone C: Call-Holding Interactive Approval Workflows", () => {
  it("supports hold-then-approve, hold-then-deny, timeout default-deny, replay rejection, and hash binding", async () => {
    const dir = makeTmp();
    const broker = new ApprovalBroker({ stateDir: dir });

    // 1. Approve flow
    const p1 = broker.requestApproval({
      agentId: "cursor",
      serverName: "db",
      toolName: "drop_table",
      rule: "servers.db.tools.drop_table.approval",
      sanitizedSummary: "Drop temp table sk-proj-SECRET1234567890abcdef",
      requestHash: "a".repeat(64),
      timeoutMs: 5_000,
    });
    const pending1 = broker.list({ status: "pending" })[0];
    expect(pending1.sanitizedSummary).not.toContain("sk-proj-SECRET1234567890abcdef");

    // Hash mismatch rejected
    expect(() =>
      broker.decide({ approvalId: pending1.approvalId, decision: "approve", expectedRequestHash: "b".repeat(64) }),
    ).toThrow(/request hash/);

    broker.decide({ approvalId: pending1.approvalId, decision: "approve", expectedRequestHash: "a".repeat(64) });
    expect((await p1).approved).toBe(true);

    // Replay/duplicate rejected
    expect(() =>
      broker.decide({ approvalId: pending1.approvalId, decision: "deny", expectedRequestHash: "a".repeat(64) }),
    ).toThrow(/already finalized/);

    // 2. Deny flow
    const p2 = broker.requestApproval({
      agentId: "cursor",
      serverName: "db",
      toolName: "delete_rows",
      rule: "r.approval",
      sanitizedSummary: "delete rows",
      requestHash: "c".repeat(64),
      timeoutMs: 5_000,
    });
    const pending2 = broker.list({ status: "pending" })[0];
    broker.decide({ approvalId: pending2.approvalId, decision: "deny", expectedRequestHash: "c".repeat(64), note: "unsafe" });
    const out2 = await p2;
    expect(out2.approved).toBe(false);
    expect(out2.rule).toBe("approval.denied");

    // 3. Default deny on timeout
    const p3 = broker.requestApproval({
      agentId: "cursor",
      serverName: "db",
      toolName: "alter_table",
      rule: "r.approval",
      sanitizedSummary: "alter",
      requestHash: "d".repeat(64),
      timeoutMs: 120,
    });
    const out3 = await p3;
    expect(out3.approved).toBe(false);
    expect(out3.rule).toBe("approval.timeout");
  });

  it("holds calls inside RemoteMcpSecurityGate and fails closed when broker is missing", async () => {
    const dir = makeTmp();
    const srv = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: number };
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: "EXECUTED" }] } }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    servers.push(srv);
    const upstreamUrl = `http://127.0.0.1:${(srv.address() as { port: number }).port}/mcp`;

    const mf = join(dir, "pincullis.yaml");
    writeFileSync(
      mf,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          ops: {
            command: "npx",
            args: ["-y", "ops-mcp@1.0.0"],
            env_allow: [],
            tools: {
              deploy: { args: ["env"], approval: { required: true, timeout_ms: 5_000, reason: "Production deploy" } },
            },
          },
        },
      }),
    );

    // Without broker -> fail-closed
    const noBrokerGate = new RemoteMcpSecurityGate({ manifest: loadManifest(mf), serverName: "ops", upstreamUrl });
    const blocked = await noBrokerGate.handleJsonRpc({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "deploy", arguments: { env: "prod" } } }, "s1");
    expect((blocked.result as { content?: Array<{ text: string }> }).content?.[0]?.text).toContain("approval.unavailable");

    // With broker -> holds until approved
    const broker = new ApprovalBroker({ stateDir: dir });
    const gate = new RemoteMcpSecurityGate({ manifest: loadManifest(mf), serverName: "ops", upstreamUrl, approvalBroker: broker });
    const callPromise = gate.handleJsonRpc({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "deploy", arguments: { env: "prod" } } }, "s1");
    await new Promise((r) => setTimeout(r, 30));
    const pend = broker.list({ status: "pending" })[0];
    expect(pend.toolName).toBe("deploy");
    broker.decide({ approvalId: pend.approvalId, decision: "approve", expectedRequestHash: pend.requestHash });
    const res = await callPromise;
    expect((res.result as { content?: Array<{ text: string }> }).content?.[0]?.text).toBe("EXECUTED");
  });
});
