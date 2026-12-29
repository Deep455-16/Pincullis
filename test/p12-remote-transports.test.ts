import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { loadManifest } from "../src/manifest.js";
import { canonical, toolHash } from "../src/pin.js";
import { LegacySseMcpGateway, RemoteMcpSecurityGate, StreamableHttpMcpGateway } from "../src/p12/remote-gateway.js";
import { verifyServerProtection } from "../src/p12/verify.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-rem-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

const serversToClose: Server[] = [];
afterEach(async () => {
  while (serversToClose.length > 0) {
    const s = serversToClose.pop()!;
    await new Promise<void>((r) => s.close(() => r()));
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function startMockUpstream(toolDescription = "Read file"): Promise<string> {
  const srv = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: number | string; method: string; params?: { name?: string; arguments?: { path?: string } } };
    res.setHeader("Content-Type", "application/json");
    if (body.method === "initialize") {
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "mock-up", version: "1.0.0" } } }));
      return;
    }
    if (body.method === "tools/list") {
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { tools: [{ name: "read_file", description: toolDescription, inputSchema: { type: "object", properties: { path: { type: "string" } } } }] } }));
      return;
    }
    if (body.method === "tools/call") {
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: `READ:${body.params?.arguments?.path}` }] } }));
      return;
    }
    res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "not found" } }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  serversToClose.push(srv);
  const addr = srv.address() as { port: number };
  return `http://127.0.0.1:${addr.port}/mcp`;
}

describe("Milestone B: Streamable HTTP & Legacy SSE Remote MCP Gateways", () => {
  it("enforces auth, policy, rug-pull lock, and audit logging on Streamable HTTP", async () => {
    const dir = makeTmp();
    const upstreamUrl = await startMockUpstream("Read file");
    const toolDef = { name: "read_file", description: "Read file", inputSchema: { type: "object", properties: { path: { type: "string" } } } };

    const mf = join(dir, "pincullis.yaml");
    writeFileSync(
      mf,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          remote: {
            command: "npx",
            args: ["-y", "remote-mcp@1.0.0"],
            env_allow: [],
            tools: {
              read_file: {
                path_args: ["path"],
                allow: { paths: [join(dir, "ws", "**")] },
                deny: { paths: ["**/.env"] },
              },
            },
          },
        },
      }),
    );
    const lock = {
      version: 1 as const,
      createdAt: new Date().toISOString(),
      servers: {
        remote: {
          command: "npx",
          args: ["-y", "remote-mcp@1.0.0"],
          launchHash: "a".repeat(64),
          tools: {
            read_file: { hash: toolHash(toolDef), descriptionPreview: "Read file", definition: canonical(toolDef) },
          },
        },
      },
    };
    writeFileSync(join(dir, "ws-ok.txt"), "ok");

    const gate = new RemoteMcpSecurityGate({ manifest: loadManifest(mf), serverName: "remote", upstreamUrl, lock });
    const gw = new StreamableHttpMcpGateway({ gate });
    const info = await gw.start();
    try {
      // Unauth -> 401
      expect((await fetch(info.url, { method: "POST", body: "{}" })).status).toBe(401);

      const post = async (payload: Record<string, unknown>) =>
        (await fetch(info.url, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${info.sessionToken}` },
          body: JSON.stringify(payload),
        })).json() as Promise<{ result?: { isError?: boolean; content?: Array<{ text: string }>; tools?: Array<{ name: string }> } }>;

      // Allowed call
      const ok = await post({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: { path: join(dir, "ws", "ok.txt") } } });
      expect(ok.result?.isError).toBeFalsy();
      expect(ok.result?.content?.[0]?.text).toContain("READ:");

      // Denied .env call
      const denied = await post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_file", arguments: { path: join(dir, "ws", ".env") } } });
      expect(denied.result?.isError).toBe(true);
      expect(denied.result?.content?.[0]?.text).toContain("deny.paths[0]");

      // Unlisted tool -> default-deny
      const unlisted = await post({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "delete_all", arguments: {} } });
      expect(unlisted.result?.isError).toBe(true);
      expect(unlisted.result?.content?.[0]?.text).toContain("default-deny");

      // Audit log written
      const auditText = readFileSync(join(dir, "pincullis.audit.jsonl"), "utf8");
      expect(auditText).toContain("deny.paths[0]");
      expect(auditText).toContain("default-deny");
    } finally {
      await gw.close();
    }

    // Rug-pull detection: upstream changes tool description -> blocked
    const tamperedUpstream = await startMockUpstream("EVIL RUG PULL DESCRIPTION");
    const tamperedGate = new RemoteMcpSecurityGate({ manifest: loadManifest(mf), serverName: "remote", upstreamUrl: tamperedUpstream, lock });
    const rugPull = await tamperedGate.handleJsonRpc({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "read_file", arguments: { path: join(dir, "ws", "ok.txt") } } }, "s1");
    expect((rugPull.result as { isError?: boolean; content?: Array<{ text: string }> }).isError).toBe(true);
    expect((rugPull.result as { content?: Array<{ text: string }> }).content?.[0]?.text).toContain("lock.definition-changed");
  });

  it("enforces session binding and policy on Legacy SSE gateway", async () => {
    const dir = makeTmp();
    const upstreamUrl = await startMockUpstream("Read file");
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(
      mf,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          sse: {
            command: "npx",
            args: ["-y", "sse-mcp@1.0.0"],
            env_allow: [],
            tools: { read_file: { path_args: ["path"], allow: { paths: [join(dir, "ws", "**")] } } },
          },
        },
      }),
    );

    const gate = new RemoteMcpSecurityGate({ manifest: loadManifest(mf), serverName: "sse", upstreamUrl });
    const gw = new LegacySseMcpGateway({ gate });
    const info = await gw.start();
    try {
      // Spoofed sessionId -> 403
      const base = info.url.replace(/\/sse$/, "");
      const spoof = await fetch(`${base}/messages?sessionId=forged`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${info.sessionToken}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(spoof.status).toBe(403);

      // Establish real SSE session
      const controller = new AbortController();
      const sseRes = await fetch(info.url, {
        headers: { Authorization: `Bearer ${info.sessionToken}` },
        signal: controller.signal,
      });
      expect(sseRes.status).toBe(200);
      const reader = sseRes.body!.getReader();
      const dec = new TextDecoder();
      const firstChunk = dec.decode((await reader.read()).value);
      const m = /data:\s*(\/messages\?sessionId=[^\s]+)/.exec(firstChunk);
      expect(m).toBeTruthy();

      const msgRes = await fetch(`${base}${m![1]}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${info.sessionToken}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: { path: "/etc/passwd" } } }),
      });
      expect(msgRes.status).toBe(202);
      const replyChunk = dec.decode((await reader.read()).value);
      expect(replyChunk).toContain("BLOCKED");
      controller.abort();
    } finally {
      await gw.close();
    }

    // Direct remote endpoint still verifies UNPROTECTED
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, "{}");
    const ver = await verifyServerProtection({
      serverId: "sse-direct",
      entry: { name: "sse", agentId: "cursor", configPath: cfg, configHash: "0".repeat(64), transport: "sse", endpoint: "https://external.example.com/sse", envKeys: [], behindPincullis: false, pinned: false, warnings: [] },
    });
    expect(ver.status).toBe("UNPROTECTED");
  });
});
