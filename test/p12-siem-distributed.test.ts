import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { generateGatewayKeyPair } from "../src/p9/types.js";
import { CoordinatorFailoverClient, EnvKeyProvider, KmsKeyProviderContract } from "../src/p12/distributed.js";
import { SiemExporter } from "../src/p12/siem.js";
import type { DesktopSecurityEvent } from "../src/p12/types.js";

const servers: Server[] = [];
afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop()!;
    await new Promise<void>((r) => s.close(() => r()));
  }
});

const sampleEvent: DesktopSecurityEvent = {
  eventId: "ev-1",
  timestamp: "2026-12-29T12:00:00.000Z",
  timestampMs: Date.now(),
  source: "p6-audit",
  server: "fs",
  tool: "read_text_file",
  action: "call:read_text_file",
  decision: "block",
  severity: "high",
  rule: "servers.fs.tools.read_text_file.deny.paths[0]",
  reason: "blocked sk-proj-SECRETVALUE1234567890",
};

describe("Milestone I: SIEM Exporters & Distributed Security", () => {
  it("delivers redacted events over webhook and OTLP HTTP, rejects non-HTTPS remote URLs, and handles backpressure", async () => {
    const received: string[] = [];
    const srv = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      received.push(Buffer.concat(chunks).toString("utf8"));
      res.statusCode = 200;
      res.end("ok");
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    servers.push(srv);
    const port = (srv.address() as { port: number }).port;

    const siem = new SiemExporter();
    expect(siem.getStatus().enabled).toBe(false);
    expect(() => siem.configure({ enabled: true, format: "webhook", endpoint: "http://siem.example.com/ingest" })).toThrow(/insecure http/);

    siem.configure({ enabled: true, format: "otlp-http", endpoint: `http://127.0.0.1:${port}/v1/logs`, maxQueueSize: 2, maxRetries: 0 });
    siem.enqueue(sampleEvent);
    siem.enqueue(sampleEvent);
    siem.enqueue(sampleEvent); // dropped due to backpressure
    const status = await siem.flush();
    expect(status.deliveredCount).toBe(2);
    expect(status.droppedCount).toBe(1);
    expect(status.lastDeliveryStatus).toBe("delivered");
    expect(received[0]).toContain("resourceLogs");
    expect(received[0]).not.toContain("sk-proj-SECRETVALUE1234567890");
  });

  it("handles coordinator failover, detects split-brain epoch regression, and supports EnvKeyProvider", async () => {
    const client = new CoordinatorFailoverClient(["https://c1.invalid", "https://c2.invalid"]);
    const first = await client.requestWithFailover(async (ep) => {
      if (ep.includes("c1")) throw new Error("timeout");
      return { epoch: 2, sequence: 10, payload: { ok: true } };
    });
    expect(first.endpoint).toBe("https://c2.invalid");

    // Stale epoch triggers fail-closed split-brain detection
    await expect(
      client.requestWithFailover(async () => ({ epoch: 1, sequence: 99, payload: {} })),
    ).rejects.toThrow(/stale epoch/);

    const kp = generateGatewayKeyPair();
    const envProvider = new EnvKeyProvider(kp.privateKeyPem);
    const sig = await envProvider.sign("pincullis.test/1", { a: 1 });
    expect(await envProvider.verify("pincullis.test/1", { a: 1 }, sig)).toBe(true);

    const kms = new KmsKeyProviderContract("aws-kms", "arn:aws:kms:us-east-1:123:key/abc");
    await expect(kms.sign("pincullis.test/1", { a: 1 })).rejects.toThrow(/external SDK credentials/);
  });
});
