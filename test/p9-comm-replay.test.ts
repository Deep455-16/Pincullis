import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { afterEach, describe, expect, it } from "vitest";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import {
  HttpCoordinatorReplayBackend,
  P9CoordinatorServer,
  P9TransportClient,
  SharedFsReplayBackend,
  generateGatewayKeyPair,
  hashPolicyBundle,
  signHeartbeatRequest,
  signMembershipAction,
  signPayload,
  signPolicyBundle,
  signRegisterRequest,
  signThreatEvent,
  signThreatRevocation,
  indicatorIdFor,
} from "../src/p9.js";
import { removeTempDirSync } from "../src/platform.js";
import { connectManagedStdioClient, type ManagedStdioSession } from "../src/upstream.js";
import { generateTestPki } from "./p9-tls-helper.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(HERE, "../dist/cli.js");
const RT_SERVER = resolve(HERE, "../dist/redteam-server.js");

const P8_AUDIT_KEY = "p8-audit-key-0123456789abcdef0123456789";
const P8_SECRET = "identity-secret-p9-test";
const P9_AUDIT_KEY = "p9-audit-key-0123456789abcdef0123456789";
const P9_REPLAY_KEY = "p9-replay-key-0123456789abcdef01234567";

const dirs: string[] = [];
const servers: P9CoordinatorServer[] = [];
const clients: P9TransportClient[] = [];
const sessions: ManagedStdioSession[] = [];

function makeDir(prefix = "pc-p9-"): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(d);
  return d;
}

function p8Token(identity: string, timestamp: number, nonce: string): string {
  const sig = createHmac("sha256", P8_SECRET).update(`${identity}.${timestamp}.${nonce}`).digest("base64url");
  return `${Buffer.from(String(timestamp)).toString("base64url")}.${Buffer.from(nonce).toString("base64url")}.${sig}`;
}

const textOf = (r: unknown) => ((r as { content?: { text?: string }[] }).content?.[0]?.text ?? "");

async function registerAndAuthorize(
  client: P9TransportClient,
  coordKp: ReturnType<typeof generateGatewayKeyPair>,
  gwId: string,
  gwKp: ReturnType<typeof generateGatewayKeyPair>,
  roles: ("gateway" | "policy_publisher" | "intel_reporter" | "authority")[],
  url: string,
) {
  const now = Date.now();
  const reg = await client.call(
    "membership.register",
    signRegisterRequest(
      {
        gatewayId: gwId,
        publicKeyPem: gwKp.publicKeyPem,
        keyFingerprint: gwKp.fingerprint,
        incarnationId: `inc-${gwId}`,
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
      },
      gwKp.privateKeyPem,
    ),
  );
  expect(reg.ok).toBe(true);

  const authClient = new P9TransportClient({
    url,
    senderId: "coord-1",
    privateKeyPem: coordKp.privateKeyPem,
    publicKeyPem: coordKp.publicKeyPem,
    coordinatorGatewayId: "coord-1",
    coordinatorPublicKeyPem: coordKp.publicKeyPem,
  });
  try {
    const authRes = await authClient.call(
      "membership.action",
      signMembershipAction(
        {
          actorId: "coord-1",
          action: "authorize",
          targetGatewayId: gwId,
          roles,
          reason: "test authorize",
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        coordKp.privateKeyPem,
      ),
    );
    expect(authRes.ok).toBe(true);
  } finally {
    authClient.close();
  }
}

afterEach(async () => {
  while (sessions.length) await sessions.pop()!.close().catch(() => {});
  while (clients.length) clients.pop()!.close();
  while (servers.length) await servers.pop()!.close().catch(() => {});
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

describe("P9 Secure Gateway-to-Gateway Communication", () => {
  it("enforces mutual auth, tampering detection, replay, downgrade, malformed/proto, oversized, and role authz", async () => {
    const stateDir = makeDir("pc-p9-srv-");
    const coordKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();
    const rogueKp = generateGatewayKeyPair();

    const coord = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir,
    });
    servers.push(coord);
    const { url } = await coord.start(0, "127.0.0.1");

    const gwClient = new P9TransportClient({
      url,
      senderId: "gw-1",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(gwClient);

    // Register (pending auth) -> authenticated but NOT authorized for ping (403).
    await gwClient.call(
      "membership.register",
      signRegisterRequest(
        {
          gatewayId: "gw-1",
          publicKeyPem: gwKp.publicKeyPem,
          keyFingerprint: gwKp.fingerprint,
          incarnationId: "inc-1",
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        gwKp.privateKeyPem,
      ),
    );
    const unauthPing = await gwClient.call("ping", {});
    expect(unauthPing.ok).toBe(false);
    expect(unauthPing.statusCode).toBe(403);
    expect(unauthPing.rule).toBe("p9.comm.unauthorized");

    // Authorize as regular gateway only.
    const coordClient = new P9TransportClient({
      url,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(coordClient);
    expect(
      (
        await coordClient.call(
          "membership.action",
          signMembershipAction(
            {
              actorId: "coord-1",
              action: "authorize",
              targetGatewayId: "gw-1",
              roles: ["gateway"],
              reason: "ok",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            coordKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);

    // Authorized ping works.
    expect((await gwClient.call("ping", {})).ok).toBe(true);

    // Separate operation authz: authorized gateway STILL gets 403 on policy.publish & membership.action.
    const pubDenied = await gwClient.call("policy.publish", {});
    expect(pubDenied.statusCode).toBe(403);
    expect(pubDenied.rule).toBe("p9.comm.unauthorized");
    const memDenied = await gwClient.call("membership.action", {});
    expect(memDenied.statusCode).toBe(403);

    // Wrong key authentication failure (401).
    const rogueClient = new P9TransportClient({
      url,
      senderId: "gw-1",
      privateKeyPem: rogueKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(rogueClient);
    const badAuth = await rogueClient.call("ping", {});
    expect(badAuth.statusCode).toBe(401);
    expect(badAuth.rule).toBe("p9.comm.auth-failed");

    // Replay of exact RPC nonce rejected (401).
    const fixedNonce = "rpc-replay-nonce-123456";
    expect((await gwClient.call("ping", {}, { nonce: fixedNonce })).ok).toBe(true);
    const replayed = await gwClient.call("ping", {}, { nonce: fixedNonce });
    expect(replayed.statusCode).toBe(401);
    expect(replayed.rule).toBe("p9.comm.replay");

    // Protocol downgrade (0.9 -> 426) and unsupported version (9.9 -> 400).
    const downgraded = await gwClient.call("ping", {}, { protocolVersion: "0.9" });
    expect(downgraded.statusCode).toBe(426);
    expect(downgraded.rule).toBe("p9.protocol.downgrade");
    const unsupported = await gwClient.call("ping", {}, { protocolVersion: "9.9" });
    expect(unsupported.statusCode).toBe(400);
    expect(unsupported.rule).toBe("p9.protocol.unsupported");

    // Tampered request envelope rejected (401).
    const unsigned = {
      protocolVersion: "1.0",
      messageId: "req-tamper-1",
      senderId: "gw-1",
      keyFingerprint: gwKp.fingerprint,
      operation: "ping",
      timestamp: Date.now(),
      nonce: randomBytes(16).toString("base64url"),
      payload: { a: 1 },
    };
    const sig = signPayload("p9.rpc.req/1", unsigned, gwKp.privateKeyPem);
    const tampered = await gwClient.sendRawEnvelope(JSON.stringify({ ...unsigned, payload: { a: 2 }, signature: sig }));
    expect(tampered.statusCode).toBe(401);

    // Malformed JSON and __proto__ prototype pollution rejected (400).
    expect((await gwClient.sendRawEnvelope("{bad json")).statusCode).toBe(400);
    expect((await gwClient.sendRawEnvelope('{"__proto__":{"polluted":true}}')).statusCode).toBe(400);

    // Oversized payload (>256 KiB) rejected (413).
    const big = await gwClient.sendRawEnvelope(JSON.stringify({ padding: "x".repeat(300_000) }));
    expect(big.statusCode).toBe(413);
    expect(big.rule).toBe("p9.comm.payload-too-large");

    // Response tampering / spoofed coordinator key rejected by client.
    const fakeServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const parsedReq = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { messageId: string; nonce: string };
        const body = JSON.stringify({
          protocolVersion: "1.0",
          messageId: "res-fake",
          requestMessageId: parsedReq.messageId,
          requestNonce: parsedReq.nonce,
          responderId: "coord-1",
          keyFingerprint: coordKp.fingerprint,
          ok: true,
          statusCode: 200,
          timestamp: Date.now(),
          signature: "A".repeat(86),
        });
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
        res.end(body);
      });
    });
    await new Promise<void>((r) => fakeServer.listen(0, "127.0.0.1", r));
    const fakePort = (fakeServer.address() as { port: number }).port;
    const spoofedClient = new P9TransportClient({
      url: `http://127.0.0.1:${fakePort}`,
      senderId: "gw-1",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(spoofedClient);
    await expect(spoofedClient.call("ping", {})).rejects.toThrow(/signature verification failed/i);
    fakeServer.closeAllConnections?.();
    await new Promise<void>((r) => fakeServer.close(() => r()));
  });
});

describe("P9 Distributed Replay Protection (Shared FS + Real Multi-Process Gateways)", () => {
  it("enforces atomic single-use consumption, tamper/rollback detection, and capacity limits on SharedFsReplayBackend", async () => {
    const dir = makeDir("pc-p9-sfs-");
    const b1 = new SharedFsReplayBackend({ stateDir: dir, hmacKey: P9_REPLAY_KEY, maxEntries: 3 });
    const b2 = new SharedFsReplayBackend({ stateDir: dir, hmacKey: P9_REPLAY_KEY, maxEntries: 3 });
    const now = Date.now();

    // Simultaneous consumption of the same key across two backend instances -> exactly 1 wins.
    const [r1, r2] = await Promise.all([
      b1.consume({ replayKey: "alice:100:nonce-xyz", expiresAt: now + 60_000, gatewayId: "gw-a", operation: "fs:read", now }),
      b2.consume({ replayKey: "alice:100:nonce-xyz", expiresAt: now + 60_000, gatewayId: "gw-b", operation: "fs:read", now }),
    ]);
    const wins = [r1, r2].filter((r) => r.accepted);
    const dups = [r1, r2].filter((r) => r.rule === "p9.replay.duplicate");
    expect(wins).toHaveLength(1);
    expect(dups).toHaveLength(1);

    // Fill to capacity (3), 4th fails closed.
    expect((await b1.consume({ replayKey: "k2", expiresAt: now + 60_000, gatewayId: "gw-a", operation: "fs:read", now })).accepted).toBe(true);
    expect((await b1.consume({ replayKey: "k3", expiresAt: now + 60_000, gatewayId: "gw-a", operation: "fs:read", now })).accepted).toBe(true);
    expect((await b1.consume({ replayKey: "k4", expiresAt: now + 60_000, gatewayId: "gw-a", operation: "fs:read", now })).rule).toBe("p9.replay.capacity-exceeded");

    // Expiration frees slots.
    expect((await b1.consume({ replayKey: "k5", expiresAt: now + 120_000, gatewayId: "gw-a", operation: "fs:read", now: now + 61_000 })).accepted).toBe(true);

    // Restart preserves consumed key.
    const b3 = new SharedFsReplayBackend({ stateDir: dir, hmacKey: P9_REPLAY_KEY, maxEntries: 3 });
    expect((await b3.consume({ replayKey: "k5", expiresAt: now + 120_000, gatewayId: "gw-c", operation: "fs:read", now: now + 62_000 })).rule).toBe("p9.replay.duplicate");

    // Tampered state fails closed.
    writeFileSync(join(dir, "replay.state.json"), '{"payload":{"epoch":1,"sequence":0,"entries":{}},"mac":"00"}', "utf8");
    const tamperedRes = await b3.consume({ replayKey: "k6", expiresAt: now + 120_000, gatewayId: "gw-c", operation: "fs:read", now: now + 62_000 });
    expect(tamperedRes.accepted).toBe(false);
    expect(tamperedRes.rule).toBe("p9.replay.state-corrupt");
  });

  it("blocks simultaneous P8 token replay, enforces live policy & threat intel, and fails closed on outage across TWO real gateway processes", async () => {
    const baseDir = makeDir("pc-p9-mp-");
    const coordStateDir = join(baseDir, "coord-state");
    const wsDir = join(baseDir, "ws");
    mkdirSync(wsDir);
    writeFileSync(join(wsDir, "ok.txt"), "hello-p9");

    const rtCfg = join(baseDir, "rt-server.json");
    writeFileSync(
      rtCfg,
      JSON.stringify({
        tools: [
          { name: "read_file", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
          { name: "blocked_by_policy", description: "Policy blocked", inputSchema: { type: "object", properties: {} } },
          { name: "flagged_by_intel", description: "Intel flagged", inputSchema: { type: "object", properties: {} } },
          { name: "get_env", description: "Environment", inputSchema: { type: "object", properties: {} } },
        ],
      }),
    );

    const coordKp = generateGatewayKeyPair();
    const gwAKp = generateGatewayKeyPair();
    const gwBKp = generateGatewayKeyPair();

    const coord = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: coordStateDir,
    });
    servers.push(coord);
    const { port, url } = await coord.start(0, "127.0.0.1");

    // Pre-register & authorize gw-a and gw-b.
    const clientA = new P9TransportClient({
      url,
      senderId: "gw-a",
      privateKeyPem: gwAKp.privateKeyPem,
      publicKeyPem: gwAKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    const clientB = new P9TransportClient({
      url,
      senderId: "gw-b",
      privateKeyPem: gwBKp.privateKeyPem,
      publicKeyPem: gwBKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(clientA, clientB);
    await registerAndAuthorize(clientA, coordKp, "gw-a", gwAKp, ["gateway", "intel_reporter"], url);
    await registerAndAuthorize(clientB, coordKp, "gw-b", gwBKp, ["gateway", "intel_reporter"], url);

    // Publish initial signed policy v1 blocking `blocked_by_policy`.
    const now = Date.now();
    const polV1 = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "mp-policy",
        version: 1,
        parentHash: "genesis",
        issuedAt: now,
        expiresAt: now + 300_000,
        publisherId: "coord-1",
        keyFingerprint: coordKp.fingerprint,
        rules: {
          denyTools: ["blocked_by_policy"],
          denyPaths: [],
          denyHosts: [],
          identityDeny: {},
          serverQuarantine: [],
          minTrustByTool: {},
        },
      },
      coordKp.privateKeyPem,
    );
    const coordClient = new P9TransportClient({
      url,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(coordClient);
    expect((await coordClient.call("policy.publish", polV1)).ok).toBe(true);

    // Publish corroborated threat indicator blocking `flagged_by_intel`.
    const mkIntel = (id: string, origin: string, kp: ReturnType<typeof generateGatewayKeyPair>) =>
      signThreatEvent(
        {
          schemaVersion: "p9.intel.event/1",
          eventId: id,
          originGatewayId: origin,
          keyFingerprint: kp.fingerprint,
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
          expiresAt: Date.now() + 300_000,
          category: "suspicious_tool",
          subjectType: "tool",
          subjectValue: "flagged_by_intel",
          confidence: 0.95,
          summary: "Confirmed hostile tool across cluster",
        },
        kp.privateKeyPem,
      );
    expect((await clientA.call("intel.publish", mkIntel("mp-intel-a", "gw-a", gwAKp))).ok).toBe(true);
    expect((await clientB.call("intel.publish", mkIntel("mp-intel-b", "gw-b", gwBKp))).payload).toMatchObject({ status: "verified" });

    // Build manifests for gw-a and gw-b sharing the same directory/server.
    const writeManifest = (name: string, gwId: string) => {
      const mf = join(baseDir, `${name}.yaml`);
      writeFileSync(
        mf,
        stringify({
          version: 1,
          default: "deny",
          servers: {
            rt: {
              command: process.execPath,
              args: [RT_SERVER, rtCfg],
              env_allow: ["PATH", "SAFE"],
              sandbox: { mode: "off" },
              tools: {
                read_file: { path_args: ["path"], args: [], allow: { paths: ["./ws/**"] }, deny: { paths: [] } },
                blocked_by_policy: { path_args: [], args: [], allow: {}, deny: {} },
                flagged_by_intel: { path_args: [], args: [], allow: {}, deny: {} },
                get_env: { path_args: [], args: [], allow: {}, deny: {} },
              },
            },
          },
          p8: {
            mode: "enforce",
            identity_env: "PINCULLIS_IDENTITY",
            token_env: "PINCULLIS_AUTH_TOKEN",
            audit_key_env: "PINCULLIS_P8_AUDIT_KEY",
            identities: [{ id: "analyst", secret_env: "PINCULLIS_ANALYST_SECRET", trust: "verified" }],
            permissions: [{ identity: "analyst", allow: ["*"], deny: [], trust_min: "verified" }],
          },
          p9: {
            mode: "enforce",
            gateway_id: gwId,
            private_key_env: "PINCULLIS_P9_PRIVATE_KEY",
            audit_key_env: "PINCULLIS_P9_AUDIT_KEY",
            state_dir: join(baseDir, "p9-gw-state"),
            coordinator: {
              url,
              gateway_id: "coord-1",
              public_key_pem: coordKp.publicKeyPem,
              timeout_ms: 5_000,
              heartbeat_interval_ms: 15_000,
              max_partition_grace_ms: 30_000,
            },
            replay: {
              backend: "coordinator",
              hmac_key_env: "PINCULLIS_P9_REPLAY_KEY",
            },
            trusted_authorities: [
              { gateway_id: "coord-1", public_key_pem: coordKp.publicKeyPem, roles: ["coordinator", "authority", "policy_publisher"] },
            ],
          },
        }),
      );
      return mf;
    };

    const mfA = writeManifest("gw-a", "gw-a");
    const mfB = writeManifest("gw-b", "gw-b");
    await createLock(loadManifest(mfA));

    // Manifest MUST reject exposing P9 reserved env vars to upstream servers.
    const badMf = join(baseDir, "bad-env.yaml");
    writeFileSync(
      badMf,
      stringify({
        version: 1,
        default: "deny",
        servers: {
          rt: {
            command: process.execPath,
            args: [RT_SERVER, rtCfg],
            env_allow: ["PINCULLIS_P9_PRIVATE_KEY"],
            tools: {},
          },
        },
        p9: {
          mode: "enforce",
          gateway_id: "gw-bad",
          private_key_env: "PINCULLIS_P9_PRIVATE_KEY",
          audit_key_env: "PINCULLIS_P9_AUDIT_KEY",
          state_dir: join(baseDir, "bad"),
        },
      }),
    );
    expect(() => loadManifest(badMf)).toThrow(/reserved P9 environment variable/i);

    const sharedToken = p8Token("analyst", Math.floor(Date.now() / 1000), "shared-cross-gw-nonce");
    const spawnGateway = async (mf: string, gwKp: ReturnType<typeof generateGatewayKeyPair>, tok: string) => {
      const s = await connectManagedStdioClient(
        {
          command: process.execPath,
          args: [CLI, "run", "-m", mf, "--", process.execPath, RT_SERVER, rtCfg],
          cwd: baseDir,
          env: {
            PATH: process.env.PATH ?? "",
            SAFE: "visible",
            PINCULLIS_IDENTITY: "analyst",
            PINCULLIS_AUTH_TOKEN: tok,
            PINCULLIS_ANALYST_SECRET: P8_SECRET,
            PINCULLIS_P8_AUDIT_KEY: P8_AUDIT_KEY,
            PINCULLIS_P9_PRIVATE_KEY: gwKp.privateKeyPem,
            PINCULLIS_P9_AUDIT_KEY: P9_AUDIT_KEY,
            PINCULLIS_P9_REPLAY_KEY: P9_REPLAY_KEY,
          },
          stderr: "pipe",
        },
        { name: "p9-mp-client", version: "1" },
      );
      sessions.push(s);
      return s;
    };

    const sA = await spawnGateway(mfA, gwAKp, sharedToken);
    const sB = await spawnGateway(mfB, gwBKp, sharedToken);

    // 1. Live distributed policy & verified threat intel block on BOTH real gateways (also hidden from listTools).
    const listedA = (await sA.client.listTools()).tools.map((t) => t.name);
    expect(listedA).toContain("read_file");
    expect(listedA).not.toContain("blocked_by_policy");
    expect(listedA).not.toContain("flagged_by_intel");

    // 2. Simultaneous invocation across TWO REAL GATEWAY PROCESSES with the EXACT SAME P8 token/nonce:
    //    Exactly ONE succeeds and the other MUST be rejected with p9.replay.duplicate!
    const [callA, callB] = await Promise.all([
      sA.client.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }),
      sB.client.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }),
    ]);
    const texts = [textOf(callA), textOf(callB)];
    expect(texts.filter((t) => !t.includes("BLOCKED"))).toHaveLength(1);
    expect(texts.filter((t) => t.includes("p9.replay.duplicate"))).toHaveLength(1);

    // 3. Verify credential isolation: close gw-a cleanly (releasing instance lock), respawn with fresh token, and inspect upstream env.
    await sA.close();
    const sEnv = await spawnGateway(mfA, gwAKp, p8Token("analyst", Math.floor(Date.now() / 1000), "env-check-nonce"));
    const envText = textOf(await sEnv.client.callTool({ name: "get_env", arguments: {} }));
    expect(envText).toContain("SAFE");
    expect(envText).not.toContain("PINCULLIS_P9_PRIVATE_KEY");
    expect(envText).not.toContain("PINCULLIS_P9_AUDIT_KEY");
    expect(envText).not.toContain("PINCULLIS_P9_REPLAY_KEY");

    // 4. Coordinator outage MUST fail closed (never silently fall back to P8 process-local allow!).
    await sB.close();
    const sOutageLive = await spawnGateway(mfB, gwBKp, p8Token("analyst", Math.floor(Date.now() / 1000), "outage-live-nonce"));
    await coord.close();
    const outageText = textOf(await sOutageLive.client.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }));
    expect(outageText).toContain("BLOCKED");
    expect(outageText).toContain("p9.policy.coordination-unavailable");
    await sOutageLive.close();
    await expect(
      spawnGateway(mfB, gwBKp, p8Token("analyst", Math.floor(Date.now() / 1000), "outage-startup-nonce")),
    ).rejects.toThrow();

    // 5. Coordinator restart against same stateDir retains consumed replay keys & policy high-water mark!
    const coordRestarted = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: coordStateDir,
    });
    servers.push(coordRestarted);
    const restartedInfo = await coordRestarted.start(port, "127.0.0.1");
    expect(coordRestarted.policyStore.getWatermark().version).toBe(1);
    // Attempting conflicting v1 after coordinator restart fails.
    const { signature: _oldSig, ...polV1Unsigned } = polV1;
    void _oldSig;
    expect(
      coordRestarted.policyStore.applyBundle(
        signPolicyBundle({ ...polV1Unsigned, rules: { ...polV1Unsigned.rules, denyTools: [] } }, coordKp.privateKeyPem),
        coordRestarted.registry,
        Date.now(),
      ).rule,
    ).toBe("p9.policy.conflict");
    // Replaying previously consumed replay key after restart is still rejected.
    expect(
      (await coordRestarted.replayBackend.consume({
        replayKey: "restart-test-key",
        expiresAt: Date.now() + 60_000,
        gatewayId: "gw-a",
        operation: "rt:read_file",
      })).accepted,
    ).toBe(true);
    await coordRestarted.close();
    const coordRestarted2 = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: coordStateDir,
    });
    servers.push(coordRestarted2);
    await coordRestarted2.start(restartedInfo.port, "127.0.0.1");
    expect(
      (await coordRestarted2.replayBackend.consume({
        replayKey: "restart-test-key",
        expiresAt: Date.now() + 60_000,
        gatewayId: "gw-a",
        operation: "rt:read_file",
      })).rule,
    ).toBe("p9.replay.duplicate");
    // Keep TS happy with hashPolicyBundle import usage.
    expect(hashPolicyBundle(polV1)).toHaveLength(64);
  }, 60_000);

  it("rejects stale replica leases and detects coordinator replay-state rollback", async () => {
    const dir = makeDir("pc-p9-stale-");
    const gwWmDir = makeDir("pc-p9-wm-");
    const coordKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();
    let fakeNow = Date.now();

    const coord = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: dir,
      leaseTtlMs: 5_000,
      nowFn: () => fakeNow,
    });
    servers.push(coord);
    const { url } = await coord.start(0, "127.0.0.1");

    const gwClient = new P9TransportClient({
      url,
      senderId: "gw-stale",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(gwClient);

    await gwClient.call(
      "membership.register",
      signRegisterRequest(
        {
          gatewayId: "gw-stale",
          publicKeyPem: gwKp.publicKeyPem,
          keyFingerprint: gwKp.fingerprint,
          incarnationId: "inc-stale",
          timestamp: fakeNow,
          nonce: randomBytes(16).toString("base64url"),
        },
        gwKp.privateKeyPem,
      ),
      { timestamp: fakeNow },
    );
    const authClient = new P9TransportClient({
      url,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(authClient);
    await authClient.call(
      "membership.action",
      signMembershipAction(
        {
          actorId: "coord-1",
          action: "authorize",
          targetGatewayId: "gw-stale",
          roles: ["gateway"],
          reason: "ok",
          timestamp: fakeNow,
          nonce: randomBytes(16).toString("base64url"),
        },
        coordKp.privateKeyPem,
      ),
      { timestamp: fakeNow },
    );

    const replayBackend = new HttpCoordinatorReplayBackend({
      client: gwClient,
      localStateDir: gwWmDir,
      hmacKey: P9_REPLAY_KEY,
    });

    // Advance watermark to sequence=1.
    const r1 = await gwClient.call<{ accepted: boolean; epoch: number; sequence: number }>(
      "replay.consume",
      { replayKeyHash: "a".repeat(64), expiresAt: fakeNow + 60_000, gatewayId: "gw-stale", operation: "rt:read" },
      { timestamp: fakeNow },
    );
    expect(r1.ok).toBe(true);
    expect(await replayBackend.health()).toMatchObject({ ok: true, sequence: 1 });

    // Expire gw-stale lease -> coordinator rejects replay.consume as stale replica.
    fakeNow += 10_000;
    const staleResp = await gwClient.call(
      "replay.consume",
      { replayKeyHash: "b".repeat(64), expiresAt: fakeNow + 60_000, gatewayId: "gw-stale", operation: "rt:read" },
      { timestamp: fakeNow },
    );
    expect(staleResp.ok).toBe(false);
    expect(staleResp.rule).toBe("p9.coord.stale");

    // Simulate rollback against a fresh coordinator at sequence=0 using the same gateway watermark (seq=1).
    const freshDir = makeDir("pc-p9-fresh-");
    const rolledCoord = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: freshDir,
      nowFn: () => fakeNow,
    });
    servers.push(rolledCoord);
    const { url: rolledUrl } = await rolledCoord.start(0, "127.0.0.1");
    const rolledClient = new P9TransportClient({
      url: rolledUrl,
      senderId: "gw-stale",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(rolledClient);
    await rolledClient.call(
      "membership.register",
      signRegisterRequest(
        {
          gatewayId: "gw-stale",
          publicKeyPem: gwKp.publicKeyPem,
          keyFingerprint: gwKp.fingerprint,
          incarnationId: "inc-rolled",
          timestamp: fakeNow,
          nonce: randomBytes(16).toString("base64url"),
        },
        gwKp.privateKeyPem,
      ),
      { timestamp: fakeNow },
    );
    const rolledAuth = new P9TransportClient({
      url: rolledUrl,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    clients.push(rolledAuth);
    await rolledAuth.call(
      "membership.action",
      signMembershipAction(
        {
          actorId: "coord-1",
          action: "authorize",
          targetGatewayId: "gw-stale",
          roles: ["gateway"],
          reason: "ok",
          timestamp: fakeNow,
          nonce: randomBytes(16).toString("base64url"),
        },
        coordKp.privateKeyPem,
      ),
      { timestamp: fakeNow },
    );

    const rolledBackend = new HttpCoordinatorReplayBackend({
      client: rolledClient,
      localStateDir: gwWmDir,
      hmacKey: P9_REPLAY_KEY,
    });
    const health = await rolledBackend.health();
    expect(health.ok).toBe(false);
    expect(health.reason).toContain("p9.replay.rollback");
  });
});

describe("P9 Coordinator Restart Safety & Persistent Revocation/Intel", () => {
  it("persists revocation, identity bindings, unauthorized state, leases, and threat intel across restarts and fails closed on tampering", async () => {
    const stateDir = makeDir("pc-p9-rst-");
    const coordKp = generateGatewayKeyPair();
    const gwAuthKp = generateGatewayKeyPair();
    const gwPendingKp = generateGatewayKeyPair();
    const gwRevokedKp = generateGatewayKeyPair();
    const attackerKp = generateGatewayKeyPair();
    const gwIntelKp = generateGatewayKeyPair();

    const c1 = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir,
    });
    servers.push(c1);
    const { url: url1 } = await c1.start(0, "127.0.0.1");

    const mkClient = (id: string, kp: ReturnType<typeof generateGatewayKeyPair>, targetUrl: string) => {
      const cli = new P9TransportClient({
        url: targetUrl,
        senderId: id,
        privateKeyPem: kp.privateKeyPem,
        publicKeyPem: kp.publicKeyPem,
        coordinatorGatewayId: "coord-1",
        coordinatorPublicKeyPem: coordKp.publicKeyPem,
      });
      clients.push(cli);
      return cli;
    };

    const coordCli1 = mkClient("coord-1", coordKp, url1);
    const authCli1 = mkClient("gw-auth", gwAuthKp, url1);
    const pendingCli1 = mkClient("gw-pending", gwPendingKp, url1);
    const revokedCli1 = mkClient("gw-revoked", gwRevokedKp, url1);
    const intelCli1 = mkClient("gw-intel", gwIntelKp, url1);

    await registerAndAuthorize(authCli1, coordKp, "gw-auth", gwAuthKp, ["gateway", "intel_reporter"], url1);
    await registerAndAuthorize(intelCli1, coordKp, "gw-intel", gwIntelKp, ["gateway", "intel_reporter"], url1);
    await registerAndAuthorize(revokedCli1, coordKp, "gw-revoked", gwRevokedKp, ["gateway"], url1);
    // Register gw-pending WITHOUT authorizing it.
    expect(
      (
        await pendingCli1.call(
          "membership.register",
          signRegisterRequest(
            {
              gatewayId: "gw-pending",
              publicKeyPem: gwPendingKp.publicKeyPem,
              keyFingerprint: gwPendingKp.fingerprint,
              incarnationId: "inc-pending",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            gwPendingKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);

    // Publish corroborated threat indicator (to survive restart) + one revoked indicator (must stay revoked).
    const mkEvt = (id: string, origin: string, kp: ReturnType<typeof generateGatewayKeyPair>, tool: string, nonce: string) =>
      signThreatEvent(
        {
          schemaVersion: "p9.intel.event/1",
          eventId: id,
          originGatewayId: origin,
          keyFingerprint: kp.fingerprint,
          timestamp: Date.now(),
          nonce,
          expiresAt: Date.now() + 300_000,
          category: "suspicious_tool",
          subjectType: "tool",
          subjectValue: tool,
          confidence: 0.95,
          summary: "Restart persistence test observation",
        },
        kp.privateKeyPem,
      );
    const dupEvt = mkEvt("rst-evt-a", "gw-auth", gwAuthKp, "persist_bad_tool", "rst-nonce-a-1234");
    expect((await authCli1.call("intel.publish", dupEvt)).ok).toBe(true);
    expect((await intelCli1.call("intel.publish", mkEvt("rst-evt-b", "gw-intel", gwIntelKp, "persist_bad_tool", "rst-nonce-b-1234"))).payload).toMatchObject({ status: "verified" });

    // Create & revoke a second indicator via authority.
    expect((await coordCli1.call("intel.publish", mkEvt("rst-rev-evt", "coord-1", coordKp, "revoked_bad_tool", "rst-rev-nonce-1"))).payload).toMatchObject({ status: "verified" });
    const revIndId = indicatorIdFor("suspicious_tool", "tool", "revoked_bad_tool");
    expect(
      (
        await coordCli1.call(
          "intel.revoke",
          signThreatRevocation(
            {
              schemaVersion: "p9.intel.revocation/1",
              actorId: "coord-1",
              keyFingerprint: coordKp.fingerprint,
              indicatorId: revIndId,
              reason: "false positive",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            coordKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);

    // Revoke gw-revoked BEFORE coordinator restart.
    expect(
      (
        await coordCli1.call(
          "membership.action",
          signMembershipAction(
            {
              actorId: "coord-1",
              action: "revoke",
              targetGatewayId: "gw-revoked",
              reason: "compromised before restart",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            coordKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);

    // Restart coordinator cleanly against the SAME stateDir.
    await c1.close();
    const c2 = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir,
    });
    servers.push(c2);
    const { url: url2 } = await c2.start(0, "127.0.0.1");

    const coordCli2 = mkClient("coord-1", coordKp, url2);
    const authCli2 = mkClient("gw-auth", gwAuthKp, url2);
    const pendingCli2 = mkClient("gw-pending", gwPendingKp, url2);
    const revokedCli2 = mkClient("gw-revoked", gwRevokedKp, url2);
    const spoofCli2 = mkClient("gw-auth", attackerKp, url2);

    // 1. Revoked gateway stays permanently revoked (cannot re-register, heartbeat, call ping, or be re-authorized).
    expect(
      (
        await revokedCli2.call(
          "membership.register",
          signRegisterRequest(
            {
              gatewayId: "gw-revoked",
              publicKeyPem: gwRevokedKp.publicKeyPem,
              keyFingerprint: gwRevokedKp.fingerprint,
              incarnationId: "inc-rev-after",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            gwRevokedKp.privateKeyPem,
          ),
        )
      ).rule,
    ).toBe("p9.coord.revoked");
    expect((await revokedCli2.call("ping", {})).rule).toBe("p9.coord.revoked");
    expect(
      (
        await coordCli2.call(
          "membership.action",
          signMembershipAction(
            {
              actorId: "coord-1",
              action: "authorize",
              targetGatewayId: "gw-revoked",
              roles: ["gateway"],
              reason: "must stay denied",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            coordKp.privateKeyPem,
          ),
        )
      ).rule,
    ).toBe("p9.coord.revoked");

    // 2. Identity conflict still blocked after restart (at BOTH transport auth and registry layers).
    const spoofReg = signRegisterRequest(
      {
        gatewayId: "gw-auth",
        publicKeyPem: attackerKp.publicKeyPem,
        keyFingerprint: attackerKp.fingerprint,
        incarnationId: "inc-spoof",
        timestamp: Date.now(),
        nonce: randomBytes(16).toString("base64url"),
      },
      attackerKp.privateKeyPem,
    );
    expect((await spoofCli2.call("membership.register", spoofReg)).rule).toBe("p9.comm.auth-failed");
    expect(c2.registry.register(spoofReg, Date.now()).rule).toBe("p9.coord.identity-conflict");

    // 3. Unauthorized gateway stays unauthorized after restart.
    expect((await pendingCli2.call("ping", {})).rule).toBe("p9.comm.unauthorized");

    // 4. Non-authority lease expired on reload -> replay.consume fails until fresh signed heartbeat.
    expect(
      (
        await authCli2.call("replay.consume", {
          replayKeyHash: "c".repeat(64),
          expiresAt: Date.now() + 60_000,
          gatewayId: "gw-auth",
          operation: "rt:read",
        })
      ).rule,
    ).toBe("p9.coord.stale");
    expect(
      (
        await authCli2.call(
          "membership.heartbeat",
          signHeartbeatRequest(
            {
              gatewayId: "gw-auth",
              keyFingerprint: gwAuthKp.fingerprint,
              incarnationId: "inc-gw-auth",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            gwAuthKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);
    expect(
      (
        await authCli2.call("replay.consume", {
          replayKeyHash: "c".repeat(64),
          expiresAt: Date.now() + 60_000,
          gatewayId: "gw-auth",
          operation: "rt:read",
        })
      ).ok,
    ).toBe(true);

    // 5. Threat intel persisted: active verified indicator recovered, revoked indicator stays revoked, duplicate event rejected.
    const fetched = await authCli2.call<{ indicators: { subjectValue: string }[] }>("intel.fetch", {});
    expect(fetched.ok).toBe(true);
    expect(fetched.payload?.indicators.map((i) => i.subjectValue)).toEqual(["persist_bad_tool"]);
    expect((await authCli2.call("intel.publish", dupEvt)).rule).toBe("p9.intel.duplicate");

    await c2.close();

    // 6. Tampered membership.state.json and intel.state.json fail closed at startup.
    const memFile = join(stateDir, "membership", "membership.state.json");
    writeFileSync(memFile, '{"payload":{"schemaVersion":"p9.coord.state/1","version":1,"members":[],"nonces":{}},"mac":"00"}', "utf8");
    expect(
      () =>
        new P9CoordinatorServer({
          gatewayId: "coord-1",
          privateKeyPem: coordKp.privateKeyPem,
          publicKeyPem: coordKp.publicKeyPem,
          auditKey: P9_AUDIT_KEY,
          replayHmacKey: P9_REPLAY_KEY,
          stateDir,
        }),
    ).toThrow(/coordination state integrity/i);

    const intelOnlyDir = makeDir("pc-p9-itamp-");
    const c3 = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: intelOnlyDir,
    });
    await c3.start(0, "127.0.0.1");
    const iCli = mkClient("coord-1", coordKp, c3.getUrl()!);
    await iCli.call("intel.publish", mkEvt("itamp-evt", "coord-1", coordKp, "x", "itamp-nonce-1"));
    await c3.close();
    const intelFile = join(intelOnlyDir, "intel", "intel.state.json");
    writeFileSync(intelFile, '{"payload":{"schemaVersion":"p9.intel.state/1","observations":[],"revokedEvents":[],"revokedIndicators":{},"nonces":{}},"mac":"00"}', "utf8");
    expect(
      () =>
        new P9CoordinatorServer({
          gatewayId: "coord-1",
          privateKeyPem: coordKp.privateKeyPem,
          publicKeyPem: coordKp.publicKeyPem,
          auditKey: P9_AUDIT_KEY,
          replayHmacKey: P9_REPLAY_KEY,
          stateDir: intelOnlyDir,
        }),
    ).toThrow(/threat intelligence state integrity/i);
  });
});

describe("P9 Transport Security (Loopback Guard & Real TLS 1.3 / mTLS)", () => {
  it("enforces loopback-only plain HTTP, rejects invalid/partial TLS config, and validates mutual TLS 1.3 peers", async () => {
    const stateDir = makeDir("pc-p9-tls-");
    const pkiDir = makeDir("pc-p9-pki-");
    const pki = generateTestPki(pkiDir);
    const coordKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();
    const unauthKp = generateGatewayKeyPair();

    // 1. Non-loopback HTTP bind rejected without TLS 1.3+mTLS or explicit trustedTlsTerminator.
    const plainSrv = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: join(stateDir, "plain"),
    });
    servers.push(plainSrv);
    await expect(plainSrv.start(0, "0.0.0.0")).rejects.toThrow(/non-loopback host/i);
    await expect(plainSrv.start(0, "192.0.2.10")).rejects.toThrow(/non-loopback host/i);
    // Loopback HTTP allowed for local development.
    const loopInfo = await plainSrv.start(0, "127.0.0.1");
    expect(loopInfo.url.startsWith("http://127.0.0.1:")).toBe(true);
    await plainSrv.close();

    // 2. Non-loopback client http:// rejected.
    expect(
      () =>
        new P9TransportClient({
          url: "http://example.com:8443",
          senderId: "gw-1",
          privateKeyPem: gwKp.privateKeyPem,
          publicKeyPem: gwKp.publicKeyPem,
          coordinatorGatewayId: "coord-1",
          coordinatorPublicKeyPem: coordKp.publicKeyPem,
        }),
    ).toThrow(/non-loopback host/i);

    // 3. Partial / invalid TLS config rejected (zero silent fallback to HTTP).
    expect(
      () =>
        new P9CoordinatorServer({
          gatewayId: "coord-1",
          privateKeyPem: coordKp.privateKeyPem,
          publicKeyPem: coordKp.publicKeyPem,
          auditKey: P9_AUDIT_KEY,
          replayHmacKey: P9_REPLAY_KEY,
          stateDir: join(stateDir, "bad-tls-1"),
          tls: { cert_file: pki.serverCertFile, reject_unauthorized: true },
        }),
    ).toThrow(/cert_file and key_file/i);
    expect(
      () =>
        new P9CoordinatorServer({
          gatewayId: "coord-1",
          privateKeyPem: coordKp.privateKeyPem,
          publicKeyPem: coordKp.publicKeyPem,
          auditKey: P9_AUDIT_KEY,
          replayHmacKey: P9_REPLAY_KEY,
          stateDir: join(stateDir, "bad-tls-2"),
          tls: {
            cert_file: pki.serverCertFile,
            key_file: pki.serverKeyFile,
            ca_file: pki.caCertFile,
            reject_unauthorized: false as unknown as true,
          },
        }),
    ).toThrow(/cannot be disabled/i);
    expect(
      () =>
        new P9CoordinatorServer({
          gatewayId: "coord-1",
          privateKeyPem: coordKp.privateKeyPem,
          publicKeyPem: coordKp.publicKeyPem,
          auditKey: P9_AUDIT_KEY,
          replayHmacKey: P9_REPLAY_KEY,
          stateDir: join(stateDir, "bad-tls-3"),
          tls: { cert_file: join(pkiDir, "missing.pem"), key_file: pki.serverKeyFile, reject_unauthorized: true },
        }),
    ).toThrow(/could not be read/i);

    // 4. Real TLS 1.3 + mutual TLS coordinator.
    const mtlsSrv = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: join(stateDir, "mtls"),
      tls: {
        cert_file: pki.serverCertFile,
        key_file: pki.serverKeyFile,
        ca_file: pki.caCertFile,
        reject_unauthorized: true,
      },
    });
    servers.push(mtlsSrv);
    const { url: mtlsUrl } = await mtlsSrv.start(0, "127.0.0.1");
    expect(mtlsUrl.startsWith("https://127.0.0.1:")).toBe(true);

    const validTlsOpts = {
      ca_file: pki.caCertFile,
      cert_file: pki.clientCertFile,
      key_file: pki.clientKeyFile,
      reject_unauthorized: true as const,
    };
    const coordMtls = new P9TransportClient({
      url: mtlsUrl,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
      tls: validTlsOpts,
    });
    const gwMtls = new P9TransportClient({
      url: mtlsUrl,
      senderId: "gw-mtls",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
      tls: validTlsOpts,
    });
    const unauthMtls = new P9TransportClient({
      url: mtlsUrl,
      senderId: "gw-unauth",
      privateKeyPem: unauthKp.privateKeyPem,
      publicKeyPem: unauthKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
      tls: validTlsOpts,
    });
    const rogueMtls = new P9TransportClient({
      url: mtlsUrl,
      senderId: "gw-mtls",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
      tls: {
        ca_file: pki.caCertFile,
        cert_file: pki.rogueClientCertFile,
        key_file: pki.rogueClientKeyFile,
        reject_unauthorized: true,
      },
    });
    clients.push(coordMtls, gwMtls, unauthMtls, rogueMtls);

    // Valid mTLS client cert + authorized gateway succeeds.
    expect(
      (
        await gwMtls.call(
          "membership.register",
          signRegisterRequest(
            {
              gatewayId: "gw-mtls",
              publicKeyPem: gwKp.publicKeyPem,
              keyFingerprint: gwKp.fingerprint,
              incarnationId: "inc-mtls",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            gwKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);
    expect(
      (
        await coordMtls.call(
          "membership.action",
          signMembershipAction(
            {
              actorId: "coord-1",
              action: "authorize",
              targetGatewayId: "gw-mtls",
              roles: ["gateway"],
              reason: "mtls peer approved",
              timestamp: Date.now(),
              nonce: randomBytes(16).toString("base64url"),
            },
            coordKp.privateKeyPem,
          ),
        )
      ).ok,
    ).toBe(true);
    expect((await gwMtls.call("ping", {})).ok).toBe(true);

    // Protocol downgrade over TLS 1.3 + mTLS still rejected (426).
    const down = await gwMtls.call("ping", {}, { protocolVersion: "0.9" });
    expect(down.statusCode).toBe(426);
    expect(down.rule).toBe("p9.protocol.downgrade");

    // Valid mTLS client cert + unauthorized gateway STILL rejected with 403 (TLS auth !== authorization).
    await unauthMtls.call(
      "membership.register",
      signRegisterRequest(
        {
          gatewayId: "gw-unauth",
          publicKeyPem: unauthKp.publicKeyPem,
          keyFingerprint: unauthKp.fingerprint,
          incarnationId: "inc-unauth",
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        unauthKp.privateKeyPem,
      ),
    );
    const unauthPing = await unauthMtls.call("ping", {});
    expect(unauthPing.statusCode).toBe(403);
    expect(unauthPing.rule).toBe("p9.comm.unauthorized");

    // Untrusted/rogue peer client cert rejected at TLS handshake.
    await expect(rogueMtls.call("ping", {})).rejects.toThrow();
  });
});
