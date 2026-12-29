import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stringify } from "yaml";
import { afterEach, describe, expect, it } from "vitest";
import { loadManifest } from "../src/manifest.js";
import {
  CoordinationRegistry,
  DistributedPolicyStore,
  HttpCoordinatorReplayBackend,
  P9GatewayRuntime,
  P9TransportClient,
  SharedFsReplayBackend,
  generateGatewayKeyPair,
  signPolicyBundle,
} from "../src/p9.js";
import { P10OperationsRuntime, P10SecurityAuditStore } from "../src/p10.js";
import { removeTempDirSync } from "../src/platform.js";
import { decide } from "../src/policy.js";

const P9_AUDIT_KEY = "p9-p11-audit-key-0123456789abcdef01234";
const P9_REPLAY_KEY = "p9-p11-replay-key-0123456789abcdef0123";
const P10_AUDIT_KEY = "p10-p11-audit-key-0123456789abcdef012";

const dirs: string[] = [];
function makeDir(prefix = "pc-p11-"): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

describe("P11 Independent Security Hardening & Cross-Phase Validation", () => {
  it("normalizes distributed policy denyPaths against traversal, dot segments, duplicate slashes, and backslashes", () => {
    const dir = makeDir();
    const now = Date.now();
    const authKp = generateGatewayKeyPair();
    const registry = new CoordinationRegistry({
      trustedAuthorities: [{ gateway_id: "auth-1", public_key_pem: authKp.publicKeyPem, roles: ["authority", "policy_publisher"] }],
      now,
    });
    const store = new DistributedPolicyStore({ stateDir: dir, hmacKey: P9_AUDIT_KEY });

    const bundle = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "p11-path-norm",
        version: 1,
        parentHash: "genesis",
        issuedAt: now,
        expiresAt: now + 60_000,
        publisherId: "auth-1",
        keyFingerprint: authKp.fingerprint,
        rules: {
          denyTools: [],
          denyPaths: ["/etc/shadow", "/workspace/secrets/**"],
          denyHosts: [],
          identityDeny: {},
          serverQuarantine: [],
          minTrustByTool: {},
        },
      },
      authKp.privateKeyPem,
    );
    expect(store.applyBundle(bundle, registry, now).ok).toBe(true);

    const bypassCandidates = [
      "/etc/shadow",
      "/etc/./shadow",
      "/etc/foo/../shadow",
      "/etc//shadow",
      "\\etc\\sub\\..\\shadow",
      "/workspace/secrets/key.pem",
      "/workspace/secrets/sub/../key.pem",
      "/workspace/public/../secrets/api.key",
    ];
    for (const candidate of bypassCandidates) {
      const decision = store.evaluate({ server: "fs", tool: "read_file", args: { path: candidate }, now });
      expect(decision.allow, `expected denial for ${candidate}`).toBe(false);
      expect(decision.rule).toBe("p9.policy.path-denied");
    }

    // Benign sibling path remains allowed.
    expect(store.evaluate({ server: "fs", tool: "read_file", args: { path: "/workspace/public/readme.md" }, now }).allow).toBe(true);
  });

  it("rejects prototype pollution payloads in persisted P9 policy, replay, and watermark state files", async () => {
    const dir = makeDir();
    const polDir = join(dir, "policy");
    const replayDir = join(dir, "replay");
    const wmDir = join(dir, "wm");
    const authKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();

    // Seed valid dirs via constructors.
    new DistributedPolicyStore({ stateDir: polDir, hmacKey: P9_AUDIT_KEY });
    new SharedFsReplayBackend({ stateDir: replayDir, hmacKey: P9_REPLAY_KEY });
    const dummyClient = new P9TransportClient({
      url: "http://127.0.0.1:9",
      senderId: "gw-1",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: authKp.publicKeyPem,
    });
    try {
      new HttpCoordinatorReplayBackend({ client: dummyClient, localStateDir: wmDir, hmacKey: P9_REPLAY_KEY });

      writeFileSync(join(polDir, "policy.state.json"), '{"__proto__":{"polluted":true}}', "utf8");
      expect(() => new DistributedPolicyStore({ stateDir: polDir, hmacKey: P9_AUDIT_KEY })).toThrow(/corrupt/i);

      writeFileSync(join(replayDir, "replay.state.json"), '{"__proto__":{"polluted":true}}', "utf8");
      writeFileSync(join(replayDir, "replay.checkpoint.json"), '{"epoch":1,"sequence":0,"stateHash":"0","mac":"0"}', "utf8");
      const sfs = new SharedFsReplayBackend({ stateDir: replayDir, hmacKey: P9_REPLAY_KEY });
      expect((await sfs.health()).ok).toBe(false);

      writeFileSync(join(wmDir, "replay.watermark.json"), '{"__proto__":{"polluted":true}}', "utf8");
      expect(() => new HttpCoordinatorReplayBackend({ client: dummyClient, localStateDir: wmDir, hmacKey: P9_REPLAY_KEY })).toThrow(/corrupt/i);
    } finally {
      dummyClient.close();
    }
  });

  it("serializes concurrent P9 gateway audit appends cleanly with intact HMAC chain", async () => {
    const dir = makeDir();
    const gwKp = generateGatewayKeyPair();
    const env = {
      PINCULLIS_P9_PRIVATE_KEY: gwKp.privateKeyPem,
      PINCULLIS_P9_AUDIT_KEY: P9_AUDIT_KEY,
      PINCULLIS_P9_REPLAY_KEY: P9_REPLAY_KEY,
    };
    const runtime = new P9GatewayRuntime(
      {
        mode: "enforce",
        gateway_id: "gw-p11",
        private_key_env: "PINCULLIS_P9_PRIVATE_KEY",
        audit_key_env: "PINCULLIS_P9_AUDIT_KEY",
        state_dir: join(dir, ".pincullis-p9"),
        policy: { require_signed: false, max_staleness_ms: 60_000, max_history: 10 },
        intel: { enabled: true, min_confidence: 0.7, min_corroborating_peers: 2, max_events: 100, default_ttl_ms: 60_000 },
        trusted_authorities: [],
      },
      dir,
      env,
    );
    await runtime.start();
    try {
      const calls = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          runtime.evaluateCall({ server: "fs", tool: `read_${i}` }),
        ),
      );
      expect(calls.every((c) => c.allow)).toBe(true);
    } finally {
      await runtime.close();
    }

    // Re-opening and calling start() verifies the entire HMAC chain + checkpoint integrity.
    const reopened = new P9GatewayRuntime(
      {
        mode: "enforce",
        gateway_id: "gw-p11",
        private_key_env: "PINCULLIS_P9_PRIVATE_KEY",
        audit_key_env: "PINCULLIS_P9_AUDIT_KEY",
        state_dir: join(dir, ".pincullis-p9"),
        policy: { require_signed: false, max_staleness_ms: 60_000, max_history: 10 },
        intel: { enabled: true, min_confidence: 0.7, min_corroborating_peers: 2, max_events: 100, default_ttl_ms: 60_000 },
        trusted_authorities: [],
      },
      dir,
      env,
    );
    await reopened.start();
    await reopened.close();
    const lines = readFileSync(join(dir, "pincullis.p9.gw-p11.audit.jsonl"), "utf8").trim().split(/\r?\n/);
    expect(lines).toHaveLength(10);
  });

  it("enforces cross-phase P8/P9/P10 manifest guards and protected-path isolation against MCP tools", async () => {
    const dir = makeDir();
    const authKp = generateGatewayKeyPair();

    // 1. Non-loopback plain HTTP coordinator URL rejected at manifest load.
    const badHttp = join(dir, "bad-http.yaml");
    writeFileSync(
      badHttp,
      stringify({
        version: 1,
        default: "deny",
        servers: { fs: { command: process.execPath, args: [], tools: {} } },
        p9: {
          mode: "enforce",
          gateway_id: "gw-1",
          coordinator: { url: "http://198.51.100.10:8443", gateway_id: "coord-1", public_key_pem: authKp.publicKeyPem },
        },
      }),
    );
    expect(() => loadManifest(badHttp)).toThrow(/must use https:\/\//i);

    // 2. Non-loopback unauthenticated P10 health host rejected at manifest load.
    const badHealth = join(dir, "bad-health.yaml");
    writeFileSync(
      badHealth,
      stringify({
        version: 1,
        default: "deny",
        servers: { fs: { command: process.execPath, args: [], tools: {} } },
        p10: { mode: "active", health: { enabled: true, host: "0.0.0.0", port: 9090 } },
      }),
    );
    expect(() => loadManifest(badHealth)).toThrow(/requires auth_token_env/i);

    // 3. Policy layer blocks MCP tool access to all P8/P9/P10 state dirs & control files even under allow: ["/**"].
    const permissiveTool = {
      path_args: ["path"],
      url_args: [],
      args: [],
      allow: { paths: [join(dir, "**")], hosts: [] },
      deny: { paths: [], hosts: [] },
    };
    const protectedTargets = [
      join(dir, ".pincullis-p9", "membership", "membership.state.json"),
      join(dir, ".pincullis-p10", "alerts.state.json"),
      join(dir, "pincullis.p8.gw-a.audit.jsonl"),
      join(dir, "pincullis.p9.gw-a.audit.jsonl"),
      join(dir, "pincullis.p10.audit.jsonl"),
    ];
    for (const target of protectedTargets) {
      const d = decide(permissiveTool, "servers.fs.tools.read_file", { path: target }, dir, []);
      expect("block" in d, `expected protected block for ${target}`).toBe(true);
    }

    // 4. Tampered P10 audit log causes P10OperationsRuntime startup to fail closed.
    const p10Dir = join(dir, ".pincullis-p10");
    const store = new P10SecurityAuditStore({ stateDir: p10Dir, auditKey: P10_AUDIT_KEY });
    store.append({
      schemaVersion: "p10.event/1",
      eventId: "evt-p11-1",
      correlationId: "cor-p11-1",
      timestamp: Date.now(),
      gatewayId: "gw-1",
      source: "p10",
      category: "lifecycle",
      severity: "info",
      outcome: "allow",
      rule: "p10.gateway.started",
      summary: "started",
    });
    writeFileSync(store.auditFile, readFileSync(store.auditFile, "utf8").replace("started", "tampered"), "utf8");
    expect(
      () =>
        new P10OperationsRuntime(
          {
            mode: "active",
            audit_key_env: "PINCULLIS_P10_AUDIT_KEY",
            state_dir: p10Dir,
            alerts: { auth_failure_threshold: 5, replay_threshold: 3, window_ms: 60_000, dedup_window_ms: 30_000, max_alerts: 100 },
            retention: { max_events: 1000, max_evidence_bytes: 262_144 },
          },
          dir,
          "gw-1",
          { PINCULLIS_P10_AUDIT_KEY: P10_AUDIT_KEY },
        ),
    ).toThrow(/verification failed/i);
  });
});
