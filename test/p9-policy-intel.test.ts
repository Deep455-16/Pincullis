import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CoordinationRegistry,
  DistributedPolicyStore,
  ThreatIntelEngine,
  generateGatewayKeyPair,
  hashPolicyBundle,
  indicatorIdFor,
  signMembershipAction,
  signPolicyBundle,
  signRegisterRequest,
  signThreatEvent,
  signThreatRevocation,
} from "../src/p9.js";
import { removeTempDirSync } from "../src/platform.js";

const dirs: string[] = [];
function makeDir(): string {
  const d = mkdtempSync(join(tmpdir(), "pc-p9-pol-"));
  dirs.push(d);
  return d;
}
afterEach(() => {
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

const HMAC_KEY = "p9-policy-hmac-key-0123456789abcdef012345";

function setupRegistry(now: number) {
  const authority = generateGatewayKeyPair();
  const publisher = generateGatewayKeyPair();
  const peerA = generateGatewayKeyPair();
  const peerB = generateGatewayKeyPair();
  const regular = generateGatewayKeyPair();

  const registry = new CoordinationRegistry({
    trustedAuthorities: [
      { gateway_id: "auth-1", public_key_pem: authority.publicKeyPem, roles: ["authority"] },
    ],
    leaseTtlMs: 60_000,
    now,
  });

  const registerAndAuth = (id: string, kp: ReturnType<typeof generateGatewayKeyPair>, roles: ("gateway" | "policy_publisher" | "intel_reporter")[]) => {
    registry.register(
      signRegisterRequest(
        {
          gatewayId: id,
          publicKeyPem: kp.publicKeyPem,
          keyFingerprint: kp.fingerprint,
          incarnationId: `inc-${id}`,
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        kp.privateKeyPem,
      ),
      now,
    );
    registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "auth-1",
          action: "authorize",
          targetGatewayId: id,
          roles,
          reason: "test setup",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        authority.privateKeyPem,
      ),
      now,
    );
  };

  registerAndAuth("pub-1", publisher, ["policy_publisher"]);
  registerAndAuth("peer-a", peerA, ["gateway", "intel_reporter"]);
  registerAndAuth("peer-b", peerB, ["gateway", "intel_reporter"]);
  registerAndAuth("peer-reg", regular, ["gateway"]);

  return { registry, authority, publisher, peerA, peerB, regular };
}

describe("P9 Distributed Policy Enforcement", () => {
  it("validates signatures, publisher authz, expiration, monotonic restriction, and fail-closed outage/partition", () => {
    const dir = makeDir();
    const now = 1_700_000_000_000;
    const { registry, publisher, regular } = setupRegistry(now);
    const store = new DistributedPolicyStore({ stateDir: dir, hmacKey: HMAC_KEY });

    // Missing required signed policy fails closed.
    expect(store.evaluate({ server: "fs", tool: "read", now }).rule).toBe("p9.policy.missing");

    const v1Unsigned = {
      schemaVersion: "p9.policy/1" as const,
      policyId: "pol-main",
      version: 1,
      parentHash: "genesis",
      issuedAt: now,
      expiresAt: now + 60_000,
      publisherId: "pub-1",
      keyFingerprint: publisher.fingerprint,
      rules: {
        denyTools: ["danger_*"],
        denyPaths: ["/etc/shadow"],
        denyHosts: ["*.evil.example"],
        identityDeny: { alice: ["secret_tool"] },
        serverQuarantine: ["bad-srv"],
        minTrustByTool: { write_file: "privileged" as const },
      },
    };
    const v1 = signPolicyBundle(v1Unsigned, publisher.privateKeyPem);

    // Tampered policy rejected.
    const tampered = { ...v1, rules: { ...v1.rules, denyTools: [] } };
    expect(store.applyBundle(tampered, registry, now).rule).toBe("p9.policy.signature-invalid");

    // Unauthorized publisher rejected.
    const unauth = signPolicyBundle(
      { ...v1Unsigned, publisherId: "peer-reg", keyFingerprint: regular.fingerprint },
      regular.privateKeyPem,
    );
    expect(store.applyBundle(unauth, registry, now).rule).toBe("p9.policy.publisher-unauthorized");

    // Valid bundle accepted.
    const applied = store.applyBundle(v1, registry, now);
    expect(applied.ok).toBe(true);
    expect(applied.version).toBe(1);

    // Idempotent redelivery accepted.
    expect(store.applyBundle(v1, registry, now).idempotent).toBe(true);

    // Enforcement rules.
    expect(store.evaluate({ server: "bad-srv", tool: "read", now }).rule).toBe("p9.policy.server-quarantined");
    expect(store.evaluate({ server: "fs", tool: "danger_exec", now }).rule).toBe("p9.policy.tool-denied");
    expect(store.evaluate({ server: "fs", tool: "secret_tool", identity: "alice", trust: "privileged", now }).rule).toBe("p9.policy.identity-denied");
    expect(store.evaluate({ server: "fs", tool: "write_file", identity: "bob", trust: "verified", now }).rule).toBe("p9.policy.trust-minimum");
    expect(store.evaluate({ server: "fs", tool: "write_file", identity: "bob", trust: "privileged", now }).allow).toBe(true);
    expect(store.evaluate({ server: "fs", tool: "read", args: { path: "/etc/shadow" }, now }).rule).toBe("p9.policy.path-denied");
    expect(store.evaluate({ server: "fs", tool: "fetch", args: { url: "https://a.evil.example/x" }, now }).rule).toBe("p9.policy.host-denied");

    // Fail-closed on coordination outage, partition, and expiration.
    expect(store.evaluate({ server: "fs", tool: "read", now, coordinationUnavailable: true }).rule).toBe("p9.policy.coordination-unavailable");
    expect(store.evaluate({ server: "fs", tool: "read", now, partitioned: true }).rule).toBe("p9.policy.partitioned");
    expect(store.evaluate({ server: "fs", tool: "read", now: now + 61_000 }).rule).toBe("p9.policy.expired");
  });

  it("rejects rollback across restarts, broken chains, and concurrent conflicting updates", () => {
    const dir = makeDir();
    const now = 1_700_000_000_000;
    const { registry, publisher } = setupRegistry(now);
    const store1 = new DistributedPolicyStore({ stateDir: dir, hmacKey: HMAC_KEY });

    const v1 = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "pol-chain",
        version: 1,
        parentHash: "genesis",
        issuedAt: now,
        expiresAt: now + 120_000,
        publisherId: "pub-1",
        keyFingerprint: publisher.fingerprint,
        rules: { denyTools: ["a"], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: [], minTrustByTool: {} },
      },
      publisher.privateKeyPem,
    );
    expect(store1.applyBundle(v1, registry, now).ok).toBe(true);

    // Broken parentHash rejected.
    const badChain = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "pol-chain",
        version: 2,
        parentHash: "0".repeat(64),
        issuedAt: now + 1000,
        expiresAt: now + 120_000,
        publisherId: "pub-1",
        keyFingerprint: publisher.fingerprint,
        rules: { denyTools: ["a", "b"], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: [], minTrustByTool: {} },
      },
      publisher.privateKeyPem,
    );
    expect(store1.applyBundle(badChain, registry, now + 1000).rule).toBe("p9.policy.chain-broken");

    // Proper v2 succeeds.
    const v2 = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "pol-chain",
        version: 2,
        parentHash: hashPolicyBundle(v1),
        issuedAt: now + 1000,
        expiresAt: now + 120_000,
        publisherId: "pub-1",
        keyFingerprint: publisher.fingerprint,
        rules: { denyTools: ["a", "b"], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: [], minTrustByTool: {} },
      },
      publisher.privateKeyPem,
    );
    expect(store1.applyBundle(v2, registry, now + 1000).ok).toBe(true);

    // Conflicting v2 deterministically rejected and recorded.
    const v2Conflict = signPolicyBundle(
      {
        schemaVersion: "p9.policy/1",
        policyId: "pol-chain",
        version: 2,
        parentHash: hashPolicyBundle(v1),
        issuedAt: now + 1000,
        expiresAt: now + 120_000,
        publisherId: "pub-1",
        keyFingerprint: publisher.fingerprint,
        rules: { denyTools: ["c"], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: [], minTrustByTool: {} },
      },
      publisher.privateKeyPem,
    );
    expect(store1.applyBundle(v2Conflict, registry, now + 1000).rule).toBe("p9.policy.conflict");
    expect(store1.getConflicts()).toHaveLength(1);

    // Simulate gateway restart: high-water mark persists and blocks rollback to v1.
    const store2 = new DistributedPolicyStore({ stateDir: dir, hmacKey: HMAC_KEY });
    expect(store2.getWatermark().version).toBe(2);
    expect(store2.applyBundle(v1, registry, now + 2000).rule).toBe("p9.policy.rollback");
    expect(store2.evaluate({ server: "fs", tool: "b", now: now + 2000 }).rule).toBe("p9.policy.tool-denied");
  });
});

describe("P9 Shared Threat Intelligence", () => {
  it("separates observed events, verified indicators, and deny-only decisions with corroboration and revocation", () => {
    const now = 1_700_000_000_000;
    const { registry, authority, peerA, peerB } = setupRegistry(now);
    const engine = new ThreatIntelEngine({ min_confidence: 0.7, min_corroborating_peers: 2 });
    registry.onRevoke((id, ts) => engine.onPeerRevoked(id, ts, registry));

    const makeEvent = (
      id: string,
      origin: string,
      kp: ReturnType<typeof generateGatewayKeyPair>,
      overrides: Partial<{ confidence: number; summary: string; nonce: string; expiresAt: number; subjectValue: string }> = {},
    ) =>
      signThreatEvent(
        {
          schemaVersion: "p9.intel.event/1",
          eventId: id,
          originGatewayId: origin,
          keyFingerprint: kp.fingerprint,
          timestamp: now,
          nonce: overrides.nonce ?? randomBytes(16).toString("base64url"),
          expiresAt: overrides.expiresAt ?? now + 60_000,
          category: "suspicious_tool",
          subjectType: "tool",
          subjectValue: overrides.subjectValue ?? "evil_tool",
          confidence: overrides.confidence ?? 0.9,
          summary: overrides.summary ?? "Observed repeated exfiltration attempts",
        },
        kp.privateKeyPem,
      );

    // Stage 1: Single regular-peer event is observed only (NOT blocking).
    const evA = makeEvent("evt-a-1", "peer-a", peerA, { nonce: "nonce-intel-a-1" });
    const resA = engine.ingestObservation(evA, registry, now);
    expect(resA.accepted).toBe(true);
    expect(resA.status).toBe("observed");
    expect(engine.evaluate({ server: "fs", tool: "evil_tool", now }).allow).toBe(true);

    // Duplicate eventId and nonce replay rejected.
    expect(engine.ingestObservation(evA, registry, now).rule).toBe("p9.intel.duplicate");
    expect(engine.ingestObservation(makeEvent("evt-a-dupnonce", "peer-a", peerA, { nonce: "nonce-intel-a-1" }), registry, now).rule).toBe("p9.intel.replay");

    // Stage 2: Second distinct peer corroborates -> promoted to VerifiedThreatIndicator.
    const evB = makeEvent("evt-b-1", "peer-b", peerB);
    const resB = engine.ingestObservation(evB, registry, now);
    expect(resB.accepted).toBe(true);
    expect(resB.status).toBe("verified");

    // Stage 3: Deny-only enforcement now blocks evil_tool.
    const decision = engine.evaluate({ server: "fs", tool: "evil_tool", now });
    expect(decision.allow).toBe(false);
    expect(decision.rule).toBe("p9.intel.blocked.suspicious_tool");
    expect(engine.evaluate({ server: "fs", tool: "safe_tool", now }).allow).toBe(true);

    // Revoking compromised peer-a invalidates its observations and demotes indicator below threshold!
    registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "auth-1",
          action: "revoke",
          targetGatewayId: "peer-a",
          reason: "compromised",
          timestamp: now + 100,
          nonce: randomBytes(16).toString("base64url"),
        },
        authority.privateKeyPem,
      ),
      now + 100,
    );
    expect(engine.listVerifiedIndicators(now + 100)).toHaveLength(0);
    expect(engine.evaluate({ server: "fs", tool: "evil_tool", now: now + 100 }).allow).toBe(true);

    // Authority corroboration promotes indicator and signed revocation removes it.
    const evAuth = makeEvent("evt-auth-1", "auth-1", authority, { subjectValue: "auth_flagged_tool" });
    expect(engine.ingestObservation(evAuth, registry, now + 200).status).toBe("verified");
    expect(engine.evaluate({ server: "fs", tool: "auth_flagged_tool", now: now + 200 }).allow).toBe(false);

    const indId = indicatorIdFor("suspicious_tool", "tool", "auth_flagged_tool");
    const revOk = engine.revoke(
      signThreatRevocation(
        {
          schemaVersion: "p9.intel.revocation/1",
          actorId: "auth-1",
          keyFingerprint: authority.fingerprint,
          indicatorId: indId,
          reason: "false positive",
          timestamp: now + 300,
          nonce: randomBytes(16).toString("base64url"),
        },
        authority.privateKeyPem,
      ),
      registry,
      now + 300,
    );
    expect(revOk.ok).toBe(true);
    expect(engine.evaluate({ server: "fs", tool: "auth_flagged_tool", now: now + 300 }).allow).toBe(true);
  });

  it("blocks forged events, secret leakage, oversized payloads, and expired events", () => {
    const now = 1_700_000_000_000;
    const { registry, peerA } = setupRegistry(now);
    const rogue = generateGatewayKeyPair();
    const engine = new ThreatIntelEngine();

    // Secret leak blocked (Bearer token, API key, PEM private key).
    const secretEvent = signThreatEvent(
      {
        schemaVersion: "p9.intel.event/1",
        eventId: "evt-sec-1",
        originGatewayId: "peer-a",
        keyFingerprint: peerA.fingerprint,
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
        expiresAt: now + 60_000,
        category: "auth_violation",
        subjectType: "tool",
        subjectValue: "leak",
        confidence: 0.9,
        summary: "Saw Authorization Bearer sk-ant-api03-1234567890abcdef1234567890",
      },
      peerA.privateKeyPem,
    );
    expect(engine.ingestObservation(secretEvent, registry, now).rule).toBe("p9.intel.secret-leak-blocked");

    // Oversized payload rejected.
    const big = {
      schemaVersion: "p9.intel.event/1",
      eventId: "evt-big",
      originGatewayId: "peer-a",
      keyFingerprint: peerA.fingerprint,
      timestamp: now,
      nonce: randomBytes(16).toString("base64url"),
      expiresAt: now + 60_000,
      category: "suspicious_tool",
      subjectType: "tool",
      subjectValue: "x",
      confidence: 0.9,
      summary: "a".repeat(20_000),
      signature: "x",
    };
    expect(engine.ingestObservation(big, registry, now).rule).toBe("p9.intel.payload-too-large");

    // Forged signature rejected.
    const forged = signThreatEvent(
      {
        schemaVersion: "p9.intel.event/1",
        eventId: "evt-forge-1",
        originGatewayId: "peer-a",
        keyFingerprint: peerA.fingerprint,
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
        expiresAt: now + 60_000,
        category: "suspicious_tool",
        subjectType: "tool",
        subjectValue: "forge",
        confidence: 0.9,
        summary: "forged event",
      },
      rogue.privateKeyPem,
    );
    expect(engine.ingestObservation(forged, registry, now).rule).toBe("p9.intel.signature-invalid");

    // Expired event rejected.
    const expired = signThreatEvent(
      {
        schemaVersion: "p9.intel.event/1",
        eventId: "evt-exp-1",
        originGatewayId: "peer-a",
        keyFingerprint: peerA.fingerprint,
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
        expiresAt: now - 1,
        category: "suspicious_tool",
        subjectType: "tool",
        subjectValue: "old",
        confidence: 0.9,
        summary: "old event",
      },
      peerA.privateKeyPem,
    );
    expect(engine.ingestObservation(expired, registry, now).rule).toBe("p9.intel.expired");
  });
});
