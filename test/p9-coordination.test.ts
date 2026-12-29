import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CoordinationRegistry,
  MembershipAuditLog,
  defaultMembershipAuditPath,
  evaluatePartition,
  generateGatewayKeyPair,
  signHeartbeatRequest,
  signMembershipAction,
  signRegisterRequest,
  verifyMembershipAuditLog,
} from "../src/p9.js";
import { removeTempDirSync } from "../src/platform.js";

const dirs: string[] = [];
function makeDir(): string {
  const d = mkdtempSync(join(tmpdir(), "pc-p9-coord-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

const AUDIT_KEY = "p9-membership-audit-key-0123456789abcdef";

function regPayload(gwId: string, kp: ReturnType<typeof generateGatewayKeyPair>, incarnationId: string, now: number, nonce?: string) {
  return signRegisterRequest(
    {
      gatewayId: gwId,
      publicKeyPem: kp.publicKeyPem,
      keyFingerprint: kp.fingerprint,
      incarnationId,
      timestamp: now,
      nonce: nonce ?? randomBytes(16).toString("base64url"),
    },
    kp.privateKeyPem,
  );
}

describe("P9 Multi-Gateway Coordination", () => {
  it("keeps registration distinct from authorization and verifies membership audit chain", () => {
    const dir = makeDir();
    const auditLog = new MembershipAuditLog(defaultMembershipAuditPath(dir), AUDIT_KEY);
    const authority = generateGatewayKeyPair();
    const gw = generateGatewayKeyPair();
    const now = 1_700_000_000_000;

    const registry = new CoordinationRegistry({
      trustedAuthorities: [{ gateway_id: "auth-1", public_key_pem: authority.publicKeyPem, roles: ["authority"] }],
      leaseTtlMs: 10_000,
      auditLog,
      now,
    });

    const reg = registry.register(regPayload("gw-alpha", gw, "inc-1", now), now);
    expect(reg.ok).toBe(true);
    expect(reg.rule).toBe("p9.coord.registered-pending");
    expect(reg.data?.registered).toBe(true);
    expect(reg.data?.authenticated).toBe(true);
    expect(reg.data?.authorized).toBe(false);
    expect(reg.data?.reachable).toBe(true);

    // Registration alone MUST NOT grant authorization.
    const checkBefore = registry.requireAuthorized("gw-alpha", ["gateway"], now, true);
    expect(checkBefore.ok).toBe(false);
    expect(checkBefore.rule).toBe("p9.coord.unauthorized");

    // Non-authority cannot authorize.
    const selfAuth = registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "gw-alpha",
          action: "authorize",
          targetGatewayId: "gw-alpha",
          roles: ["authority"],
          reason: "self-escalation attempt",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        gw.privateKeyPem,
      ),
      now,
    );
    expect(selfAuth.ok).toBe(false);
    expect(selfAuth.rule).toBe("p9.coord.unauthorized");

    // Authority explicitly authorizes gw-alpha.
    const authRes = registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "auth-1",
          action: "authorize",
          targetGatewayId: "gw-alpha",
          roles: ["gateway", "intel_reporter"],
          reason: "approved peer",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        authority.privateKeyPem,
      ),
      now,
    );
    expect(authRes.ok).toBe(true);
    expect(authRes.data?.authorized).toBe(true);

    const checkAfter = registry.requireAuthorized("gw-alpha", ["gateway"], now, true);
    expect(checkAfter.ok).toBe(true);
    const roleDenied = registry.requireAuthorized("gw-alpha", ["policy_publisher"], now, true);
    expect(roleDenied.ok).toBe(false);
    expect(roleDenied.rule).toBe("p9.coord.role-denied");

    // Membership audit log chain verifies intact and detects tampering.
    expect(auditLog.verify().ok).toBe(true);
    const auditFile = defaultMembershipAuditPath(dir);
    const raw = readFileSync(auditFile, "utf8");
    const tampered = raw.replace("roles=gateway,intel_reporter", "roles=authority");
    expect(tampered).not.toBe(raw);
    expect(verifyMembershipAuditLog(tampered, AUDIT_KEY).ok).toBe(false);
    writeFileSync(auditFile, tampered, "utf8");
    expect(auditLog.verify().ok).toBe(false);
  });

  it("prevents identity spoofing, invalid signatures, stale timestamps, and replayed registrations", () => {
    const authority = generateGatewayKeyPair();
    const legit = generateGatewayKeyPair();
    const attacker = generateGatewayKeyPair();
    const now = 1_700_000_000_000;
    const registry = new CoordinationRegistry({
      trustedAuthorities: [{ gateway_id: "auth-1", public_key_pem: authority.publicKeyPem, roles: ["authority"] }],
      now,
    });

    // Invalid signature rejected.
    const badSig = regPayload("gw-legit", legit, "inc-1", now);
    badSig.signature = signRegisterRequest(
      {
        gatewayId: "gw-legit",
        publicKeyPem: legit.publicKeyPem,
        keyFingerprint: legit.fingerprint,
        incarnationId: "inc-1",
        timestamp: now,
        nonce: badSig.nonce,
      },
      attacker.privateKeyPem,
    ).signature;
    expect(registry.register(badSig, now).rule).toBe("p9.coord.signature-invalid");

    // Stale timestamp rejected.
    expect(registry.register(regPayload("gw-legit", legit, "inc-1", now - 300_000), now).rule).toBe("p9.coord.stale-timestamp");

    // Valid registration succeeds; replay of same nonce fails.
    const valid = regPayload("gw-legit", legit, "inc-1", now, "fixed-nonce-123456");
    expect(registry.register(valid, now).ok).toBe(true);
    expect(registry.register(valid, now).rule).toBe("p9.coord.replay");

    // Spoofing existing gatewayId with different public key fails.
    const spoof = regPayload("gw-legit", attacker, "inc-evil", now);
    const spoofRes = registry.register(spoof, now);
    expect(spoofRes.ok).toBe(false);
    expect(spoofRes.rule).toBe("p9.coord.identity-conflict");
  });

  it("handles revocation irreversibly, stale membership leases, reconnection, and partition detection", () => {
    const authority = generateGatewayKeyPair();
    const gw = generateGatewayKeyPair();
    const revoked: string[] = [];
    const now = 1_700_000_000_000;
    const registry = new CoordinationRegistry({
      trustedAuthorities: [{ gateway_id: "auth-1", public_key_pem: authority.publicKeyPem, roles: ["authority"] }],
      leaseTtlMs: 5_000,
      now,
    });
    registry.onRevoke((id) => revoked.push(id));

    expect(registry.register(regPayload("gw-1", gw, "inc-1", now), now).ok).toBe(true);
    expect(
      registry.applyMembershipAction(
        signMembershipAction(
          {
            actorId: "auth-1",
            action: "authorize",
            targetGatewayId: "gw-1",
            roles: ["gateway"],
            reason: "ok",
            timestamp: now,
            nonce: randomBytes(16).toString("base64url"),
          },
          authority.privateKeyPem,
        ),
        now,
      ).ok,
    ).toBe(true);

    // Lease expires after 5s -> stale & unreachable.
    const staleAt = now + 6_000;
    expect(registry.getStatus("gw-1", staleAt)?.stale).toBe(true);
    expect(registry.getStatus("gw-1", staleAt)?.reachable).toBe(false);
    expect(registry.sweepStale(staleAt)).toEqual(["gw-1"]);
    expect(registry.requireAuthorized("gw-1", ["gateway"], staleAt, true).rule).toBe("p9.coord.stale");

    // Heartbeat renews lease.
    const hb = signHeartbeatRequest(
      {
        gatewayId: "gw-1",
        keyFingerprint: gw.fingerprint,
        incarnationId: "inc-1",
        timestamp: staleAt,
        nonce: randomBytes(16).toString("base64url"),
      },
      gw.privateKeyPem,
    );
    expect(registry.heartbeat(hb, staleAt).ok).toBe(true);
    expect(registry.getStatus("gw-1", staleAt)?.reachable).toBe(true);

    // Reconnection with new incarnationId preserves authorization (never escalates).
    const reconn = registry.register(regPayload("gw-1", gw, "inc-2", staleAt + 1_000), staleAt + 1_000);
    expect(reconn.ok).toBe(true);
    expect(reconn.rule).toBe("p9.coord.reconnected");
    expect(reconn.data?.incarnationId).toBe("inc-2");
    expect(reconn.data?.authorized).toBe(true);
    expect(reconn.data?.roles).toEqual(["gateway"]);

    // Non-authority cannot revoke.
    const badRevoke = registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "gw-1",
          action: "revoke",
          targetGatewayId: "auth-1",
          reason: "rogue",
          timestamp: staleAt + 1_000,
          nonce: randomBytes(16).toString("base64url"),
        },
        gw.privateKeyPem,
      ),
      staleAt + 1_000,
    );
    expect(badRevoke.ok).toBe(false);

    // Authority revokes gw-1 permanently.
    const revokeAt = staleAt + 2_000;
    const rev = registry.applyMembershipAction(
      signMembershipAction(
        {
          actorId: "auth-1",
          action: "revoke",
          targetGatewayId: "gw-1",
          reason: "compromised key",
          timestamp: revokeAt,
          nonce: randomBytes(16).toString("base64url"),
        },
        authority.privateKeyPem,
      ),
      revokeAt,
    );
    expect(rev.ok).toBe(true);
    expect(revoked).toEqual(["gw-1"]);
    expect(registry.register(regPayload("gw-1", gw, "inc-3", revokeAt + 100), revokeAt + 100).rule).toBe("p9.coord.revoked");
    expect(
      registry.heartbeat(
        signHeartbeatRequest(
          {
            gatewayId: "gw-1",
            keyFingerprint: gw.fingerprint,
            incarnationId: "inc-2",
            timestamp: revokeAt + 100,
            nonce: randomBytes(16).toString("base64url"),
          },
          gw.privateKeyPem,
        ),
        revokeAt + 100,
      ).rule,
    ).toBe("p9.coord.revoked");

    // Partition detection fails closed when contact is missing or exceeds grace.
    expect(evaluatePartition(undefined, now, 5_000).partitioned).toBe(true);
    expect(evaluatePartition(now, now + 5_001, 5_000).partitioned).toBe(true);
    expect(evaluatePartition(now, now + 2_000, 5_000).partitioned).toBe(false);
  });
});
