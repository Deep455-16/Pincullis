import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateGatewayKeyPair, sha256Hex, signPayload } from "../src/p9/types.js";
import {
  UPDATE_SIGNATURE_DOMAIN,
  UpdateStateStore,
  verifyUpdateManifest,
  verifyUpdatePackage,
  type UpdateTrustStore,
} from "../src/p12/updates.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-lim10-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function buildSigned(kp: ReturnType<typeof generateGatewayKeyPair>, overrides: Record<string, unknown> = {}) {
  const artifact = Buffer.from("installer-binary-v0.2.0");
  const unsigned = {
    version: "0.2.0",
    minEngineVersion: "0.1.0",
    platform: process.platform,
    arch: process.arch === "arm64" ? "arm64" : "x64",
    releaseUrl: "https://github.com/Deep455-16/Pincullis/releases/download/v0.2.0/installer.dmg",
    sha256: sha256Hex(artifact),
    artifactBytes: artifact.byteLength,
    publishedAt: "2026-12-30T00:00:00.000Z",
    keyId: "rel-2026-q4",
    channel: "stable",
    sequence: 2,
    expiresAt: "2027-01-30T00:00:00.000Z",
    ...overrides,
  };
  const signature = signPayload(UPDATE_SIGNATURE_DOMAIN, unsigned, kp.privateKeyPem);
  return { manifest: { ...unsigned, signature }, json: JSON.stringify({ ...unsigned, signature }), artifact };
}

describe("LIM-10: Production-grade Ed25519 signed update verification", () => {
  const nowMs = Date.parse("2026-12-30T12:00:00.000Z");

  it("rejects invalid signature, missing signature, modified manifest, and modified artifact", () => {
    const kp1 = generateGatewayKeyPair();
    const kp2 = generateGatewayKeyPair();
    const { manifest, json, artifact } = buildSigned(kp1);

    // Invalid signature (wrong key)
    expect(verifyUpdateManifest(json, kp2.publicKeyPem, { currentVersion: "0.1.0", nowMs }).verified).toBe(false);

    // Missing signature
    const noSig = { ...manifest } as Record<string, unknown>;
    delete noSig.signature;
    expect(verifyUpdateManifest(JSON.stringify(noSig), kp1.publicKeyPem, { currentVersion: "0.1.0", nowMs }).verified).toBe(false);

    // Modified manifest after signing
    const tampered = { ...manifest, version: "9.9.9" };
    expect(verifyUpdateManifest(JSON.stringify(tampered), kp1.publicKeyPem, { currentVersion: "0.1.0", nowMs }).verified).toBe(false);

    // Modified artifact bytes
    const pkgFail = verifyUpdatePackage(json, Buffer.from("tampered-bytes"), kp1.publicKeyPem, {
      currentVersion: "0.1.0",
      channel: "stable",
      nowMs,
    });
    expect(pkgFail.ok).toBe(false);

    // Valid package passes
    const pkgOk = verifyUpdatePackage(json, artifact, kp1.publicKeyPem, {
      currentVersion: "0.1.0",
      channel: "stable",
      nowMs,
    });
    expect(pkgOk.ok).toBe(true);
  });

  it("enforces channel, platform, arch, expiry, and test-key rejection in production mode", () => {
    const kp = generateGatewayKeyPair();
    const { json } = buildSigned(kp);

    // Wrong channel
    const ch = verifyUpdateManifest(json, kp.publicKeyPem, { currentVersion: "0.1.0", channel: "beta", nowMs });
    expect(ch.updateAvailable).toBe(false);
    expect(ch.reason).toContain("channel mismatch");

    // Wrong platform
    const wrongPlat = process.platform === "darwin" ? "win32" : "darwin";
    const pl = verifyUpdateManifest(json, kp.publicKeyPem, { currentVersion: "0.1.0", platform: wrongPlat, nowMs });
    expect(pl.updateAvailable).toBe(false);
    expect(pl.reason).toContain("targets");

    // Expired metadata
    const expired = verifyUpdateManifest(json, kp.publicKeyPem, {
      currentVersion: "0.1.0",
      nowMs: Date.parse("2027-02-01T00:00:00.000Z"),
    });
    expect(expired.updateAvailable).toBe(false);
    expect(expired.reason).toContain("expired");

    // Test manifest rejected in production mode, accepted only with allowTestKeys: true
    const testSigned = buildSigned(kp, { isTestManifest: true });
    expect(verifyUpdateManifest(testSigned.json, kp.publicKeyPem, { currentVersion: "0.1.0", nowMs }).updateAvailable).toBe(false);
    expect(
      verifyUpdateManifest(testSigned.json, kp.publicKeyPem, { currentVersion: "0.1.0", nowMs, allowTestKeys: true }).updateAvailable,
    ).toBe(true);
  });

  it("prevents older signed release replay, version downgrade, sequence rollback, and detects tampered state", () => {
    const dir = makeTmp();
    const kp = generateGatewayKeyPair();
    const state = new UpdateStateStore(dir);

    const v2 = buildSigned(kp, { version: "0.2.0", sequence: 2 });
    const ok = verifyUpdateManifest(v2.json, kp.publicKeyPem, {
      currentVersion: "0.1.0",
      channel: "stable",
      nowMs,
      stateStore: state,
      requireSequence: true,
      requireExpiry: true,
    });
    expect(ok.updateAvailable).toBe(true);
    state.recordAccepted(v2.manifest as never);

    // Exact replay rejected
    const replay = verifyUpdateManifest(v2.json, kp.publicKeyPem, { currentVersion: "0.1.0", nowMs, stateStore: state });
    expect(replay.updateAvailable).toBe(false);
    expect(replay.reason).toContain("Replayed");

    // Sequence rollback rejected even with higher semver
    const seqRollback = buildSigned(kp, { version: "0.3.0", sequence: 1 });
    const rb = verifyUpdateManifest(seqRollback.json, kp.publicKeyPem, { currentVersion: "0.2.0", nowMs, stateStore: state });
    expect(rb.updateAvailable).toBe(false);
    expect(rb.reason).toContain("Rollback");

    // Version downgrade rejected
    const downgrade = buildSigned(kp, { version: "0.1.5", sequence: 5 });
    const dg = verifyUpdateManifest(downgrade.json, kp.publicKeyPem, { currentVersion: "0.2.0", nowMs, stateStore: state });
    expect(dg.updateAvailable).toBe(false);
    expect(dg.reason).toContain("Rollback");

    // Tampered update-state.json fails closed
    writeFileSync(state.filePath, JSON.stringify({ schemaVersion: 1, highestSeenVersion: "0.0.1", highestSeenSequence: 0, appliedManifestHashes: [], revokedKeyIds: [], updatedAt: "", integrityHash: "0".repeat(64) }), "utf8");
    const v4 = buildSigned(kp, { version: "0.4.0", sequence: 9 });
    const tampered = verifyUpdateManifest(v4.json, kp.publicKeyPem, { currentVersion: "0.2.0", nowMs, stateStore: state });
    expect(tampered.updateAvailable).toBe(false);
    expect(tampered.reason).toContain("integrityHash");
  });

  it("supports key rotation and immediately rejects revoked keys", () => {
    const dir = makeTmp();
    const oldKp = generateGatewayKeyPair();
    const newKp = generateGatewayKeyPair();
    const state = new UpdateStateStore(dir);
    const trustStore: UpdateTrustStore = {
      schemaVersion: 1,
      keys: [
        { keyId: "k-old", publicKeyPem: oldKp.publicKeyPem, status: "retiring" },
        { keyId: "k-new", publicKeyPem: newKp.publicKeyPem, status: "active" },
      ],
      revokedKeyIds: [],
    };

    const byOld = buildSigned(oldKp, { keyId: "k-old", version: "0.2.0", sequence: 2 });
    const byNew = buildSigned(newKp, { keyId: "k-new", version: "0.3.0", sequence: 3 });

    expect(verifyUpdateManifest(byOld.json, undefined, { currentVersion: "0.1.0", nowMs, trustStore, stateStore: state }).updateAvailable).toBe(true);
    expect(verifyUpdateManifest(byNew.json, undefined, { currentVersion: "0.1.0", nowMs, trustStore, stateStore: state }).updateAvailable).toBe(true);

    // Revoke k-old in state store -> immediately rejected
    state.revokeKey("k-old");
    const revokedRes = verifyUpdateManifest(byOld.json, undefined, { currentVersion: "0.1.0", nowMs, trustStore, stateStore: state });
    expect(revokedRes.updateAvailable).toBe(false);
    expect(revokedRes.reason).toContain("revoked");
  });
});
