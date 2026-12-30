import { existsSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { sha256Hex, safeEqualHex, verifyPayload, safeJsonParse } from "../p9/types.js";
import { canonical } from "../pin.js";
import { PINCULLIS_VERSION } from "../protect.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "../safefs.js";
import { updateManifestSchema, type UpdateCheckResult, type UpdateManifest } from "./types.js";

export const UPDATE_SIGNATURE_DOMAIN = "pincullis.desktop.update/1";

export type UpdateChannel = "stable" | "beta" | "canary" | "dev";

export interface UpdateTrustKey {
  keyId: string;
  publicKeyPem: string;
  status: "active" | "retiring" | "revoked";
  isTestKey?: boolean;
  note?: string;
}

export interface UpdateTrustStore {
  schemaVersion: 1;
  keys: UpdateTrustKey[];
  revokedKeyIds: string[];
}

export interface UpdateStateData {
  schemaVersion: 1;
  highestSeenVersion: string;
  highestSeenSequence: number;
  appliedManifestHashes: string[];
  revokedKeyIds: string[];
  updatedAt: string;
  integrityHash: string;
}

function parseSemver(v: string): [number, number, number] | undefined {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
  if (!m) return undefined;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a: string, b: string): number | undefined {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return undefined;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

function computeUpdateStateHash(state: Omit<UpdateStateData, "integrityHash">): string {
  return sha256Hex(JSON.stringify(state));
}

/**
 * Persistent anti-rollback & replay-protection store (`<stateDir>/update-state.json`, 0600, O_NOFOLLOW).
 * Fails closed if the state file is corrupted or tampered with.
 */
export class UpdateStateStore {
  readonly filePath: string;

  constructor(private readonly stateDir: string) {
    this.filePath = join(resolve(stateDir), "update-state.json");
  }

  read(): { ok: true; state: UpdateStateData } | { ok: false; error: string } {
    if (!existsSync(this.filePath)) {
      const body: Omit<UpdateStateData, "integrityHash"> = {
        schemaVersion: 1,
        highestSeenVersion: PINCULLIS_VERSION,
        highestSeenSequence: 0,
        appliedManifestHashes: [],
        revokedKeyIds: [],
        updatedAt: new Date(0).toISOString(),
      };
      return { ok: true, state: { ...body, integrityHash: computeUpdateStateHash(body) } };
    }
    try {
      const raw = safeReadFileNoFollow(this.filePath, { rejectHardlinks: true, allowDarwinSystemRoots: true });
      const parsed = safeJsonParse(raw) as Partial<UpdateStateData>;
      if (
        parsed.schemaVersion !== 1 ||
        typeof parsed.highestSeenVersion !== "string" ||
        typeof parsed.highestSeenSequence !== "number" ||
        !Array.isArray(parsed.appliedManifestHashes) ||
        !Array.isArray(parsed.revokedKeyIds) ||
        typeof parsed.integrityHash !== "string"
      ) {
        return { ok: false, error: "update-state.json schema is invalid (fail-closed)." };
      }
      const { integrityHash, ...rest } = parsed as UpdateStateData;
      const expected = computeUpdateStateHash(rest);
      if (!safeEqualHex(expected, integrityHash)) {
        return { ok: false, error: "update-state.json integrityHash mismatch (possible tampering; fail-closed)." };
      }
      return { ok: true, state: parsed as UpdateStateData };
    } catch (e) {
      return { ok: false, error: `failed to read update-state.json: ${e instanceof Error ? e.message : String(e)}` };
    }
  }

  recordAccepted(manifest: UpdateManifest): UpdateStateData {
    const cur = this.read();
    if (!cur.ok) throw new Error(cur.error);
    const manifestHash = sha256Hex(canonical(manifest));
    const cmp = compareSemver(manifest.version, cur.state.highestSeenVersion);
    const highestSeenVersion = cmp !== undefined && cmp > 0 ? manifest.version : cur.state.highestSeenVersion;
    const highestSeenSequence = Math.max(cur.state.highestSeenSequence, manifest.sequence ?? 0);
    const applied = cur.state.appliedManifestHashes.includes(manifestHash)
      ? cur.state.appliedManifestHashes
      : [...cur.state.appliedManifestHashes, manifestHash].slice(-200);
    const body: Omit<UpdateStateData, "integrityHash"> = {
      schemaVersion: 1,
      highestSeenVersion,
      highestSeenSequence,
      appliedManifestHashes: applied,
      revokedKeyIds: cur.state.revokedKeyIds,
      updatedAt: new Date().toISOString(),
    };
    const next: UpdateStateData = { ...body, integrityHash: computeUpdateStateHash(body) };
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    safeAtomicWriteNoFollow(this.filePath, JSON.stringify(next, null, 2) + "\n", 0o600, {
      rejectHardlinks: true,
      allowDarwinSystemRoots: true,
    });
    return next;
  }

  revokeKey(keyId: string): UpdateStateData {
    const cur = this.read();
    if (!cur.ok) throw new Error(cur.error);
    const revokedKeyIds = cur.state.revokedKeyIds.includes(keyId)
      ? cur.state.revokedKeyIds
      : [...cur.state.revokedKeyIds, keyId];
    const body: Omit<UpdateStateData, "integrityHash"> = {
      schemaVersion: 1,
      highestSeenVersion: cur.state.highestSeenVersion,
      highestSeenSequence: cur.state.highestSeenSequence,
      appliedManifestHashes: cur.state.appliedManifestHashes,
      revokedKeyIds,
      updatedAt: new Date().toISOString(),
    };
    const next: UpdateStateData = { ...body, integrityHash: computeUpdateStateHash(body) };
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    safeAtomicWriteNoFollow(this.filePath, JSON.stringify(next, null, 2) + "\n", 0o600, {
      rejectHardlinks: true,
      allowDarwinSystemRoots: true,
    });
    return next;
  }
}

export interface VerifyUpdateManifestOptions {
  currentVersion?: string;
  platform?: NodeJS.Platform;
  arch?: string;
  channel?: UpdateChannel;
  nowMs?: number;
  codeSigningConfigured?: boolean;
  trustStore?: UpdateTrustStore;
  stateStore?: UpdateStateStore;
  allowTestKeys?: boolean;
  requireSequence?: boolean;
  requireExpiry?: boolean;
}

/**
 * Verifies a signed desktop update manifest using Ed25519 signature validation,
 * key rotation/revocation, channel/platform/arch binding, expiration, semver
 * anti-downgrade ordering, monotonic sequence anti-rollback, and replay protection.
 * Never downloads, falls back to unsigned updates, or executes unverified artifacts.
 */
export function verifyUpdateManifest(
  manifestJson: string | undefined,
  trustedPublicKeyPem: string | undefined,
  options: VerifyUpdateManifestOptions = {},
): UpdateCheckResult {
  const currentVersion = options.currentVersion ?? PINCULLIS_VERSION;
  const codeSigningConfigured = options.codeSigningConfigured ?? false;
  const nowMs = options.nowMs ?? Date.now();
  const allowTestKeys = options.allowTestKeys ?? false;

  if (!manifestJson) {
    return {
      currentVersion,
      updateAvailable: false,
      verified: false,
      compatible: true,
      codeSigningConfigured,
      reason: "No update manifest provided. Automatic network update checks are disabled until a trusted release signing key is configured.",
    };
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = safeJsonParse(manifestJson);
  } catch (e) {
    return {
      currentVersion,
      updateAvailable: false,
      verified: false,
      compatible: false,
      codeSigningConfigured,
      reason: `Update manifest is not valid JSON: ${e instanceof Error ? e.message : String(e)}`,
    };
  }

  const parsed = updateManifestSchema.safeParse(parsedRaw);
  if (!parsed.success) {
    return {
      currentVersion,
      updateAvailable: false,
      verified: false,
      compatible: false,
      codeSigningConfigured,
      reason: `Invalid update manifest: ${parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    };
  }

  const manifest: UpdateManifest = parsed.data;
  const fail = (reason: string, verified = false): UpdateCheckResult => ({
    currentVersion,
    latestVersion: manifest.version,
    updateAvailable: false,
    verified,
    compatible: false,
    codeSigningConfigured,
    reason,
  });

  // Reject test manifests in production verification mode
  if (manifest.isTestManifest && !allowTestKeys) {
    return fail("Refusing test update manifest in production mode (isTestManifest=true).");
  }

  // Validate anti-rollback state store first (fail-closed on corruption/tampering)
  let stateData: UpdateStateData | undefined;
  if (options.stateStore) {
    const stateRead = options.stateStore.read();
    if (!stateRead.ok) {
      return fail(`Update anti-rollback state error: ${stateRead.error}`);
    }
    stateData = stateRead.state;
  }

  // Resolve trusted key (supports rotation via keyId + trustStore OR single PEM)
  let keyToUse: { keyId?: string; pem: string; isTestKey?: boolean } | undefined;
  const revokedIds = new Set<string>([
    ...(options.trustStore?.revokedKeyIds ?? []),
    ...(stateData?.revokedKeyIds ?? []),
  ]);

  if (manifest.keyId && revokedIds.has(manifest.keyId)) {
    return fail(`Update signing key "${manifest.keyId}" has been revoked.`);
  }

  if (options.trustStore) {
    const matchingKey = manifest.keyId
      ? options.trustStore.keys.find((k) => k.keyId === manifest.keyId)
      : options.trustStore.keys.find((k) => k.status === "active");
    if (!matchingKey) {
      return fail(`Update signing key "${manifest.keyId ?? "(unspecified)"}" is not in the trusted key store.`);
    }
    if (matchingKey.status === "revoked" || revokedIds.has(matchingKey.keyId)) {
      return fail(`Update signing key "${matchingKey.keyId}" is revoked.`);
    }
    if (matchingKey.isTestKey && !allowTestKeys) {
      return fail(`Refusing test signing key "${matchingKey.keyId}" in production mode.`);
    }
    keyToUse = { keyId: matchingKey.keyId, pem: matchingKey.publicKeyPem, isTestKey: matchingKey.isTestKey };
  } else if (trustedPublicKeyPem && trustedPublicKeyPem.includes("PUBLIC KEY")) {
    keyToUse = { keyId: manifest.keyId, pem: trustedPublicKeyPem };
  } else {
    return fail("Refusing unverified update: no trusted Ed25519 release public key configured.");
  }

  // Verify Ed25519 signature over unsigned payload
  const { signature, ...unsignedPayload } = manifest;
  const sigValid = verifyPayload(UPDATE_SIGNATURE_DOMAIN, unsignedPayload, signature, keyToUse.pem);
  if (!sigValid) {
    return fail("Update manifest signature verification failed (rejected as untrusted).");
  }

  // Channel binding
  if (options.channel) {
    if (!manifest.channel || manifest.channel !== options.channel) {
      return fail(
        `Update channel mismatch: manifest targets "${manifest.channel ?? "unspecified"}", expected "${options.channel}".`,
        true,
      );
    }
  }

  // Platform and architecture binding
  const targetPlatform = options.platform ?? process.platform;
  const targetArch = options.arch ?? process.arch;
  if (manifest.platform !== targetPlatform || manifest.arch !== targetArch) {
    return fail(
      `Update targets ${manifest.platform}/${manifest.arch}, current system is ${targetPlatform}/${targetArch}.`,
      true,
    );
  }

  // Metadata expiration check
  if (options.requireExpiry && !manifest.expiresAt) {
    return fail("Update manifest missing required expiresAt field.", true);
  }
  if (manifest.expiresAt) {
    const expMs = Date.parse(manifest.expiresAt);
    if (!Number.isFinite(expMs)) {
      return fail(`Update manifest has invalid expiresAt timestamp "${manifest.expiresAt}".`, true);
    }
    if (nowMs > expMs) {
      return fail(`Update manifest expired at ${manifest.expiresAt}.`, true);
    }
  }

  // Anti-rollback: monotonic sequence & replay detection against UpdateStateStore
  if (options.requireSequence && manifest.sequence === undefined) {
    return fail("Update manifest missing required monotonic sequence number.", true);
  }
  if (stateData) {
    const manifestHash = sha256Hex(canonical(manifest));
    if (stateData.appliedManifestHashes.includes(manifestHash)) {
      return fail("Replayed update manifest rejected (already applied or previously seen).", true);
    }
    if (manifest.sequence !== undefined && manifest.sequence <= stateData.highestSeenSequence) {
      return fail(
        `Rollback rejected: manifest sequence ${manifest.sequence} <= highest seen sequence ${stateData.highestSeenSequence}.`,
        true,
      );
    }
    const seenCmp = compareSemver(manifest.version, stateData.highestSeenVersion);
    if (seenCmp === undefined || seenCmp < 0) {
      return fail(
        `Rollback rejected: manifest version ${manifest.version} < highest seen version ${stateData.highestSeenVersion}.`,
        true,
      );
    }
  }

  // Engine compatibility
  const engineCmp = compareSemver(currentVersion, manifest.minEngineVersion);
  if (engineCmp === undefined || engineCmp < 0) {
    return fail(`Update requires minimum engine version ${manifest.minEngineVersion} (current: ${currentVersion}).`, true);
  }

  // Version downgrade / already-current check
  const verCmp = compareSemver(manifest.version, currentVersion);
  if (verCmp === undefined || verCmp <= 0) {
    return {
      currentVersion,
      latestVersion: manifest.version,
      updateAvailable: false,
      verified: true,
      compatible: true,
      codeSigningConfigured,
      reason: verCmp === 0 ? "Already running the latest verified version." : `Refusing downgrade from ${currentVersion} to ${manifest.version}.`,
    };
  }

  return {
    currentVersion,
    latestVersion: manifest.version,
    updateAvailable: true,
    verified: true,
    compatible: true,
    codeSigningConfigured,
    reason: `Verified update ${manifest.version} available (${manifest.platform}/${manifest.arch}${manifest.channel ? `, ${manifest.channel}` : ""}).`,
    releaseUrl: manifest.releaseUrl,
    sha256: manifest.sha256.toLowerCase(),
  };
}

export function verifyDownloadedArtifact(
  buffer: Buffer,
  expectedSha256: string,
  expectedBytes?: number,
): { ok: boolean; actualSha256: string; reason?: string } {
  if (expectedBytes !== undefined && buffer.byteLength !== expectedBytes) {
    return {
      ok: false,
      actualSha256: sha256Hex(buffer),
      reason: `artifact size mismatch: expected ${expectedBytes} bytes, got ${buffer.byteLength}`,
    };
  }
  const actualSha256 = sha256Hex(buffer);
  const match = safeEqualHex(actualSha256, expectedSha256.toLowerCase());
  return {
    ok: match,
    actualSha256,
    ...(match ? {} : { reason: "artifact SHA-256 mismatch" }),
  };
}

/**
 * Verifies BOTH the signed update manifest and the downloaded installer bytes
 * before staging. Fails closed if any check fails.
 */
export function verifyUpdatePackage(
  manifestJson: string,
  artifactBuffer: Buffer,
  trustedPublicKeyPem: string | undefined,
  options: VerifyUpdateManifestOptions = {},
): { ok: true; check: UpdateCheckResult; actualSha256: string } | { ok: false; reason: string; check: UpdateCheckResult } {
  const check = verifyUpdateManifest(manifestJson, trustedPublicKeyPem, options);
  if (!check.verified || !check.updateAvailable || !check.sha256) {
    return { ok: false, reason: check.reason, check };
  }
  let expectedBytes: number | undefined;
  try {
    const m = safeJsonParse(manifestJson) as { artifactBytes?: number };
    expectedBytes = m.artifactBytes;
  } catch {
    expectedBytes = undefined;
  }
  const art = verifyDownloadedArtifact(artifactBuffer, check.sha256, expectedBytes);
  if (!art.ok) {
    return { ok: false, reason: art.reason ?? "artifact verification failed", check };
  }
  return { ok: true, check, actualSha256: art.actualSha256 };
}

export interface StagedUpdatePlan {
  currentVersion: string;
  targetVersion: string;
  releaseUrl: string;
  sha256: string;
  stagedAt: string;
  rollbackVersion: string;
  requiresUserConsent: true;
  codeSigningConfigured: boolean;
}

export function stageUpdatePlan(check: UpdateCheckResult): StagedUpdatePlan {
  if (!check.verified || !check.updateAvailable || !check.latestVersion || !check.releaseUrl || !check.sha256) {
    throw new Error(`cannot stage unverified or unavailable update: ${check.reason}`);
  }
  return {
    currentVersion: check.currentVersion,
    targetVersion: check.latestVersion,
    releaseUrl: check.releaseUrl,
    sha256: check.sha256,
    stagedAt: new Date().toISOString(),
    rollbackVersion: check.currentVersion,
    requiresUserConsent: true,
    codeSigningConfigured: check.codeSigningConfigured,
  };
}

export interface UpdateRollbackRecord {
  fromVersion: string;
  restoredVersion: string;
  reason: string;
  rolledBackAt: string;
  integrityHash: string;
}

export function recordUpdateRollback(fromVersion: string, restoredVersion: string, reason: string): UpdateRollbackRecord {
  const rolledBackAt = new Date().toISOString();
  const payload = { fromVersion, restoredVersion, reason, rolledBackAt };
  return { ...payload, integrityHash: sha256Hex(JSON.stringify(payload)) };
}

export function getUpdateStatus(options: { currentVersion?: string; trustedKeyConfigured?: boolean; codeSigningConfigured?: boolean } = {}): {
  currentVersion: string;
  autoUpdateEnabled: boolean;
  trustedKeyConfigured: boolean;
  codeSigningConfigured: boolean;
  note: string;
} {
  const trustedKeyConfigured = options.trustedKeyConfigured ?? Boolean(process.env.PINCULLIS_UPDATE_PUBLIC_KEY);
  const codeSigningConfigured = options.codeSigningConfigured ?? Boolean(process.env.PINCULLIS_CODE_SIGNING_CONFIGURED === "1");
  return {
    currentVersion: options.currentVersion ?? PINCULLIS_VERSION,
    autoUpdateEnabled: trustedKeyConfigured,
    trustedKeyConfigured,
    codeSigningConfigured,
    note: trustedKeyConfigured
      ? "Update signature verification key is configured."
      : "Automatic network updates are disabled until a trusted Ed25519 release public key is configured.",
  };
}
