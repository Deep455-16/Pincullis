import { sha256Hex, safeEqualHex, verifyPayload, safeJsonParse } from "../p9/types.js";
import { PINCULLIS_VERSION } from "../protect.js";
import { updateManifestSchema, type UpdateCheckResult, type UpdateManifest } from "./types.js";

export const UPDATE_SIGNATURE_DOMAIN = "pincullis.desktop.update/1";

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

/**
 * Verifies a signed desktop update manifest using Ed25519 signature validation,
 * semver anti-downgrade ordering, engine compatibility, and platform/arch matching.
 * Never downloads or executes unverified artifacts.
 */
export function verifyUpdateManifest(
  manifestJson: string | undefined,
  trustedPublicKeyPem: string | undefined,
  options: {
    currentVersion?: string;
    platform?: NodeJS.Platform;
    arch?: string;
    codeSigningConfigured?: boolean;
  } = {},
): UpdateCheckResult {
  const currentVersion = options.currentVersion ?? PINCULLIS_VERSION;
  const codeSigningConfigured = options.codeSigningConfigured ?? false;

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
  if (!trustedPublicKeyPem || !trustedPublicKeyPem.includes("PUBLIC KEY")) {
    return {
      currentVersion,
      latestVersion: manifest.version,
      updateAvailable: false,
      verified: false,
      compatible: false,
      codeSigningConfigured,
      reason: "Refusing unverified update: no trusted Ed25519 release public key configured.",
    };
  }

  const { signature, ...unsignedPayload } = manifest;
  const sigValid = verifyPayload(UPDATE_SIGNATURE_DOMAIN, unsignedPayload, signature, trustedPublicKeyPem);
  if (!sigValid) {
    return {
      currentVersion,
      latestVersion: manifest.version,
      updateAvailable: false,
      verified: false,
      compatible: false,
      codeSigningConfigured,
      reason: "Update manifest signature verification failed (rejected as untrusted).",
    };
  }

  const targetPlatform = options.platform ?? process.platform;
  const targetArch = options.arch ?? process.arch;
  if (manifest.platform !== targetPlatform || manifest.arch !== targetArch) {
    return {
      currentVersion,
      latestVersion: manifest.version,
      updateAvailable: false,
      verified: true,
      compatible: false,
      codeSigningConfigured,
      reason: `Update targets ${manifest.platform}/${manifest.arch}, current system is ${targetPlatform}/${targetArch}.`,
    };
  }

  const engineCmp = compareSemver(currentVersion, manifest.minEngineVersion);
  if (engineCmp === undefined || engineCmp < 0) {
    return {
      currentVersion,
      latestVersion: manifest.version,
      updateAvailable: false,
      verified: true,
      compatible: false,
      codeSigningConfigured,
      reason: `Update requires minimum engine version ${manifest.minEngineVersion} (current: ${currentVersion}).`,
    };
  }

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
    reason: `Verified update ${manifest.version} available (${manifest.platform}/${manifest.arch}).`,
    releaseUrl: manifest.releaseUrl,
    sha256: manifest.sha256.toLowerCase(),
  };
}

export function verifyDownloadedArtifact(buffer: Buffer, expectedSha256: string): { ok: boolean; actualSha256: string } {
  const actualSha256 = sha256Hex(buffer);
  return {
    ok: safeEqualHex(actualSha256, expectedSha256.toLowerCase()),
    actualSha256,
  };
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
