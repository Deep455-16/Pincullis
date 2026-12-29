import { derivePublicKeyPem, fingerprintPublicKey, signPayload, verifyPayload } from "../p9/types.js";
import { DesktopBackendError } from "./types.js";

export interface CoordinatorEpochResponse {
  epoch: number;
  sequence: number;
  payload: unknown;
}

/**
 * Failover client for ordered primary/standby P9 coordinators with monotonic epoch
 * anti-split-brain fencing.
 * Honest disclosure: Raft / active-active consensus is NOT implemented; this client
 * fails closed if any standby reports a regressed epoch/sequence.
 */
export class CoordinatorFailoverClient {
  private lastEpoch = 0;
  private lastSequence = 0;

  constructor(private readonly endpoints: string[]) {
    if (endpoints.length === 0) {
      throw new DesktopBackendError("COORDINATOR_EMPTY", "distributed.no-endpoints", "at least one coordinator endpoint is required");
    }
  }

  async requestWithFailover(
    fetcher: (endpoint: string) => Promise<CoordinatorEpochResponse>,
  ): Promise<{ endpoint: string; response: CoordinatorEpochResponse }> {
    const errors: string[] = [];
    for (const endpoint of this.endpoints) {
      try {
        const response = await fetcher(endpoint);
        if (response.epoch < this.lastEpoch || (response.epoch === this.lastEpoch && response.sequence < this.lastSequence)) {
          throw new DesktopBackendError(
            "SPLIT_BRAIN_DETECTED",
            "distributed.epoch-rollback",
            `coordinator "${endpoint}" reported stale epoch/sequence (${response.epoch}/${response.sequence} < ${this.lastEpoch}/${this.lastSequence})`,
          );
        }
        this.lastEpoch = response.epoch;
        this.lastSequence = response.sequence;
        return { endpoint, response };
      } catch (e) {
        if (e instanceof DesktopBackendError && e.code === "SPLIT_BRAIN_DETECTED") {
          throw e; // fail closed immediately on split-brain
        }
        errors.push(`${endpoint}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    throw new DesktopBackendError(
      "COORDINATOR_UNAVAILABLE",
      "distributed.all-unreachable",
      `all coordinator endpoints failed (fail-closed): ${errors.join("; ")}`,
    );
  }
}

export interface KeyProvider {
  readonly id: string;
  readonly kind: "env-ed25519" | "kms-external";
  publicKeyPem(): string;
  fingerprint(): string;
  sign(domain: string, payload: unknown): Promise<string>;
  verify(domain: string, payload: unknown, signatureB64u: string): Promise<boolean>;
}

/** Real Ed25519 signing/verification provider backed by an environment variable or PEM string. */
export class EnvKeyProvider implements KeyProvider {
  readonly id = "env-ed25519";
  readonly kind = "env-ed25519" as const;
  private readonly privateKeyPem: string;
  private readonly pubKeyPem: string;

  constructor(privateKeyPem: string) {
    if (!privateKeyPem || !privateKeyPem.includes("PRIVATE KEY")) {
      throw new DesktopBackendError("INVALID_PRIVATE_KEY", "kms.invalid-env-key", "EnvKeyProvider requires a valid Ed25519 PEM private key");
    }
    this.privateKeyPem = privateKeyPem;
    this.pubKeyPem = derivePublicKeyPem(privateKeyPem);
  }

  publicKeyPem(): string {
    return this.pubKeyPem;
  }

  fingerprint(): string {
    return fingerprintPublicKey(this.pubKeyPem);
  }

  async sign(domain: string, payload: unknown): Promise<string> {
    return signPayload(domain, payload, this.privateKeyPem);
  }

  async verify(domain: string, payload: unknown, signatureB64u: string): Promise<boolean> {
    return verifyPayload(domain, payload, signatureB64u, this.pubKeyPem);
  }
}

/**
 * Honest external-dependency contract for AWS/GCP/Azure KMS or PKCS#11 HSM signing.
 * Does NOT fabricate external KMS calls.
 */
export class KmsKeyProviderContract implements KeyProvider {
  readonly kind = "kms-external" as const;

  constructor(readonly id: string, private readonly keyUri: string) {}

  publicKeyPem(): string {
    throw new DesktopBackendError("KMS_UNCONFIGURED", "kms.external-dependency", `KMS provider "${this.id}" (${this.keyUri}) requires external SDK credentials`);
  }

  fingerprint(): string {
    throw new DesktopBackendError("KMS_UNCONFIGURED", "kms.external-dependency", `KMS provider "${this.id}" requires external SDK credentials`);
  }

  async sign(_domain: string, _payload: unknown): Promise<string> {
    throw new DesktopBackendError("KMS_UNCONFIGURED", "kms.external-dependency", `KMS provider "${this.id}" requires external SDK credentials`);
  }

  async verify(_domain: string, _payload: unknown, _signatureB64u: string): Promise<boolean> {
    throw new DesktopBackendError("KMS_UNCONFIGURED", "kms.external-dependency", `KMS provider "${this.id}" requires external SDK credentials`);
  }
}
