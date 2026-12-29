# SIEM Integration & Distributed Security

## Opt-In SIEM Export (`src/p12/siem.ts`)

- Disabled by default (`enabled: false`).
- Supports `webhook` (JSON) and `otlp-http` (OTLP/JSON).
- Requires HTTPS on non-loopback endpoints; forbids URL-embedded credentials.
- Runs `redactSecrets()` on every exported event.
- Tracks `deliveredCount`, `failedCount`, `droppedCount`, `queueDepth`, and `lastDeliveryStatus` honestly — never claims delivery without HTTP 2xx.

## Coordinator Failover & Key Providers (`src/p12/distributed.ts`)

- `CoordinatorFailoverClient`: ordered primary/standby endpoints with monotonic epoch anti-split-brain fencing. **Active-active Raft consensus is NOT implemented**; any epoch regression fails closed immediately.
- `KeyProvider` interface: `EnvKeyProvider` provides real Ed25519 signing/verification; `KmsKeyProviderContract` defines the external-dependency boundary for cloud KMS / PKCS#11 HSM without fabricating calls.
