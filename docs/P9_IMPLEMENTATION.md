# Pincullis P9 Implementation Status

Status: **LOCAL IMPLEMENTATION AND VERIFICATION COMPLETE on macOS (`phase/p9-distributed-security`).** Cross-platform Ubuntu/Linux and Windows Server 2025 CI validation (Node 20/22/24) is deferred until P10 and P11 are complete.

Baseline commit: `c37bcd1e694701ee5a6be0c5cd0e9a51e7aef0ed` (`main` untouched).

## Implemented Capabilities

- **Multi-Gateway Coordination (`src/p9/coordination.ts`)**: Ed25519 registration/heartbeat/reconnection, registration ≠ authorization, identity-conflict prevention, sticky revocation with listener callbacks, lease expiration/renewal, partition evaluation, HMAC-chained membership audit log + checkpoint, and HMAC-authenticated `membership.state.json` persistence (expiring non-authority leases on restart while preserving revocations, identity bindings, unauthorized state, and unexpired nonces).
- **Distributed Policy Enforcement (`src/p9/policy.ts`)**: `p9.policy/1` signed bundles, publisher role enforcement, persisted high-water rollback protection, deterministic conflict rejection, chain verification, monotonic deny/trust-floor evaluation, fail-closed on outage/partition/expiry.
- **Shared Threat Intelligence (`src/p9/intel.ts`)**: Strict separation of `ObservedThreatEvent`, `VerifiedThreatIndicator`, and `ThreatEnforcementDecision`; corroboration thresholds, duplicate/replay/expiry rejection, payload size limit, secret-leakage rejection, signed revocation, compromised-peer observation invalidation, and HMAC-authenticated `intel.state.json` persistence with restart `rehydrate()`.
- **Secure Gateway-to-Gateway Communication (`src/p9/protocol.ts`)**: Real HTTP (loopback-only for local dev) / HTTPS (TLS 1.3 + optional/required mTLS) RPC transport with mutual Ed25519 request/response signing, non-loopback plain-HTTP rejection, locked `reject_unauthorized: true`, strict TLS file/pair validation, version negotiation + downgrade rejection (`426`), streaming byte cap (`413`), prototype-pollution rejection (`400`), bounded replay cache & in-flight limit, per-operation role authorization (`403`).
- **Distributed Replay Protection (`src/p9/replay.ts`, `src/p9/coordinator-server.ts`)**: `DistributedReplayBackend` interface, durable `SharedFsReplayBackend`, `HttpCoordinatorReplayBackend` with gateway-side monotonic watermark rollback detection, runnable `P9CoordinatorServer`, fail-closed on backend outage with zero fallback to P8 process-local state.
- **Gateway Runtime & CLI (`src/p9.ts`, `src/proxy.ts`, `src/manifest.ts`, `src/p8.ts`, `src/policy.ts`, `src/cli.ts`)**: Full integration, gateway-scoped P8 audit files when P9 is active, protected P9 control/state files, P9 credential isolation, and `pincullis p9 keygen|coordinator|status`.

## Configuration Example

```yaml
p9:
  mode: enforce
  gateway_id: gw-a
  private_key_env: PINCULLIS_P9_PRIVATE_KEY
  audit_key_env: PINCULLIS_P9_AUDIT_KEY
  state_dir: .pincullis-p9
  coordinator:
    url: http://127.0.0.1:8443
    gateway_id: coord-1
    public_key_pem: |
      -----BEGIN PUBLIC KEY-----
      ...
      -----END PUBLIC KEY-----
    timeout_ms: 5000
    heartbeat_interval_ms: 10000
    max_partition_grace_ms: 30000
  replay:
    backend: coordinator
    hmac_key_env: PINCULLIS_P9_REPLAY_KEY
  trusted_authorities:
    - gateway_id: coord-1
      public_key_pem: |
        -----BEGIN PUBLIC KEY-----
        ...
        -----END PUBLIC KEY-----
      roles: [coordinator, authority, policy_publisher]
```

## Deployment & Backend Requirements

- **Node.js**: 20, 22, or 24 (zero external dependencies added).
- **Coordinator backend (`replay.backend: coordinator`)**: Start `pincullis p9 coordinator --state-dir <dir> --gateway-id <id> --host <host> --port <port>` with `PINCULLIS_P9_PRIVATE_KEY`, `PINCULLIS_P9_AUDIT_KEY` (≥ 32 chars), and `PINCULLIS_P9_REPLAY_KEY` (≥ 32 chars). Plain HTTP is permitted **only** on loopback hosts (`127.0.0.1`, `::1`, `localhost`). Non-loopback binds fail startup unless **either** full TLS 1.3 + mutual TLS (`--tls-cert`, `--tls-key`, `--tls-ca`) **or** `--trusted-tls-terminator` is explicitly supplied.
- **Shared filesystem backend (`replay.backend: shared-fs`)**: Requires a POSIX-compliant or Windows local/clustered filesystem with strong exclusive-create (`O_CREAT|O_EXCL`) semantics and consistent visibility across all participating gateways. Do not use over weakly consistent network shares.

## Recovery

- **Coordinator restart**: Restart `pincullis p9 coordinator` against the same `--state-dir`. Membership records (sticky revocations, identity bindings, unauthorized states, unexpired nonces), threat intelligence observations/revocations, policy high-water marks, consumed replay keys, and membership audit chains reload and verify automatically. Non-authority leases expire on reload so peers must send a fresh signed heartbeat/registration before reachable operations (`replay.consume`) resume.
- **Tampered or rolled-back state**: Gateways fail closed (`p9.replay.state-corrupt`, `p9.replay.rollback`). Restore state from an integrity-verified backup matching or exceeding gateway watermarks.

## Running P9 Tests

```bash
npm run lint && npm run build
npx vitest run test/p9-coordination.test.ts test/p9-policy-intel.test.ts test/p9-comm-replay.test.ts
npm test
```

### Verified Local Results (macOS, outside command sandbox)

- `npm run lint`: **PASS** (0 errors)
- `npm run build`: **PASS** (0 errors)
- `git diff --check`: **PASS** (clean)
- `npm test`: **13/13 test files passed — 175 passed, 0 failed, 1 skipped** (`win32`-only native ACL test in `test/p7-detection.test.ts`)
  - `test/p9-coordination.test.ts`: 3 passed
  - `test/p9-policy-intel.test.ts`: 4 passed
  - `test/p9-comm-replay.test.ts`: 6 passed (mutual auth, `SharedFsReplayBackend`, real 2-process gateways, stale/rollback, restart persistence/revocation/intel, real TLS 1.3 + mTLS & non-loopback HTTP guards)
  - `test/p8.test.ts`: 11 passed
  - `test/p8-integration.test.ts`: 6 passed
  - `test/p7-detection.test.ts`: 32 passed, 1 skipped (live `ps` observer & `detectCapabilities()` both passed outside the macOS command sandbox)
  - `test/p6-hardening.test.ts`: 12 passed (including live OS kernel Seatbelt sandbox)
  - `test/protect.test.ts`: 12 passed
  - `test/scan.test.ts`: 15 passed
  - `test/filesystem.test.ts`: 1 passed
  - `test/pincullis.test.ts`: 52 passed
  - `test/report.test.ts`: 13 passed
  - `test/redteam.test.ts`: 8 passed

## Known Limitations (Honest Status)

- **Single-coordinator topology**: `P9CoordinatorServer` is a single durable writer backed by `SharedFsReplayBackend`; multi-node Raft/consensus replication and active-active HA are **not** implemented in P9.
- **No external HSM/KMS integration**: Ed25519 identity keys and HMAC integrity keys are supplied via environment variables (`PINCULLIS_P9_*`), protected from upstream servers by `env_allow` rejection and env scrubbing.
- **Network partition behavior**: In `enforce` mode, `P9GatewayRuntime` refreshes policy and verified threat indicators synchronously from the coordinator on each call; if the coordinator is unreachable, calls fail closed immediately.
- **Loopback-only HTTP dev mode**: Plain HTTP is allowed only on loopback (`127.0.0.1`, `::1`, `localhost`). Non-loopback deployments require TLS 1.3 + mTLS or explicit `--trusted-tls-terminator`.
- **Cross-platform CI validation**: P9 has been verified locally on macOS only (including pure-Node Ed25519 TLS 1.3/mTLS, multi-process replay, and live `ps` P7 tests). Ubuntu/Linux and Windows Server 2025 CI validation (Node 20/22/24) is deferred until P10 and P11 are complete.
