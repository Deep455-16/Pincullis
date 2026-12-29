# Pincullis P9 Specification — Distributed MCP Security

Status: **Implemented and locally verified on macOS** (cross-platform Ubuntu/Linux and Windows CI validation deferred until P10 and P11 complete).

## 1. Scope

Phase P9 extends the single-gateway P1–P8 security architecture with five distributed capabilities:

1. **Multi-Gateway Coordination** (`src/p9/coordination.ts`)
2. **Distributed Policy Enforcement** (`src/p9/policy.ts`)
3. **Shared Threat Intelligence** (`src/p9/intel.ts`)
4. **Secure Gateway-to-Gateway Communication** (`src/p9/protocol.ts`)
5. **Distributed Replay Protection and State Consistency** (`src/p9/replay.ts`, `src/p9/coordinator-server.ts`)

P9 is additive and monotonic: it may only add denials, raise minimum trust floors, or enforce cross-gateway replay uniqueness. It never relaxes P1–P8 allow/deny rules, trust boundaries, executable pinning, or credential isolation.

## 2. Gateway Identity, Membership, and Trust

- Every gateway holds a unique Ed25519 identity keypair generated via Node.js `node:crypto` (`generateKeyPairSync("ed25519")`).
- Public key fingerprints are SHA-256 hashes of SPKI DER bytes.
- Membership tracks four distinct states:
  - `registered` — identity record created
  - `authenticated` — Ed25519 proof-of-possession verified
  - `authorized` — explicitly granted roles by an `authority` or `coordinator`
  - `reachable` — lease not expired (`now <= leaseExpiresAt`) and not revoked
- **Registration never auto-authorizes.** Newly registered peers start with `authorized: false` and cannot invoke privileged RPCs or participate in replay/policy/intel operations.
- Conflicting public keys for an existing `gateway_id` fail with `p9.coord.identity-conflict` (and `p9.comm.auth-failed` at the RPC transport layer).
- Restart/reconnection with the same key and a new `incarnationId` preserves existing authorization and roles without self-escalation.
- Revocation (`action: "revoke"`) is sticky and irreversible and triggers immediate invalidation of the revoked peer's threat observations.
- **Persistent coordinator state**: `CoordinationRegistry` persists member records (including sticky revocations, identity bindings, unauthorized states, and unexpired nonces) in HMAC-SHA256-authenticated `membership.state.json` via `safeAtomicWriteNoFollow`. On coordinator restart, non-authority leases are expired (`leaseExpiresAt = 0`) so peers must re-prove live Ed25519 possession via signed heartbeat/registration before reachable operations (`replay.consume`) resume. Tampered state fails closed at startup.
- All membership mutations and rejections are written to an HMAC-SHA256 hash-chained audit log (`pincullis.p9.membership.audit.jsonl` + `.checkpoint.json`).

## 3. Distributed Policy Format (`p9.policy/1`)

- Strictly typed Zod schema (`signedPolicyBundleSchema`) containing `policyId`, monotonic `version`, `parentHash` (`"genesis"` or 64-hex SHA-256), `issuedAt`, `expiresAt`, `publisherId`, `keyFingerprint`, `rules`, and Ed25519 `signature`.
- Rules are **deny/restrict-only**: `denyTools`, `denyPaths`, `denyHosts`, `identityDeny`, `serverQuarantine`, `minTrustByTool`.
- Persisted high-water mark (`highWaterVersion`, `lastPolicyHash`) in HMAC-authenticated `policy.state.json` prevents rollback across restarts.
- Concurrent conflicting bundles at the same version fail deterministically with `p9.policy.conflict`; identical re-delivery is idempotent.
- Missing required policy, expired policy, coordination outage, or partition beyond `max_partition_grace_ms` **fails closed** in `enforce` mode.

## 4. Shared Threat Intelligence (`p9.intel.event/1`)

Three strictly separated stages:

1. **Observed event (`ObservedThreatEvent`)** — signed, bounded (≤ 16 KiB), schema-validated, deduplicated (`eventId`), replay-protected (`originGatewayId:nonce`), TTL-bounded, secret-leak checked (`p9.intel.secret-leak-blocked`). Does **not** block by itself for regular peers.
2. **Verified indicator (`VerifiedThreatIndicator`)** — promoted only when `confidence >= min_confidence` and either `distinctPeers >= min_corroborating_peers` or corroborated by an `authority` peer. Supports signed `ThreatRevocation` (`p9.intel.revocation/1`) and automatic invalidation upon peer revocation.
3. **Enforcement decision (`ThreatEnforcementDecision`)** — deny-only evaluation against active, non-expired, non-revoked verified indicators. Never grants permissions or elevates trust.

Coordinator threat intelligence persists active observations, revoked events, revoked indicators, and unexpired nonces in HMAC-SHA256-authenticated `intel.state.json` (`safeAtomicWriteNoFollow`). On coordinator restart, `rehydrate()` recomputes verified indicators against the reloaded `CoordinationRegistry` while keeping revoked indicators revoked and rejecting duplicate `eventId`s and replayed nonces. Tampered state fails closed at startup.

## 5. Communication Protocol (`1.0`)

- Endpoint: `POST /p9/rpc` with `Content-Type: application/json` over HTTP (loopback-only for local development) or HTTPS (TLS 1.3 with optional/required mutual TLS via `tls.ca_file`, `tls.cert_file`, `tls.key_file`).
- **Non-loopback bind guard**: `P9TransportServer.listen()` refuses non-loopback hosts (`0.0.0.0`, external IPs, etc.) unless full TLS 1.3 + mTLS (`cert_file`, `key_file`, `ca_file`) is enabled or `trustedTlsTerminator: true` (`--trusted-tls-terminator`) is explicitly configured.
- **Non-loopback client guard**: `P9TransportClient` and `p9CoordinatorClientSchema` reject plain `http://` URLs targeting non-loopback hosts.
- **Strict TLS validation**: `reject_unauthorized` is locked to `true`; partial `cert_file`/`key_file` pairs or unreadable/non-PEM files fail startup with explicit errors (zero silent fallback to HTTP). When mTLS (`ca_file`) is enabled, requests must pass `(req.socket as tls.TLSSocket).authorized === true` (`401` `p9.comm.tls-peer-unverified`) in addition to Ed25519 signature and role authorization checks.
- Both requests (`p9.rpc.req/1`) and responses (`p9.rpc.res/1`) are Ed25519-signed and mutually verified.
- Responses bind `requestMessageId` and `requestNonce` strictly on `ok: true` responses to prevent response substitution/replay.
- Downgraded protocol versions (`< 1.0`) fail with HTTP `426` (`p9.protocol.downgrade`); unsupported versions fail with HTTP `400` (`p9.protocol.unsupported`).
- Incremental streaming byte cap (`256 KiB` -> HTTP `413`), prototype-pollution key rejection (`__proto__`, `constructor`, `prototype` -> HTTP `400`), bounded in-flight concurrency (`64`), bounded nonce cache (`50,000`), and separate per-operation role authorization (HTTP `403` even when authenticated).

## 6. Distributed Replay Protection & State Consistency

Provider interface: `DistributedReplayBackend`.

1. **`SharedFsReplayBackend`** (`linearizable-shared-fs`):
   - Cross-process exclusive lock (`O_CREAT | O_EXCL | O_NOFOLLOW`) with stale-PID recovery, bounded timeout, and inode-verified release.
   - SHA-256 hashed replay keys (never persists raw tokens).
   - HMAC-SHA256 authenticated state (`replay.state.json`) and checkpoint (`replay.checkpoint.json`) with monotonic `(epoch, sequence)` rollback and tamper detection.
   - TTL expiration pruning and bounded `maxEntries`.
2. **`HttpCoordinatorReplayBackend`** (`linearizable-coordinator-rpc`):
   - Mutually-authenticated `replay.consume` RPC to `P9CoordinatorServer` backed by durable `SharedFsReplayBackend`.
   - Rejects stale/expired leases (`p9.coord.stale` / `p9.replay.stale-replica`) and revoked peers (`p9.coord.revoked`).
   - Gateway persists HMAC-authenticated local watermark (`replay.watermark.json`) and fails closed (`p9.replay.rollback`) if coordinator returns state behind the watermark.
   - **Zero silent fallback** to P8 process-local replay when the coordinator or shared filesystem backend is unavailable.

## 7. Security Guarantees vs Availability Trade-offs

| Failure Condition | Enforce-Mode Behavior | Trade-off |
|---|---|---|
| Coordination service unavailable | Deny (`p9.policy.coordination-unavailable` / `p9.replay.backend-unavailable`) | Favors fail-closed integrity over availability |
| Partition beyond `max_partition_grace_ms` | Deny (`p9.coord.partitioned`) | Prevents split-brain stale authorization |
| Invalid/tampered/expired policy | Reject / deny (`p9.policy.*`) | Requires valid refreshed signed bundle |
| Replay state tampered or rolled back | Deny (`p9.replay.state-corrupt` / `p9.replay.rollback`) | Requires operator recovery from verified state |
| Stale peer lease on `replay.consume` | Deny (`p9.coord.stale` / `p9.replay.stale-replica`) | Peer must renew heartbeat lease first |
