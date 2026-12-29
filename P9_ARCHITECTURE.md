# Pincullis P9 Architecture

## Component Layout

```
src/p9.ts                    # P9GatewayRuntime facade and barrel exports
src/p9/types.ts              # Zod config schemas, constants, Ed25519/HMAC/canonicalJson/secret-redaction helpers
src/p9/coordination.ts       # CoordinationRegistry, MembershipAuditLog, withP9FileLock, evaluatePartition
src/p9/policy.ts             # DistributedPolicyStore (p9.policy/1), rollback/conflict/chain enforcement
src/p9/intel.ts              # ThreatIntelEngine (observed -> verified -> deny-only decision)
src/p9/protocol.ts           # P9TransportServer and P9TransportClient (HTTP/HTTPS+mTLS, mutual Ed25519 RPC)
src/p9/replay.ts             # DistributedReplayBackend, SharedFsReplayBackend, HttpCoordinatorReplayBackend
src/p9/coordinator-server.ts # Runnable P9CoordinatorServer composing registry, policy, intel, and replay
```

## Integration Boundaries (P1–P8 Preservation)

- `src/manifest.ts`: Optional `p9` block; rejects any server `env_allow` entry matching `p9ReservedEnvNames(manifest.p9)`.
- `src/policy.ts`: Protects `.pincullis-p9`, `pincullis.p8.*`, and `pincullis.p9.*` control/state/checkpoint/lock files from MCP tool access.
- `src/p8.ts`: Exposes `replayKey` / `replayExpiresAt` on `P8Decision` and `markReplayConsumed()` on `P8Authorizer`. When `manifest.p9` is absent or `mode: "off"`, P8 behavior and audit filename (`pincullis.p8.audit.jsonl`) are completely unchanged.
- `src/proxy.ts`:
  - Merges P9 reserved env vars into `reservedEnvNames` passed to `connect()` so upstream MCP servers never inherit P9 private, audit, or replay keys.
  - When P9 is active (`mode !== "off"`), scopes P8's audit file per gateway (`pincullis.p8.<gateway_id>.audit.jsonl`) so distinct gateways can share a deployment directory while duplicate instances claiming the same `gateway_id` are still blocked by P8's single-instance guard.
  - On `CallToolRequestSchema`: P8 authenticates/authorizes without consuming the local nonce (`consumeNonce = false`), then P9 evaluates partition/coordination health, distributed policy, verified threat indicators, and **atomic distributed replay consumption**. Only if P9 allows does P8 mark the nonce consumed locally and proceed to the unchanged P1–P7 pipeline.
- **Integration**: `src/cli.ts` adds `pincullis p9 keygen`, `pincullis p9 coordinator` (with `--tls-cert`, `--tls-key`, `--tls-ca`, and `--trusted-tls-terminator`), and `pincullis p9 status`.

## Cryptographic Primitives

Zero custom cryptography. All primitives come from Node.js built-in `node:crypto`:
- **Ed25519** (`generateKeyPairSync`, `sign`, `verify`) with explicit domain separation (`p9.coord.register/1`, `p9.coord.heartbeat/1`, `p9.coord.action/1`, `p9.policy/1`, `p9.intel.event/1`, `p9.intel.revocation/1`, `p9.rpc.req/1`, `p9.rpc.res/1`).
- **HMAC-SHA256** for audit chains, checkpoints, policy state, replay state, and local watermarks.
- **SHA-256** for SPKI key fingerprints, bundle hashing, indicator IDs, and one-way hashing of replay keys.
- **`timingSafeEqual`** (via `safeEqualHex`) for hex MAC/fingerprint comparisons.

## Threat Model Summary

- **Spoofed or rogue gateway**: Blocked by Ed25519 key binding (`p9.coord.identity-conflict`), registration ≠ authorization (`p9.coord.unauthorized`), and separate per-operation role checks (`403`).
- **Compromised authorized peer**: Authority revocation is sticky/irreversible and triggers `onRevoke` invalidation of all threat observations contributed by that peer.
- **Policy tampering or rollback**: Blocked by Ed25519 publisher signature verification, `parentHash` chain continuity, persisted `highWaterVersion`, and HMAC-authenticated state files.
- **Threat intel poisoning / secret leakage**: Single-peer observations cannot block (requires corroboration or authority); secret patterns (PEM keys, Bearer tokens, API keys, P8 HMAC tokens) are rejected before storage.
- **Cross-gateway replay**: Blocked atomically via exclusive file lock (`SharedFsReplayBackend`) or single-writer coordinator RPC (`HttpCoordinatorReplayBackend`).
- **Coordinator outage / rollback**: Fails closed with zero fallback to P8 process-local state; gateway-local monotonic watermark detects coordinator rollback.
- **Transport attacks**: Bounded streaming body cap (`413`), strict JSON parser blocking prototype pollution (`400`), protocol downgrade rejection (`426`), response signature + strict `requestMessageId`/`requestNonce` binding on `ok: true` responses, loopback-only plain HTTP enforcement, mandatory TLS 1.3 + mTLS (or explicit `--trusted-tls-terminator`) on non-loopback binds, and `reject_unauthorized: true` locked.
- **Coordinator restart tampering / revocation loss**: `membership.state.json`, `intel.state.json`, `policy.state.json`, `replay.state.json`/`replay.checkpoint.json`, and `pincullis.p9.membership.audit.jsonl` are HMAC-SHA256 authenticated and fail closed on startup if tampered. Non-authority leases expire on coordinator reload so gateways must re-prove live Ed25519 possession before resuming reachable operations (`replay.consume`), while sticky revocations and identity bindings survive restarts permanently.

## Cross-Platform Notes

- Uses portable Node.js built-ins with zero native addons.
- `withP9FileLock` handles POSIX `O_NOFOLLOW` and Windows transient `EPERM`/`EBUSY` retries with inode-verified release.
- Reuses `safeAtomicWriteNoFollow`, `safeAppendAuditNoFollow`, and `applyOwnerOnlyPermissions` (including Windows SDDL full-DACL replacement from P8).
- All HTTP servers call `closeAllConnections?.()` and all heartbeat timers call `.unref()` and are cleared on `close()` for clean teardown across macOS, Linux, and Windows.
- **Note:** Native Linux and Windows CI validation for P9 has **not yet run**; it is deferred until P10 and P11 are complete per the release plan.
