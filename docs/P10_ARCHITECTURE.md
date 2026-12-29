# Pincullis P10 Architecture

## Component Layout

```
src/p10.ts           # P10OperationsRuntime facade and barrel exports
src/p10/types.ts     # p10ConfigSchema, p10.event/1 schema, log-injection & secret-redaction helpers
src/p10/audit.ts     # P10SecurityAuditStore (HMAC-chained audit + checkpoint) & separate ops log
src/p10/alerts.ts    # P10AlertEngine (6 rules, dedup, bounded windows, HMAC-persisted alerts)
src/p10/health.ts    # computeSecurityHealth & P10HealthServer (/healthz, /readyz, Bearer auth)
src/p10/incident.ts  # verifyAllSecurityAudits & IncidentResponseWorkflow (quarantine/revoke/recover/evidence)
```

## Integration Boundaries (P1–P9 Preservation)

- `src/manifest.ts`: Optional `p10` schema; rejects `env_allow` collisions with `p10ReservedEnvNames()`.
- `src/policy.ts`: Protects `.pincullis-p10` and `pincullis.p10.*` from MCP tool access.
- `src/proxy.ts`: Merges P10 reserved env vars into `reservedEnvNames`; starts `P10OperationsRuntime` when `manifest.p10.mode !== "off"` (failing closed on missing key or tampered audit log); emits structured P10 events on P8/P9 denials without changing any enforcement decision; closes cleanly in `shutdown()`.
- `src/p9/coordinator-server.ts`: Accepts an optional plain callback `onSecurityEvent` (no dependency on `src/p10.ts`, preventing circular imports); hook errors are swallowed so observability failures never interfere with P9 enforcement.
- `src/cli.ts`: Adds `pincullis ops status|health|audit-verify|incidents`.

## Security Boundaries

- **Monitoring ≠ Authorization**: `P10HealthServer`, `P10AlertEngine`, and `pincullis ops` are strictly read-only with respect to P8/P9 trust state.
- **No Unverified Triggers**: `IncidentResponseWorkflow` delegates every quarantine/revocation/recovery operation to P9's Ed25519 signature and role verification (`CoordinationRegistry` / `DistributedPolicyStore`).
- **No Secret Leakage**: All event summaries, metadata, operational logs, health reasons, and evidence bundles pass through `sanitizeLogString()`/`sanitizeMetadata()` and omit private keys, raw tokens, and credentials.
- **Tamper-Evident Persistence**: `pincullis.p10.audit.jsonl` (+ `.checkpoint.json`), `alerts.state.json`, and `p10.evidence/1` bundles are HMAC-SHA256 authenticated and fail closed on tampering.

## Reused Cross-Platform Primitives

- Reuses `withP9FileLock`, `safeAppendAuditNoFollow`, `safeAtomicWriteNoFollow`, and `applyOwnerOnlyPermissions` (zero new dependencies, zero native addons).
- `P10HealthServer` calls `closeAllConnections?.()` on shutdown for clean teardown across macOS, Linux, and Windows.
