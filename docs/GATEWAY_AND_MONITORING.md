# Gateway Supervision, Verification & Security Monitoring

## Four-State Protection Classification

Pincullis Desktop assigns protection status strictly from verifiable evidence (`src/p12/verify.ts`):

- **`PROTECTED`**: Config readable, supported `stdio` transport, routed through `pincullis run`, pinned launch, valid manifest, valid lockfile/integrity, traversal enforcement probe passed, **and** live tool-definition verification passed.
- **`PARTIALLY_PROTECTED`**: Routed through `pincullis run`, but live verification has not been executed or one or more non-fatal checks (e.g., pinning) are missing.
- **`UNPROTECTED`**: Direct upstream launch (bypass), unsupported transport (`streamable-http` / `sse`), or failed live verification.
- **`UNKNOWN`**: Configuration file missing or unreadable.

Static inspection alone never returns `PROTECTED`.

## Gateway Supervision

`GatewaySupervisor` (`src/p12/gateway.ts`) tracks gateway process records, detects stale PIDs, records crashes without ever enabling a direct-upstream fallback, enforces bounded restarts, and surfaces honest OS sandbox and process-observer capabilities.

## Security Events & Audit Integrity

- **Security Events** aggregates sanitized events from `pincullis.audit.jsonl` and `pincullis.detections.jsonl` with search, severity, server, and pagination filters. All values pass through `redactSecrets()`.
- **Audit & Evidence** verifies P7 detection hash chains (`verifyEvidenceLog()`), P10 audit logs (when the audit key env var is configured), backup counts, and policy snapshot counts.
- **Evidence Export** writes sanitized JSON or Markdown security reports atomically (`0600`, `O_NOFOLLOW`) via `writeReportFile()`.
