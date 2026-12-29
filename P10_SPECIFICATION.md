# Pincullis P10 Specification — Security Operations & Observability

Status: **Implemented and locally verified on macOS on branch `phase/p10-security-operations`** (cross-platform Ubuntu/Linux and Windows CI validation deferred until P11 completes).

## 1. Scope

Phase P10 extends the P1–P9 architecture with six operational capabilities:

1. **Security Event Observability** (`src/p10/types.ts`)
2. **Tamper-Evident Security Auditability vs Operational Logs** (`src/p10/audit.ts`)
3. **Health & Readiness Monitoring** (`src/p10/health.ts`)
4. **Alerting & Incident Detection** (`src/p10/alerts.ts`)
5. **Authorized Incident Response & Evidence Collection** (`src/p10/incident.ts`)
6. **Operational CLI Inspection** (`src/cli.ts` `pincullis ops ...`)

P10 is strictly additive and read-only with respect to enforcement: observability, monitoring, alerting, and reporting **never** grant permissions, elevate trust, or bypass P1–P9 denials.

## 2. Structured Security Event Schema (`p10.event/1`)

- Fields: `schemaVersion`, `eventId`, `correlationId`, `timestamp`, `gatewayId`, `source` (`gateway|coordinator|p8|p9|p10|cli`), `category` (`policy|auth|revocation|replay|suspicious|coordinator|audit|incident|lifecycle`), `severity` (`info|low|medium|high|critical`), `outcome` (`allow|deny|error|observed|quarantine|revoke|recover`), `rule`, `summary`, optional `actorId`, `targetId`, `metadata`.
- Bounded payload (`<= 16 KiB`), max `32` metadata keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`) rejected.
- **Sanitization & redaction**: Strips CR/LF, ASCII control chars, ANSI escape sequences, and Unicode BiDi overrides before serialization. Redacts PEM keys, Bearer/Authorization headers, API keys (`sk-`, `ghp_`, `AIza`, `AKIA`), JWTs, P8 HMAC tokens, and any metadata key matching `/secret|token|key|password|passwd|auth|credential|cookie|private/i`.

## 3. Audit Log vs Operational Log Separation

- **Security audit log** (`pincullis.p10.audit.jsonl` + `.checkpoint.json`): authoritative, HMAC-SHA256 hash-chained (`pincullis-p10-audit-genesis`), monotonic `seq`, unique `eventId` enforcement (`p10.audit.duplicate`), verified on startup (fail-closed on corruption/tampering) and under exclusive file lock (`withP9FileLock`).
- **Operational log** (`pincullis.p10.ops.jsonl`): separate sanitized JSONL stream for non-authoritative operational telemetry. Writing operational logs never touches or weakens the security audit chain.

## 4. Health & Readiness (`p10.health/1`)

- Reports `status` (`healthy|degraded|unhealthy`), `ready` boolean, gateway metadata (`gatewayId`, `mode`, `uptimeMs`, `memoryRssMb`), and per-subsystem health (`coordinator`, `policy`, `replay`, `membership`, `audit`, `alerts`).
- Serves `GET /healthz` (`200` healthy/degraded, `503` unhealthy) and `GET /readyz` (`200` ready, `503` not ready).
- Non-loopback binds require `auth_token_env` (≥ 32 chars) verified via `timingSafeEqual` on `Authorization: Bearer <token>`.
- Reason strings are sanitized/redacted so secrets, keys, and tokens are never disclosed.

## 5. Alerting & Incident Detection (`p10.alert/1`)

Six deterministic rules evaluated over validated `SecurityEvent`s:

| Rule ID | Trigger | Severity |
|---|---|---|
| `p10.alert.auth-failure-burst` | Repeated auth denials ≥ `auth_failure_threshold` within `window_ms` | `high` |
| `p10.alert.revocation-or-conflict` | Revocation or `p9.coord.identity-conflict` | `critical` |
| `p10.alert.policy-integrity` | Policy signature, rollback, conflict, chain, or unauthorized publisher failure | `critical` |
| `p10.alert.replay-attack` | Immediate on `p9.replay.rollback`/`state-corrupt`; ≥ `replay_threshold` duplicates in `window_ms` | `critical` / `high` |
| `p10.alert.coordinator-outage` | Coordinator/replay backend unavailable or partitioned | `high` |
| `p10.alert.audit-tamper` | Audit or state integrity verification failure | `critical` |

- Deduplicated deterministically within `dedup_window_ms` by SHA-256 fingerprint (merges bounded `eventIds`/`correlationIds` and increments `occurrenceCount`).
- Persisted in HMAC-SHA256-authenticated `alerts.state.json` with bounded retention (`max_alerts`).
- Alerts never trigger privileged actions automatically.

## 6. Incident Response Workflows

- `quarantineTarget`: applies a signed monotonic P9 quarantine policy bundle (and optional signed threat observation); rejects unauthorized/forged attempts and audits every decision.
- `revokeGateway`: applies a signed P9 `revoke` action (sticky & irreversible, invalidates peer intel) and records tamper-evident audit + alert.
- `recoverGateway`: allows non-revoked gateways to re-register/re-authorize safely; strictly rejects revoked gateways (`p9.coord.revoked`).
- `collectEvidenceBundle` (`p10.evidence/1`): produces a bounded, secret-free, HMAC-SHA256-authenticated bundle verifiable with `verifyEvidenceBundle()`.
- `verifyAllSecurityAudits`: unified fail-closed verification across P7 (`pincullis.detections.jsonl`), P8 (`pincullis.p8*.audit.jsonl` + checkpoint), P9 (`pincullis.p9.membership.audit.jsonl` + checkpoint), and P10 (`pincullis.p10.audit.jsonl` + checkpoint).
