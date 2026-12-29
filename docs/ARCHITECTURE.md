# Architecture

| File | Job |
|---|---|
| `src/pin.ts` | Canonical JSON, hashes, launch pinning rules |
| `src/manifest.ts` | Manifest schema (strict: unknown keys are errors), optional `sandbox` and `arg_rules` |
| `src/safefs.ts` | Descriptor-pinned, `O_NOFOLLOW` ancestor walking, inode/hardlink verification, atomic writes, and safe audit append |
| `src/integrity.ts` | Lock v2 SHA-256 content pinning for executables, shebang interpreters, and entrypoints/preloads, plus sealed binary staging |
| `src/sandbox.ts` | Platform OS kernel sandbox probing and wrappers (`darwin-seatbelt`, `linux-bwrap`, `linux-landlock`, fail-closed `required` mode) |
| `src/upstream.ts` | Spawns servers without a shell, exact `env_allow`, verified integrity & sealed binary staging, OS sandbox wrapping, pre/post-spawn re-verification |
| `src/lock.ts` | `lock` (v2), `verify`, `migrateLockV1ToV2`, backward-compatible v1/v2 parsing, name and definition checks |
| `src/policy.ts` | Glob, path, URL, hardlink/protected-inode checks, and deep argument validation/secret inspection (`arg.env-secret`, `arg.secret`, Unicode/control/gadget rejection) |
| `src/proxy.ts` | Runtime gate: executable re-verification, tool pin check, policy check, T1/T4 pinned-descriptor TOCTOU checks, `O_NOFOLLOW` audit log |
| `src/scan.ts` | Passive MCP config discovery, static checks (including v2 executable integrity & `lock.legacy-v1`), and optional confirmed live verify |
| `src/protect.ts` | Safe, reversible `protect` / `unprotect` lifecycle with `O_NOFOLLOW` atomic I/O and integrity-verified owner-only backups |
| `src/detect.ts` | P7 platform-independent runtime threat detection engine: configurable rules, session risk scoring/decay, severity→action mapping, hash-chained evidence |
| `src/platform.ts` | P7 platform abstraction: process observers (`ps` on macOS/Linux, CIM on Windows), honest capability reporting |
| `src/redteam.ts` | Policy-only manifest red-team evaluator and 72-case (54 original + 18 P6) isolated adversarial suite distinguishing `PASS`/`FAIL`/`INCONCLUSIVE`/`NOT_SUPPORTED` |
| `src/redteam-server.ts` | Controlled malicious stdio MCP server for isolated red-team protocol, sandbox, and TOCTOU tests |
| `src/report.ts` | Consolidated security posture reporting (`json`, `markdown`, `html`, schema `1.1.0`), `migrateReportV1ToV1_1`, P6 hardening evidence, anti-masking invariants, and `O_NOFOLLOW` atomic writes |
| `src/p8.ts` | P8 identity-aware authorization, trust floor enforcement, HMAC-chained audit log, and process-local replay guard |
| `src/p9.ts`, `src/p9/` | P9 distributed MCP security: multi-gateway coordination, signed policy bundles, corroborated threat intelligence, mutual Ed25519 RPC, and distributed replay backends |
| `src/p10.ts`, `src/p10/` | P10 security operations & observability: sanitized security events, tamper-evident audit vs ops logs, health/readiness endpoints, deduplicated alerting, authorized incident response, unified audit verification |
| `src/attack/` | Misbehaving fixture server, sandbox, suite |

## One call

1. Re-verify pinned executable integrity on disk (lock v2).
2. Fetch the server's tool list again and compare the named tool with its pin.
3. Validate and deeply reconstruct every argument (rejecting withheld env secrets, structured credentials, control/BiDi/surrogate chars, serialization gadgets, hardlinks, and protected inode aliases).
4. Pin ancestor directory descriptors and target inode metadata (`T1`) for every checked `path_args`.
5. Append the audit line via `O_NOFOLLOW`. If that fails, the call is not forwarded.
6. Forward the sanitized call into the upstream process (running inside the OS kernel sandbox when available/required).
7. Re-verify pinned ancestor descriptors and target state (`T4`) before returning any response to the agent.

## Decisions

- Own stdio transport to the server: the SDK's adds default environment variables and cannot wrap OS sandboxing or pre/post-spawn integrity verification.
- Lockfile v2 pins top-level executable, shebang interpreter, and script entrypoints/preloads via SHA-256 (`version: 1` remains readable for backward compatibility and is flagged by `scan`).
- Platform sandboxing is probed honestly at runtime. `sandbox.mode: "required"` fails closed (`sandbox.unavailable`) whenever kernel isolation cannot be established.
- Startup refuses on any mismatch; mid-session, only the affected tool call is blocked.
- Refetching per call costs a round trip and leaves no cached trust.
- Results are replaced with `BLOCKED` if post-call `T4` pinned-descriptor verification detects a TOCTOU swap.

## P7 runtime threat detection

`proxy.ts` runs the engine around the existing P6 pipeline and can only add denials:

1. **Gate** (history only): a terminated session, or a decayed session risk score ≥ `block_score`, refuses the call (`detect.session-risk`).
2. **Process scan**: descendants of the upstream pid are compared with `detection.process.allowed`/`suspicious` (new children only).
3. The unchanged P6 pipeline runs (integrity, pin, policy, descriptor pinning, audit, forward, T4).
4. **Record**: the outcome (allow or the P6 block rule) feeds the rules `rate.burst`, `denied.repeat`, `arg.mutation`, `protected.access`, `sequence.*`. Argument values are never stored, only key names, types, lengths, and a per-session salted MAC kept in memory.
5. **Enforce** by severity: low/medium → log, high → block the call, critical → block and terminate the session. `monitor` mode never enforces and records the `wouldAction`.
6. Detections are appended to `pincullis.detections.jsonl` (hash chain, `O_NOFOLLOW` append). A write failure, engine fault or a tampered log at startup denies the call / refuses to start.

Details, rule table and platform matrix: README.

## P9 distributed MCP security

When `manifest.p9` is configured (`mode !== "off"`), `proxy.ts` layers `P9GatewayRuntime` around P8 and the P1–P7 pipeline (additive deny-only + atomic distributed replay; zero silent fallback to P8 process-local state on backend outage). P8 audit logs are automatically scoped to `pincullis.p8.<gateway_id>.audit.jsonl` so distinct gateways can share a deployment directory while duplicate instances claiming the same `gateway_id` remain blocked. See [P9_ARCHITECTURE.md](P9_ARCHITECTURE.md).

## P10 security operations & observability

When `manifest.p10` is configured (`mode: "active"`), `proxy.ts` starts `P10OperationsRuntime` to record sanitized, HMAC-chained security events, detect incidents with deduplicated alerts, and optionally serve secret-free `/healthz`/`/readyz` probes (requiring Bearer auth on non-loopback binds). Observability is strictly separated from authorization and never weakens P1–P9 enforcement. See [P10_ARCHITECTURE.md](P10_ARCHITECTURE.md).

## P11 validation & hardening

P11 adds cross-phase adversarial validation (`test/p11-validation.test.ts`), normalizes `denyPaths` in `src/p9/policy.ts`, serializes concurrent P9 gateway audit appends with `withP9FileLock`, parses persisted P9 state/watermarks with `safeJsonParse`, and isolates P10 observability faults on denial paths in `src/proxy.ts`. CI runs a unified 9-job matrix across Ubuntu, macOS, and Windows on Node 20, 22, and 24. See [P11_RELEASE_READINESS.md](P11_RELEASE_READINESS.md).

## P12 universal MCP security desktop, Skill Edition & complete transformation

P12 adds `src/p12/` (typed management backend, extensible IDE adapter registry, centralized `CentralMcpRegistry` with non-destructive `reconcileDiscovered()`, canonical SHA-256 drift fingerprinting, and conflict resolution, `StreamableHttpMcpGateway` & `LegacySseMcpGateway` with Origin/session-cap guards, call-holding `ApprovalBroker` with `expectedToolDefinitionHash` & expiry binding, `response-inspector.ts` upstream response redaction/blocking for withheld env secrets / structured credentials / BiDi overrides / `max_bytes` / `deny_patterns`, `interception.ts` Security Interception Center snapshot & notifications, semantic SQL/terminal/Git/HTTP analyzers, bypass posture & `SecretVaultStore` + `migrateManifestToStateDir()`, gateway supervisor, 4-state live verifier returning `liveTools`, centralized 7-state fail-closed `protection-gate.ts` with 12 global criteria / 15-subsystem diagnostics including `not-applicable` & `unsupported` / emergency lockdown, `ToolIntegrityStore` full-fidelity SHA-256 tool-definition pinning with field-level diffs and tamper-verified `tool-pins.json`, `inspectMcpServerSecurity` deterministic MCP risk inspector including ephemeral `/tmp` warnings, `PincullisSkillManager` + `executeSkillIntent` conversational `/pincullis` interface with `reconcile` & `threats`, opt-in SIEM exporter, coordinator failover fencing, KMS contract, signed update verifier, and hardened authenticated loopback-only HTTP server) alongside the **15-section** obsidian/sapphire WCAG 2.2 AA Enterprise Control Center UI (`desktop/ui/`, strict CSP without `'unsafe-inline'`, zero inline styles, in-place debounced DOM updates preventing input remounts, Hero + 5 KPIs + 3-col ops + 4 pillars Overview, Security Interception Center, Server Details panel, conversational `/pincullis` card, 11 explained Settings categories with Save/Cancel/Reset), hardened Electron `45.8.2` shell (`desktop/electron/ipc-dispatcher.mjs` deterministic lifecycle controller with 1 MiB / 1000-key bounds, `assertTrustedIpcSender`, default-deny permissions, exact `trustedIndexUrl` navigation/redirect/webview guards, single-instance lock, `before-quit` AppKit-safe exit, recovery screen), and standalone **Skill Edition** package (`skill/pincullis/` with `isMcpServer: false`). Pincullis is strictly a **security gateway, NOT an MCP server**. Both Desktop and `/pincullis` share the exact same `PincullisDesktopBackend` and delegate all enforcement, locking, backup, rollback, and reporting directly to P1–P11. See [DESKTOP_SECURITY_AUDIT.md](DESKTOP_SECURITY_AUDIT.md), [SKILL_INSTALLATION.md](SKILL_INSTALLATION.md), [TOOL_INTEGRITY.md](TOOL_INTEGRITY.md), [LIMITATION_REGISTER.md](LIMITATION_REGISTER.md), and [P12_COMPLETION_REPORT.md](P12_COMPLETION_REPORT.md).
