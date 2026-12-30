<h1 align="center">
  <img src="logo.svg" width="72" alt="" align="center">
  <b>Pincullis Architecture</b>
</h1>

<h3 align="center">One gateway. Every tool call checked. Fail closed.</h3>

<p align="center">
  <img src="https://img.shields.io/badge/gateway-fail--closed-4FE3C1" alt="gateway fail  closed">
  <img src="https://img.shields.io/badge/decisions-deterministic-0E1729" alt="decisions deterministic">
  <img src="https://img.shields.io/badge/LLM_calls-none-FFB84D" alt="LLM calls none">
  <img src="https://img.shields.io/badge/MCP_server-no-555" alt="MCP server no">
</p>

<p align="center">
  <a href="#-system-view">System view</a> ·
  <a href="#-life-of-one-tool-call">Tool call</a> ·
  <a href="#-layers">Layers</a> ·
  <a href="#-desktop-and-skill-p12">Desktop and Skill</a> ·
  <a href="#-source-map">Source map</a> ·
  <a href="../SECURITY.md">Security</a> ·
  <a href="../README.md">README</a>
</p>

---

> [!IMPORTANT]
> Pincullis is a **security gateway, not an MCP server**. It sits between an AI agent and its MCP servers, and blocks what it cannot verify.

| 📌 Pin | 🔍 Verify | 🚧 Gate | 🧾 Prove |
|:---:|:---:|:---:|:---:|
| Hash tool definitions and launches | Recheck them on each call | Deny by default | Cite the rule and log it |

## 🗺️ System view

```mermaid
flowchart LR
  A["🤖 AI agent / IDE"]:::agent
  subgraph GW["🛡️ Pincullis (trusted)"]
    P["Gateway<br/>stdio · HTTP · SSE"]:::trusted
    E["Integrity · pins<br/>policy · detection"]:::trusted
    L[("Lock · manifest<br/>audit")]:::trusted
  end
  S["⚠️ MCP server<br/>(untrusted)"]:::danger
  A <--> P
  P <--> E
  E <--> L
  P <-->|"env_allow, sandbox where available"| S
  classDef trusted fill:#0E1729,stroke:#4FE3C1,stroke-width:2px,color:#FFFFFF
  classDef agent fill:#FFB84D,stroke:#B87514,color:#0E1729
  classDef danger fill:#FDE2E1,stroke:#C0392B,color:#5B1410
```

## 🔐 Trust boundaries

| Trusted | Untrusted |
|---|---|
| You, the manifest, the lock file, the local machine | MCP server definitions and responses, agent tool arguments |

The Skill and the Desktop UI are management interfaces. Neither authorizes a call; the gateway does.

## ⚡ Life of one tool call

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant G as Gateway
  participant S as MCP server
  A->>G: tools/call
  G->>G: verify executable, tool pin, arguments, policy
  alt any check fails
    G-->>A: BLOCKED with rule
  else all pass
    G->>G: pin descriptors (T1), write audit line
    G->>S: sanitized call
    S-->>G: response
    G->>G: recheck descriptors (T4)
    G-->>A: response, or BLOCKED
  end
```

1. Re-verify pinned executable integrity on disk (lock v2).
2. Fetch the server's tool list again and compare the named tool with its pin.
3. Validate and deeply reconstruct every argument (rejecting withheld env secrets, structured credentials, control/BiDi/surrogate chars, serialization gadgets, hardlinks, and protected inode aliases).
4. Pin ancestor directory descriptors and target inode metadata (`T1`) for every checked `path_args`.
5. Append the audit line via `O_NOFOLLOW`. If that fails, the call is not forwarded.
6. Forward the sanitized call into the upstream process (running inside the OS kernel sandbox when available/required).
7. Re-verify pinned ancestor descriptors and target state (`T4`) before returning any response to the agent.

### Design decisions

- Own stdio transport to the server: the SDK's adds default environment variables and cannot wrap OS sandboxing or pre/post-spawn integrity verification.
- Lockfile v2 pins top-level executable, shebang interpreter, and script entrypoints/preloads via SHA-256 (`version: 1` remains readable for backward compatibility and is flagged by `scan`).
- Platform sandboxing is probed honestly at runtime. `sandbox.mode: "required"` fails closed (`sandbox.unavailable`) whenever kernel isolation cannot be established.
- Startup refuses on any mismatch; mid-session, only the affected tool call is blocked.
- Refetching per call costs a round trip and leaves no cached trust.
- Results are replaced with `BLOCKED` if post-call `T4` pinned-descriptor verification detects a TOCTOU swap.

## 🧱 Layers

| Phase | Adds |
|---|---|
| P1–P6 | Pinning, deny-by-default policy, audit, scan, protect, red team, hardening |
| P7 | Runtime threat detection |
| P8 | Identity-aware authorization |
| P9 | Distributed, multi-gateway security |
| P10 | Security operations and observability |
| P11 | Cross-phase validation and hardening |
| P12 | Desktop app, Skill Edition and management backend |

P7 to P10 are additive: each can add denials or evidence, never remove a check.

### P7 runtime threat detection

`proxy.ts` runs the engine around the existing P6 pipeline and can only add denials:

1. **Gate** (history only): a terminated session, or a decayed session risk score ≥ `block_score`, refuses the call (`detect.session-risk`).
2. **Process scan**: descendants of the upstream pid are compared with `detection.process.allowed`/`suspicious` (new children only).
3. The unchanged P6 pipeline runs (integrity, pin, policy, descriptor pinning, audit, forward, T4).
4. **Record**: the outcome (allow or the P6 block rule) feeds the rules `rate.burst`, `denied.repeat`, `arg.mutation`, `protected.access`, `sequence.*`. Argument values are never stored, only key names, types, lengths, and a per-session salted MAC kept in memory.
5. **Enforce** by severity: low/medium → log, high → block the call, critical → block and terminate the session. `monitor` mode never enforces and records the `wouldAction`.
6. Detections are appended to `pincullis.detections.jsonl` (hash chain, `O_NOFOLLOW` append). A write failure, engine fault or a tampered log at startup denies the call / refuses to start.

Details, rule table and platform matrix: [README](../README.md).

### P9 distributed MCP security

When `manifest.p9` is configured (`mode !== "off"`), `proxy.ts` layers `P9GatewayRuntime` around P8 and the P1–P7 pipeline (additive deny-only + atomic distributed replay; zero silent fallback to P8 process-local state on backend outage). P8 audit logs are automatically scoped to `pincullis.p8.<gateway_id>.audit.jsonl` so distinct gateways can share a deployment directory while duplicate instances claiming the same `gateway_id` remain blocked. See [P9_ARCHITECTURE.md](P9_ARCHITECTURE.md).

### P10 security operations & observability

When `manifest.p10` is configured (`mode: "active"`), `proxy.ts` starts `P10OperationsRuntime` to record sanitized, HMAC-chained security events, detect incidents with deduplicated alerts, and optionally serve secret-free `/healthz`/`/readyz` probes (requiring Bearer auth on non-loopback binds). Observability is strictly separated from authorization and never weakens P1–P9 enforcement. See [P10_ARCHITECTURE.md](P10_ARCHITECTURE.md).

### P11 validation & hardening

P11 adds cross-phase adversarial validation (`test/p11-validation.test.ts`), normalizes `denyPaths` in `src/p9/policy.ts`, serializes concurrent P9 gateway audit appends with `withP9FileLock`, parses persisted P9 state/watermarks with `safeJsonParse`, and isolates P10 observability faults on denial paths in `src/proxy.ts`. CI runs a unified 9-job matrix across Ubuntu, macOS, and Windows on Node 20, 22, and 24. See [P11_RELEASE_READINESS.md](P11_RELEASE_READINESS.md).

## 🖥️ Desktop and Skill (P12)

```mermaid
flowchart TB
  UI["🖥️ Desktop UI (15 sections)"]:::agent -->|validated IPC| B["PincullisDesktopBackend"]:::trusted
  SK["💬 /pincullis skill"]:::agent --> B
  CLI["⌨️ pincullis CLI"]:::agent --> B
  B --> EN["🛡️ P1–P11 engine and gateway"]:::trusted
  classDef trusted fill:#0E1729,stroke:#4FE3C1,stroke-width:2px,color:#FFFFFF
  classDef agent fill:#FFB84D,stroke:#B87514,color:#0E1729
  classDef danger fill:#FDE2E1,stroke:#C0392B,color:#5B1410
```

Both Desktop and `/pincullis` use the same `PincullisDesktopBackend` and delegate enforcement, locking, backup, rollback and reporting to P1–P11.

| Area | Components in `src/p12/` and `desktop/` |
|---|---|
| Discovery and sync | IDE adapter registry; `CentralMcpRegistry` with non-destructive `reconcileDiscovered()`, SHA-256 drift fingerprints and conflict resolution |
| Remote transports | `StreamableHttpMcpGateway`, `LegacySseMcpGateway` with Origin and session-cap guards |
| Decisions | 7-state fail-closed `protection-gate.ts` (12 global criteria), 4-state live verifier, emergency lockdown |
| Integrity and approvals | `ToolIntegrityStore` (tamper-checked `tool-pins.json`, field-level diffs); `ApprovalBroker` bound to tool definition hash and expiry |
| Inspection | MCP risk inspector, response inspector (redaction and blocking), semantic SQL, terminal, Git and HTTP analyzers |
| Operations | Gateway supervisor, 15-subsystem diagnostics, opt-in SIEM export, signed update verifier, coordinator failover fencing, KMS contract |
| Desktop shell | Hardened Electron `45.8.2`: bounded IPC, trusted sender checks, default-deny permissions, navigation guards, single instance, strict CSP |
| Skill | `skill/pincullis/` with `isMcpServer: false`; `PincullisSkillManager` and `executeSkillIntent` |

See [Desktop security audit](DESKTOP_SECURITY_AUDIT.md), [Skill installation](SKILL_INSTALLATION.md), [Tool integrity](TOOL_INTEGRITY.md), [Limitation register](LIMITATION_REGISTER.md) and the [P12 report](P12_COMPLETION_REPORT.md).

## 🗂️ State and files

| File | Purpose |
|---|---|
| `pincullis.yaml` | Policy manifest |
| `pincullis.lock.json` | CLI tool and executable pins |
| `tool-pins.json` | Desktop tool-definition pin store |
| `pincullis.audit.jsonl` | Call decisions |
| `pincullis.detections.jsonl` | P7 detections (unkeyed hash chain) |
| `.pincullis-backups/` | Owner-only backups made by `protect` |

## 🧭 Source map

<details>
<summary><b>Module by module (<code>src/</code>)</b></summary>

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

</details>
