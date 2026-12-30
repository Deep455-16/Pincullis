<h1 align="center">
  <img src="docs/logo.svg" width="72" alt="" align="center">
  <b>Security Policy</b>
</h1>

<h3 align="center">Found a way past the gate? Tell us privately.</h3>

<p align="center">
  <img src="https://img.shields.io/badge/report-privately-C0392B" alt="report privately">
  <img src="https://img.shields.io/badge/supported-0.1.0_|_main-4FE3C1" alt="supported 0.1.0 | main">
  <img src="https://img.shields.io/badge/audit-hash--chained-0E1729" alt="audit hash  chained">
</p>

<p align="center">
  <a href="#-reporting-a-vulnerability">Report</a> ·
  <a href="#-scope">Scope</a> ·
  <a href="#-security-model">Model</a> ·
  <a href="#-using-pincullis-safely">Safe use</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="README.md">README</a>
</p>

---

> [!CAUTION]
> **Do not open a public issue for a vulnerability.** Use [private vulnerability reporting](https://github.com/Deep455-16/Pincullis/security/advisories/new).

```mermaid
flowchart LR
  A["🔎 You find it"]:::agent --> B["📨 Report privately"]:::trusted --> C["🧪 Reproduce"]:::trusted --> D["🔧 Fix"]:::trusted --> E["📢 Publish details"]:::agent
  classDef trusted fill:#0E1729,stroke:#4FE3C1,stroke-width:2px,color:#FFFFFF
  classDef agent fill:#FFB84D,stroke:#B87514,color:#0E1729
  classDef danger fill:#FDE2E1,stroke:#C0392B,color:#5B1410
```

## 📦 Supported versions

| Version | Supported |
|---|---|
| `0.1.0` (pre-release) and `main` | ✅ Yes |
| Older | ❌ No |

## 📨 Reporting a vulnerability

[**→ Open a private report**](https://github.com/Deep455-16/Pincullis/security/advisories/new)

| Include | Details |
|---|---|
| 🏷️ Version | Release or commit hash |
| 💻 Environment | Operating system and Node version |
| 📄 Manifest | With secrets removed |
| 🔁 Steps | How to reproduce it |
| 🚨 Impact | What was allowed that should have been blocked |

> [!WARNING]
> Never send real credentials.

This is a small project: reports are handled on a best-effort basis, with no guaranteed response time. Please allow time for a fix before publishing details.

## 🎯 Scope

**✅ In scope**

- Bypassing a policy, tool pin, approval or protected-file rule through the gateway
- Path, symlink, argument or host checks that can be evaded
- Secrets leaking into logs, reports or evidence
- A state reported as `PROTECTED` when it is not
- Flaws in the Desktop IPC, loopback server, updater or Skill installer

<details>
<summary><b>⚠️ Known limitations</b> (report them if the impact is worse than described)</summary>

- An agent that can start the upstream server directly bypasses the gateway
- Windows has no OS sandbox or `O_NOFOLLOW` descriptor pinning
- Prompt injection inside data is not prevented, and a poisoned description can be pinned as approved
- Unstructured confidential text in allowed arguments cannot always be detected
- Transitive dependencies are not hashed
- A server that follows redirects can reach unchecked hosts
- The lock file is not signed; the P7 evidence chain is unkeyed
- A compromised local user account is outside the threat model


</details>

The full list is in the [limitation register](docs/LIMITATION_REGISTER.md).

## 🛡️ Security model

| Principle | What it means |
|---|---|
| 🚧 **Deny by default** | Paths, hosts, arguments and environment variables need permission |
| 🔒 **Fail closed** | Unverifiable integrity, audit or backend state is not trusted |
| 📌 **Pinned** | Tool definitions and launch commands need reapproval on change |
| 🧮 **Local and deterministic** | No LLM calls in decisions |

### Five distinct layers of tool safety (`LIM-16`)

Pincullis explicitly separates five controls — **a matching SHA-256 hash never proves a tool is safe**:

1. **Integrity verification** (`src/pin.ts`, `src/p12/tool-integrity.ts`): Canonical SHA-256 pins bind `{ name, description, inputSchema, annotations }` plus server identity/transport/endpoint. Any change quarantines the tool and invalidates pending approvals.
2. **Policy authorization** (`src/policy.ts`): Deterministic default-deny evaluation over paths, hosts, arguments, SQL/terminal/Git semantics, and environment allowlists. Deny overrides allow.
3. **Behavioral risk detection** (`src/p12/tool-integrity.ts`, `src/p12/security-inspector.ts`, `src/p12/response-inspector.ts`): Diff risk analysis (`schema-expansion`, `additional-properties-widened`, `required-field-removed`, `parameter-type-changed`, `annotation-weakened`, `tool-replacement`), least-privilege recommendations, prompt-injection & exfiltration heuristics across descriptions, tool inputs (`inspectSuspiciousToolInput`), and upstream responses (`redact` / `block`).
4. **Human approval** (`src/p12/approvals.ts`): Single-use, request-hash-bound, tool-hash-bound interactive approvals with timeout default-DENY and tamper-evident audit trails (`tool-integrity.audit.jsonl`, `approvals.audit.jsonl`).
5. **Residual semantic & prompt-injection risk**: Static and heuristic inspection cannot guarantee universal prompt-injection immunity or understand arbitrary upstream code behavior. Explicit human review and least-privilege policies remain mandatory.

See [architecture](docs/ARCHITECTURE.md), [tool integrity](docs/TOOL_INTEGRITY.md), and [release security](docs/RELEASE_SECURITY.md).

## ✅ Using Pincullis safely

- [ ] Route every MCP server through Pincullis and remove direct entries
- [ ] Pin exact package versions, and keep the manifest and lock outside allowed paths
- [ ] Review manifest and lock changes in code review
- [ ] Verify download checksums against `SHA256SUMS.txt`; `v0.1.0` installers are unsigned
- [ ] Treat `UNKNOWN` and `PARTIALLY_PROTECTED` as not protected
