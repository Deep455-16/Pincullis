---
name: pincullis
description: Manage, inspect, verify, and secure MCP servers and AI agent integrations through the shared Pincullis security gateway using natural language commands (/pincullis).
---

# Pincullis Skill (`/pincullis`)

This skill is a **conversational interface** to the shared Pincullis security engine and gateway.
It is **never** an alternative authorization engine: the Pincullis gateway enforces all security policies, fail-closed defaults, tool-definition SHA-256 pinning, and audit logging.

## Supported Natural-Language Intents

When the user invokes `/pincullis <request>`, execute the matching backend command via `pincullis skill run "<request>" --json` (or the authenticated Desktop backend RPC `runSkillCommand`) — never fabricate status, metrics, or protection claims:

| Intent | Examples | Action |
|---|---|---|
| Status / overview | `/pincullis status`, `/pincullis overview` | Reports live gateway health, protection gate state, server counts, and audit health. |
| Discover IDEs | `/pincullis discover ides`, `/pincullis list agents` | Discovers installed IDEs/agents and MCP config files without modifying them. |
| List servers | `/pincullis servers`, `/pincullis list mcp` | Lists discovered/registered MCP servers with transport and protection status. |
| Inspect server | `/pincullis inspect <server>` | Runs `inspectMcpServerSecurity` + SHA-256 tool-definition comparison. |
| Verify protection | `/pincullis verify` | Runs live verification checks on configured integrations. |
| Check drift | `/pincullis drift`, `/pincullis check changes` | Checks external config edits and modified tool definitions. |
| List approvals | `/pincullis approvals` | Lists pending approval requests (read-only; secrets redacted). |
| Security events | `/pincullis events` | Shows recent sanitized security events and blocked calls. |
| Diagnostics | `/pincullis diagnostics`, `/pincullis health` | Runs subsystem diagnostics across backend, gateway, audit, and transports. |
| Tool pins | `/pincullis pins` | Lists SHA-256 tool-definition pins and tamper-check status. |
| Connect / Protect | `/pincullis protect <server>` | **Requires explicit user confirmation.** Previews plan, backs up config, applies via existing adapter, verifies before marking `PROTECTED`. |

## Security Rules (Non-Negotiable)

1. **No independent authorization**: Never bypass `pincullis` gateway enforcement or tell an agent to call an upstream MCP server directly.
2. **Fail closed**: If the backend or gateway is unreachable, report `BACKEND_NOT_READY` / `UNKNOWN` — never report `PROTECTED`.
3. **Explicit confirmation**: Policy writes, protection activation, config sync, tool reapproval, and emergency shutdown always require explicit user confirmation (`--confirm`).
4. **No secrets**: Never read, print, or store raw API keys, tokens, passwords, or `.env` values.
5. **Honest limitations**: Clearly distinguish `IMPLEMENTED`, `VERIFIED`, `PARTIAL`, and `UNSUPPORTED` (for example, direct upstream bypass risk and prompt-injection heuristics are not universal guarantees).
6. **Version compatibility**: Verify compatibility between Pincullis Skill and Pincullis Engine/Desktop before running mutating commands.

## CLI Fallback

If the host IDE supports terminal commands:

```bash
pincullis skill status --json
pincullis skill run "status" --json
pincullis skill run "inspect filesystem" --json
pincullis skill run "diagnostics" --json
```
