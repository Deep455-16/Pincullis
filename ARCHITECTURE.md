# Architecture

| File | Job |
|---|---|
| `src/pin.ts` | Canonical JSON, hashes, launch pinning rules |
| `src/manifest.ts` | Manifest schema (strict: unknown keys are errors) |
| `src/upstream.ts` | Spawns servers without a shell and with an exact environment (preserves `node`/command dir in `PATH` when `PATH` is allowed) |
| `src/lock.ts` | `lock`, `verify`, name and definition checks |
| `src/policy.ts` | Glob, path, URL, argument, and unconditional protected-file/folder decisions |
| `src/proxy.ts` | The gate and audit log |
| `src/scan.ts` | Passive MCP config discovery, static checks, and optional confirmed live verify |
| `src/protect.ts` | Safe, reversible `protect` / `unprotect` lifecycle with integrity-verified owner-only backups |
| `src/redteam.ts` | Policy-only manifest red-team evaluator and 6-category isolated adversarial suite |
| `src/redteam-server.ts` | Controlled malicious stdio MCP server for isolated red-team protocol/filesystem tests |
| `src/report.ts` | Consolidated security posture reporting (`json`, `markdown`, `html`), audit analysis, and evidence integrity hashing |
| `src/attack/` | Misbehaving fixture server, sandbox, suite |

## One call

1. Fetch the server's tool list again.
2. Compare the named tool with its pin.
3. Apply the manifest to every argument.
4. Write the audit line. If that fails, the call is not forwarded.
5. Forward the call with paths and URLs replaced by the checked form.

## Decisions

- Own stdio transport to the server: the SDK's adds default environment variables.
- Startup refuses on any mismatch; mid-session, only the affected tool is blocked.
- Refetching per call costs a round trip and leaves no cached trust.
- Results are passed through unchanged.
