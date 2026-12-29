# Cryptographic Tool-Definition Pinning & MCP Security Inspection

Pincullis enforces deterministic SHA-256 tool-definition integrity alongside metadata-based MCP security inspection (`src/p12/tool-integrity.ts` and `src/p12/security-inspector.ts`).

## What Is Pinned

Each approved MCP tool pin in `<stateDir>/tool-pins.json` (`0600`, atomic `O_NOFOLLOW` write) binds:

- Canonicalized tool fields (`name`, `description`, `inputSchema`, `annotations`) hashed via **SHA-256** (reusing `src/pin.ts`).
- `serverIdentityHash` over `{ serverId, serverName, transport, command, args, endpoint }`.
- `policyVersion`, `approvedAt`, `approvedBy`, and bounded `previousHashes` history.
- A store-wide `integrityHash` over all pins. If `tool-pins.json` is tampered with or invalid, Pincullis **fails closed** and blocks execution.

## Classification States

| State | Meaning | Execution |
|---|---|---|
| `APPROVED` | Tool definition hash and server identity match the approved pin | Allowed (subject to policy & gate) |
| `NEW` | Tool has no approved pin yet | Blocked until explicitly approved |
| `MODIFIED` | Description, `required`, parameter types, constraints, annotations, transport, endpoint, or server identity changed | Blocked until explicitly reapproved after diff review |
| `REMOVED` | Previously approved tool is no longer present | Informational (cleanup stale pin) |
| `REQUIRES_REAPPROVAL` | Pin store failed integrity verification or pin needs reapproval | Blocked fail-closed |

## MCP Security Inspection Findings

`inspectMcpServerSecurity()` emits deterministic findings across:

- **Bypass**: Server not routed behind Pincullis.
- **Transport & Network**: Unknown transports, plaintext remote `http://` endpoints.
- **Supply Chain**: Unpinned `npx`/`bunx`/`uvx` packages, shell wrappers, or container images without `@sha256` digest.
- **Filesystem & Credentials**: Overly broad roots (`/`, `~`, `C:\`), sensitive path arguments (`.ssh`, `.env`, keychains), sensitive env key names.
- **Tool Capabilities**: Shell/exec tools, destructive/raw DB tools, Git/GitHub write/admin operations.
- **Prompt-Injection Heuristics**: Hidden Unicode/BiDi control characters and suspicious instruction-like phrasing.
- **Integrity Violations**: Tampered pin store, modified tools, new unpinned tools.

## Honest Limitations

- A matching SHA-256 hash proves **immutability since approval**, not that a tool is inherently safe.
- Heuristic description scanning identifies **potential risks**, not proof of exploitation, and cannot guarantee universal prompt-injection prevention.
- Direct upstream bypass remains possible if an AI client launches the upstream MCP server directly outside Pincullis.
