# MCP Configuration & Transport Compatibility Guide

## Supported Server Categories

Pincullis Desktop categorizes discovered and added servers across 9 categories for visual policy guidance without assuming fixed tool schemas:

1. `filesystem`
2. `browser`
3. `database`
4. `github`
5. `git`
6. `cloud`
7. `terminal`
8. `api-http`
9. `custom`

## Adding or Importing Servers

- **Add MCP Server**: Open **MCP Servers** → **Add MCP Server**. For `stdio` servers, Pincullis validates executable resolution, rejects shell wrapper/command-injection syntax, checks pinning, and optionally probes live tool definitions.
- **Import Config**: Open **MCP Servers** → **Import Config** to preview and import JSON client configs (`mcpServers`/`servers`) or YAML Pincullis v1 manifests. Inline credentials and URL tokens are redacted; only environment variable **names** are displayed.

## Transport Compatibility

| Transport | Status | Notes |
|---|---|---|
| `stdio` | **SUPPORTED** | Full P1–P11 gateway enforcement via `pincullis run`. |
| `streamable-http` | **UNSUPPORTED / UNPROTECTED** | Remote HTTP MCP gateway adapter is not yet implemented. Validates HTTPS/no-embedded-creds only. |
| `sse` | **UNSUPPORTED / UNPROTECTED** | Legacy SSE MCP gateway adapter is not yet implemented. |

**Important:** P9 coordinator HTTP is strictly for gateway-to-gateway coordination and is **not** remote MCP transport protection. Unsupported transports are never silently downgraded to protected status.
