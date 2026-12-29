# Centralized MCP Management & IDE Synchronization

`CentralMcpRegistry` (`src/p12/registry.ts`) maintains a single owner-only registry at `<stateDir>/registry.json` (`0600` permissions, atomic `O_NOFOLLOW` writes).

## Capabilities

- Register an MCP server once (env variable **names** only — never raw secrets).
- Assign that server independently to Antigravity, Cursor, Claude Desktop, VS Code, or Custom clients.
- Format-aware sync: `mcpServers` (Antigravity/Cursor/Claude Desktop), `servers` (VS Code `mcp.json`), `mcp.servers` (VS Code `settings.json`), or custom `rootKey`.
- Delegates stdio protection/backup/rollback directly to `src/protect.ts`.
- Safe unassignment backs up and removes **only** the targeted server entry, preserving all unrelated servers and settings.

## External Edit & Conflict Detection

Each sync records the applied config SHA-256 fingerprint. When an IDE config file changes externally, Pincullis marks the integration as `conflict` and refuses to overwrite it silently. Resolve explicitly in **IDEs & Agents** with:

- **Keep External**: updates the tracked fingerprint and keeps your external edits.
- **Restore Backup**: restores the pre-sync backup safely.
- **Apply Pincullis**: explicitly overwrites with the registry definition (after saving a new backup).
