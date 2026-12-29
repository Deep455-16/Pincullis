# IDE & Agent Integration Guide

Pincullis Desktop uses an extensible `AgentAdapterRegistry` (`src/p12/adapters.ts`) so it is never tied to a single IDE or AI agent.

## Built-in Adapters

| Adapter ID | Client | Config Locations Checked | Format |
|---|---|---|---|
| `antigravity` | Google Antigravity | `~/.gemini/config/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`, Windows `%APPDATA%\Antigravity\mcp_config.json` | JSON (`mcpServers`) |
| `cursor` | Cursor | `~/.cursor/mcp.json`, `<cwd>/.cursor/mcp.json` | JSON (`mcpServers`) |
| `claude-desktop` | Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json`, `%APPDATA%\Claude\claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json` | JSON (`mcpServers`) |
| `vscode` | Visual Studio Code | `<cwd>/.vscode/mcp.json`, `<cwd>/.vscode/settings.json`, User `mcp.json`/`settings.json` on macOS/Linux/Windows | JSON (`servers` / `mcp.servers`) |
| `custom` | Custom MCP Client | User-specified JSON config path | JSON (`mcpServers` / `servers` / custom rootKey) |

## Protection Activation & Rollback

All built-in and custom adapters delegate migration preview, activation, and rollback directly to `src/protect.ts`:

- Every activation creates an owner-only, SHA-256 integrity-verified backup in `<config-dir>/.pincullis-backups/`.
- Activating requires explicit user confirmation after viewing the redacted diff.
- Rollback detects concurrent edits made outside Pincullis and refuses to overwrite them.
- Clients must be restarted or reloaded after configuration changes.

## Registering a Custom IDE

Open **AI Environments** → **Add Custom IDE**, enter a lowercase client ID, display name, absolute configuration path, and JSON format (`json-mcpServers`, `json-servers`, or `custom-json`).
