# Pincullis Skill Edition Installation (`/pincullis`)

The **Pincullis Skill Edition** provides a conversational `/pincullis` interface for supported AI agents and IDEs.
It is **independently installable** and uses the **same Pincullis security engine and gateway** as Pincullis Desktop and the CLI — it is never an alternative authorization engine.

## Downloads

| Format | Download | Integrity |
|---|---|---|
| `.tar.gz` Archive | [pincullis-skill-0.1.0.tar.gz](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/pincullis-skill-0.1.0.tar.gz) | Listed in `SHA256SUMS.txt` |
| `.zip` Archive | [pincullis-skill-0.1.0.zip](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/pincullis-skill-0.1.0.zip) | Listed in `SHA256SUMS.txt` |

## Supported Host Directories

| Host IDE / Agent | Install Path (relative to `$HOME`) |
|---|---|
| Google Antigravity | `.gemini/config/skills/pincullis/` |
| Cursor | `.cursor/skills/pincullis/` |
| Claude Desktop / Claude Code | `.claude/skills/pincullis/` |
| Visual Studio Code | `.vscode/skills/pincullis/` |

## Three Ways to Install

### 1. From Pincullis Desktop (Recommended — Zero Terminal)

Open **Pincullis Desktop → Skills & Agent Commands**, check compatibility, and click **Install /pincullis for All IDEs** (or install per host). Existing skill directories are backed up before replacement, and unrelated skills are never touched.

### 2. Standalone Skill Archive

```sh
tar -xzf pincullis-skill-0.1.0.tar.gz
node pincullis/scripts/install-skill.mjs --host all
```

Check status or uninstall:

```sh
node pincullis/scripts/install-skill.mjs --status --json
node pincullis/scripts/install-skill.mjs --host antigravity --uninstall
```

### 3. Via Pincullis CLI

```sh
pincullis skill status --json
pincullis skill install --host all --confirm
pincullis skill run "status" --json
pincullis skill remove --host all --confirm
```

## Security Model & Limitations

- **Shared gateway only (`shared-gateway-only`, `isMcpServer: false`)**: Pincullis is a security gateway, never an MCP server. The skill never authorizes tool execution independently.
- **Explicit confirmation**: Mutating actions (`protect`, `activate`, `approve`, policy writes, `shutdown`) are refused without explicit confirmation and guided through typed RPC/CLI diff confirmation.
- **Version compatibility**: `checkVersionCompatibility()` compares engine, desktop, and skill semver versions before mutating workflows.
- **No secrets**: Never prints or stores raw API keys, tokens, or `.env` values.
- **Host dependency**: Automatic `/pincullis` discovery depends on the target IDE honoring its local `SKILL.md` directory.
