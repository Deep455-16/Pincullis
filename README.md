<h1 align="center">
  <img src="docs/logo.svg" width="72" alt="" align="center">
  <b>Pincullis</b>
</h1>

<h3 align="center">A fail-closed gate between AI agents and MCP servers.</h3>

<p align="center">
  <a href="https://github.com/Deep455-16/Pincullis/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0_pre--release-4FE3C1" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-555" alt="license"></a>
  <img src="https://img.shields.io/badge/node-20%2B-339933" alt="node">
  <img src="https://img.shields.io/badge/LLM_calls-none-FFB84D" alt="LLM calls">
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#using-pincullis-desktop">Desktop guide</a> ·
  <a href="#using-the-pincullis-skill">Skill guide</a> ·
  <a href="#protect-your-own-server">Protect a server</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#threat-model-and-results">Results</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#documentation">Docs</a>
</p>

---

Pincullis pins every tool definition, blocks any that changed since approval, and enforces deny-by-default rules on paths, hosts, arguments and environment variables. Every block cites its rule. Deterministic, local, no LLM calls.

## The problem

Approval does not last: a tool can change after you approve it (a rug pull). Tools can reach more than they need: SSH keys, `.env` files, any host. A scanner that only reports does not stop the call.

| Pincullis | What it means |
|---|---|
| **Pin** | Every tool definition is hashed at approval |
| **Verify** | A changed definition is blocked until you approve it again |
| **Gate** | Paths, hosts, arguments and environment variables are denied by default |
| **Prove** | Every block cites its rule and is written to an audit log |

## Installation

### Try it in about 60 seconds (Node 20+)

```sh
git clone https://github.com/Deep455-16/Pincullis.git
cd Pincullis
npm ci && npm run build
node dist/cli.js demo      # scripted story and results table, no setup
node dist/cli.js desktop   # authenticated loopback-only Pincullis Desktop UI
node dist/cli.js skill status --json
```

### Desktop app and `/pincullis` skill

Choose the edition that fits your workflow. **All editions share one authoritative Pincullis security engine and fail-closed gateway.**

#### 1. Desktop Edition (Zero-Terminal Standalone Installers)

Download, install, open, and use — **no manual Node.js, npm, Electron, Git, Python, or terminal setup required.** The packaged desktop app includes the **Complete Edition** experience (15-section Enterprise Control Center + bundled production engine + embedded `/pincullis` skill package). **Pincullis is a security gateway, never an MCP server.**

| Platform | Architecture | Format | Download | Status |
|---|---|---|---|---|
| **macOS** | Apple Silicon (`arm64`) | `.dmg` Installer | [Pincullis-Desktop-0.1.0-arm64.dmg](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-arm64.dmg) | Build & install/smoke/uninstall tested (unsigned) |
| **macOS** | Apple Silicon (`arm64`) | `.zip` Archive | [Pincullis-Desktop-0.1.0-arm64-mac.zip](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-arm64-mac.zip) | Built & SHA-256 verified (unsigned) |
| **macOS** | Intel (`x64`) | `.dmg` Installer | [Pincullis-Desktop-0.1.0-x64.dmg](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-x64.dmg) | Built & SHA-256 verified (unsigned) |
| **macOS** | Intel (`x64`) | `.zip` Archive | [Pincullis-Desktop-0.1.0-x64-mac.zip](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-x64-mac.zip) | Built & SHA-256 verified (unsigned) |
| **Windows** | `x64` | NSIS Setup `.exe` | [Pincullis-Desktop-Setup-0.1.0-x64.exe](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-Setup-0.1.0-x64.exe) | Build & silent install/shortcut/smoke/uninstall tested (unsigned) |
| **Windows** | `x64` | Portable `.exe` | [Pincullis-Desktop-0.1.0-x64-portable.exe](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-x64-portable.exe) | Build & restricted-PATH smoke tested (unsigned) |
| **Linux** | `x64` | `.deb` Package | [pincullis-desktop_0.1.0_amd64.deb](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/pincullis-desktop_0.1.0_amd64.deb) | Build & apt install/`xvfb-run` smoke/uninstall tested (unsigned) |
| **Linux** | `x64` | `.AppImage` | [Pincullis-Desktop-0.1.0-x86_64.AppImage](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/Pincullis-Desktop-0.1.0-x86_64.AppImage) | Built & SHA-256 verified (unsigned) |

#### 2. Skill Edition (`/pincullis` Conversational Interface)

Independently installable skill package for Google Antigravity, Cursor, Claude Desktop/Code, and VS Code. Requires Pincullis CLI/Engine or Desktop backend for live enforcement. See [docs/SKILL_INSTALLATION.md](docs/SKILL_INSTALLATION.md).

| Edition | Format | Download | Status |
|---|---|---|---|
| **Skill Edition** | `.tar.gz` Archive | [pincullis-skill-0.1.0.tar.gz](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/pincullis-skill-0.1.0.tar.gz) | Packaged & SHA-256 verified |
| **Skill Edition** | `.zip` Archive | [pincullis-skill-0.1.0.zip](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/pincullis-skill-0.1.0.zip) | Packaged & SHA-256 verified |

#### 3. Complete Edition (Desktop + Skill + Gateway)

Install the **Desktop Edition** installer above, open **Skills & Agent Commands**, and click **Install /pincullis for All IDEs** — one shared engine, desktop control center, and conversational `/pincullis` interface with automatic version-compatibility verification.

- **Release page:** [v0.1.0 Pre-Release](https://github.com/Deep455-16/Pincullis/releases/tag/v0.1.0)
- **Integrity checksums:** [SHA256SUMS.txt](https://github.com/Deep455-16/Pincullis/releases/download/v0.1.0/SHA256SUMS.txt)
- **Desktop security audit & vulnerability register:** [docs/DESKTOP_SECURITY_AUDIT.md](docs/DESKTOP_SECURITY_AUDIT.md) (Electron `45.8.2`, strict CSP without `'unsafe-inline'`, trusted IPC sender checks, canonical registry drift detection, full-fidelity SHA-256 tool pinning, and honest residual risks).

> **Signing notice:** `v0.1.0` pre-release installers are currently **unsigned and not notarized** because Developer ID / Authenticode signing secrets are not yet configured (`LIM-09`). Standard macOS Gatekeeper / Windows SmartScreen warnings apply until trusted signing credentials are added. See [docs/DESKTOP_INSTALLATION.md](docs/DESKTOP_INSTALLATION.md) for installation, uninstall, and signing details.

## Using Pincullis Desktop

The screenshots below show a v0.1.0 test setup on macOS. The counts and events are from that machine; yours will differ.

### First launch

1. Install and open the app (see [Installation](#installation)).
2. Follow the **Setup Wizard** (also available at the bottom of the sidebar).
3. Check for **Gateway Online** in the sidebar, then open **Diagnostics** and click **Run Checks**.

If initialization fails, open **Diagnostics** and use **Reinitialize Backend**.

### Overview

<p align="center">
  <img src="docs/screenshots/overview.png" width="900" alt="Overview dashboard">
  <br><em>Overview: connected IDEs, MCP servers, pending approvals and recent decisions.</em>
</p>

Read **Protected** and **Needs Attention** first. A connected IDE or a running gateway does not mean an integration is protected: here both servers are only partially protected.

### IDEs & Agents

<p align="center">
  <img src="docs/screenshots/ides-agents.png" width="900" alt="IDEs and agents discovery">
  <br><em>IDEs & Agents: what was detected, and whether it is protected.</em>
</p>

Adapters exist for Google Antigravity, Cursor, Claude Desktop, VS Code and custom JSON clients. **DETECTED** means the application was found, nothing more. Review the previewed change before applying it, then restart or reload the client and verify.

### Workspace

<p align="center">
  <img src="docs/screenshots/workspace.png" width="900" alt="Workspace view">
  <br><em>Workspace: servers per environment and the live allow/block stream with the rule that decided each call.</em>
</p>


### Protection Gates

<p align="center">
  <img src="docs/screenshots/protection-gates.png" width="900" alt="Protection gates">
  <br><em>Protection Gates: 12 global criteria and the state of each integration.</em>
</p>

The global criteria can all pass while an integration stays **PARTIALLY_PROTECTED**, because live verification has not completed. Click **Verify** (or **Verify All**) and read the result.

| State | Meaning |
|---|---|
| `PROTECTED` | Routed through Pincullis and verified |
| `PARTIALLY_PROTECTED` | Routed, but some check is incomplete |
| `UNPROTECTED` | Not enforced by Pincullis |
| `UNKNOWN` | Not enough evidence; treat as unprotected |

### Diagnostics

<p align="center">
  <img src="docs/screenshots/diagnostics.png" width="900" alt="Diagnostics">
  <br><em>Diagnostics: 15 subsystem checks with recovery actions.</em>
</p>

**DEGRADED** can come from a single warning. Here the update subsystem warns because no release public key is configured.

### The other sections

| Section | Use it to |
|---|---|
| **MCP Server Registry** | Add or import servers, inspect them, pin tools and protect them. Registering a server does not protect it |
| **Security Policies** | Choose a preset (`strict`, `balanced`, `development`, `read-only`, `custom`), edit YAML, validate, save with a snapshot and roll back. `strict` and `read-only` require the OS sandbox |
| **Gateway Operations** | Inspect stdio, Streamable HTTP and SSE gateways and bypass posture. HTTP and SSE are enforced only when routed through the proxy |
| **Approvals** | **Approve Once** or **Deny** a held call. No answer means deny (30 seconds by default). Approvals are bound to the request |
| **Security Interception Center** | Triage blocks, held approvals and modified tools. Use **Review Diff** before **Approve Update** |
| **Security Events** | Search recorded decisions and the rules behind them |
| **Audit & Evidence** | Verify hash chains and export an evidence bundle. It records what passed through Pincullis, not bypasses |
| **Threat Detection** | Review detections, violations, drift and bypass risks. Detection is rule-based and can miss things |

**Emergency Shutdown** denies pending approvals and blocks all integrations until you clear it and verify again.

### Settings

| Category | What it controls | Default |
|---|---|---|
| Appearance & Accessibility | Dark, light or system theme | `dark` |
| Startup & System Tray | Keep running in the tray on close | off |
| Updates & Signature Verification | Checks against signed release manifests | off |
| Security Defaults & Presets | Preset offered for new server policies | `strict` |
| Gateway & Transports | Summary of supported transports | stdio first |
| Tool-Definition SHA-256 Pinning | Detects new, modified and removed tools | always on |
| Interactive Approvals | Holds sensitive calls for a decision | deny on timeout |
| Privacy & Telemetry | Where data is stored and sent | local only |
| Audit & Evidence Retention | Name of the audit key variable | `PINCULLIS_P10_AUDIT_KEY` |
| Opt-In SIEM Integration | Forwarding events to your HTTPS endpoint | disabled |
| Advanced Mode & Diagnostics | Shows paths, hashes and counters | off |

Use **Save Preferences**, **Cancel** or **Reset Defaults**. A reset keeps policies, pins and audit logs.

## Using the `/pincullis` skill

The skill is a conversational front end to the same backend as the desktop app. It is **not** an MCP server and **not** a security boundary: only the gateway enforces, and a chat reply is not proof that anything is protected.

Install it from **Skills & Agent Commands** with **Install /pincullis for All IDEs**. Installing the skill alone does not install the desktop app.

<p align="center">
  <img src="docs/screenshots/skills.png" width="900" alt="Skills and agent commands">
  <br><em>Install status per IDE, and a command box that runs against the shared backend.</em>
</p>

<p align="center">
  <img src="docs/screenshots/skill-pins.png" width="900" alt="The skill running in Antigravity">
  <br><em>In Antigravity: an unknown command is rejected, and `pins` reports zero approved pins.</em>
</p>


| Command | What it does | What it does not prove |
|---|---|---|
| `/pincullis status` | Gate state, IDE and server counts, protection counts, audit health | That a listed server is protected |
| `/pincullis discover ides` | Finds IDEs and MCP config files, read-only | A working connection |
| `/pincullis servers` | Lists discovered and registered servers | Protection |
| `/pincullis inspect <server>` | Risk findings and tool comparison against pins | That a tool is safe |
| `/pincullis verify` | Static configuration check | A live upstream probe |
| `/pincullis reconcile` | Imports discovered servers and records configuration baselines in the central registry | Protection |
| `/pincullis threats` | Gate state, bypass posture, server findings, blocked calls and drift | That there are no other risks |
| `/pincullis drift` | External edits to configs that have a recorded baseline | Tool definitions are intact |
| `/pincullis pins` | Lists approved pins and checks the pin store | That any tool is pinned |
| `/pincullis approvals` | Lists approval requests | Approval of anything |
| `/pincullis events` | Recent security events | Complete coverage |
| `/pincullis diagnostics` | Subsystem health | Enforcement on a given server |

Changes such as `protect` or `approve` are refused without confirmation, and are then carried out in the desktop app or CLI.

**Read `drift` and `pins` carefully.** `drift` compares only integrations with a recorded baseline. The result `0 of 0` means nothing was compared, so run `/pincullis reconcile` first. `0 SHA-256 tool pin(s)` with a verified store means no tool has been approved in the desktop pin store yet. That store (`tool-pins.json`) is separate from the CLI lockfile (`pincullis.lock.json`).

A pin covers a tool's name, description, input schema and annotations. A match shows the definition is unchanged, not that it is safe. A changed tool needs explicit reapproval.

**Routine:** run `status`, `reconcile` (first time), `drift` and `pins`; investigate in Desktop; then verify in **Protection Gates**. Repeat after changing servers, IDE configs, tools or policies.

## Troubleshooting

| Problem | Safe next step |
|---|---|
| Gateway or backend not ready | **Diagnostics** → **Run Checks**, then **Reinitialize Backend** |
| IDE detected but not connected | Check its config path, then add the server and preview the change |
| Routed but not verified | Restart or reload the client, then **Verify** |
| MCP server unavailable | Check the command, pinned version and absolute paths |
| Configuration drift | **Check Sync Conflicts** and compare before overwriting |
| Tool pin mismatch or approval invalidated | Review the diff; reapprove only if you expected the change |
| Skill cannot reach the backend | Treat status as unknown and run `pincullis skill status --json` |
| Unsupported adapter or platform | Configure the proxy manually and read [limitations](#limitations) |

Do not bypass the gateway to work around a problem.

## Protect your own server

```sh
npm link
pincullis init            # edit pincullis.yaml: exact version, allowed paths and hosts
pincullis lock            # starts each server and pins its tools; read what it prints
pincullis verify          # exit 1 and a diff on any change
```

Then point your MCP client at the proxy. The command after `--` must match the manifest exactly:

```json
{ "command": "pincullis", "args": ["run", "-m", "/abs/path/pincullis.yaml", "--", "npx", "-y", "<package>@<version>", "./workspace"] }
```

### Manifest

```yaml
version: 1
default: deny
servers:
  files:
    command: node
    args: ["server.js"]
    env_allow: [PATH]        # the server gets these variables and no others
    tools:
      read_file:
        path_args: [path]    # arguments checked as paths
        url_args: []         # arguments checked as URLs
        args: [encoding]     # other permitted arguments (contents NOT checked)
        allow: { paths: ["./workspace/**"], hosts: [] }
        deny: { paths: ["**/.ssh/**", "**/.env"], hosts: [] }
```

Relative paths resolve against the manifest's folder, which is also the server's working directory.

<details>
<summary><b>Real-world setup: official filesystem server + Antigravity (macOS)</b></summary>

macOS GUI apps (like Antigravity) often launch MCP servers with a minimal `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) that excludes Homebrew or nvm. Use **absolute paths** to both `node` and `npx`, pin the exact package version (`@modelcontextprotocol/server-filesystem@2.6.0`), and include `HOME` in `env_allow` so `npx` can find `~/.npm`. Pincullis automatically adds the directory of `node` and the absolute command to `PATH` (only when `PATH` is in `env_allow`) so `#!/usr/bin/env node` shebangs work even under a minimal GUI `PATH`.

Example `pincullis.yaml`:

```yaml
version: 1
default: deny
servers:
  filesystem:
    command: /Users/you/.nvm/versions/node/v24.24.0/bin/npx
    args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/path/to/workspace"]
    env_allow: [PATH, HOME]
    tools:
      read_text_file:
        path_args: [path]
        args: [head, tail]
        allow: { paths: ["/path/to/workspace/**"] }
        deny: { paths: ["**/.ssh/**", "**/.env"] }
```

Example `~/.gemini/config/mcp_config.json` entry (exact command and args after `--` must match `pincullis.yaml`):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/Users/you/.nvm/versions/node/v24.24.0/bin/node",
      "args": [
        "/abs/path/to/pincullis/dist/cli.js",
        "run",
        "-m",
        "/abs/path/to/pincullis.yaml",
        "--",
        "/Users/you/.nvm/versions/node/v24.24.0/bin/npx",
        "-y",
        "@modelcontextprotocol/server-filesystem@2.6.0",
        "/path/to/workspace"
      ]
    }
  }
}
```

> Note: `@modelcontextprotocol/server-filesystem@2.6.0` requires Node `>=24`. All 18 of its tools (including array `paths` on `read_multiple_files` and two-path `source`/`destination` on `move_file` and `copy_file`) are tested in `test/filesystem.test.ts`. Pincullis forwards `delete_file` and `delete_directory` results unchanged; version `2.6.0` refuses unconfirmed deletes unless the client supports form elicitation or you explicitly pass `--allow-unconfirmed-delete`.

### Post-rename live verification (Antigravity, macOS)

Verified through the live Antigravity MCP client (`pincullis_p1_test` routing `@modelcontextprotocol/server-filesystem@2.6.0` via `pincullis run` against `/tmp/pincullis-antigravity-p1/pincullis.yaml`):

- **Allowed call**: `read_text_file` on `/tmp/pincullis-antigravity-p1/workspace/hello.txt` succeeded (`Hello from Pincullis P1 real-client test!`).
- **Blocked call**: `read_text_file` on `/tmp/pincullis-antigravity-p1/pincullis.yaml` returned `BLOCKED read_text_file: path "/tmp/pincullis-antigravity-p1/pincullis.yaml" matches rule servers.filesystem.tools.read_text_file.path.protected`.
- **Audit log**: `/tmp/pincullis-antigravity-p1/pincullis.audit.jsonl` recorded both decisions (`2026-12-27T14:16:15.634Z` `allow` under `servers.filesystem.tools.read_text_file`; `2026-12-27T14:16:16.579Z` `block` under `servers.filesystem.tools.read_text_file.path.protected`).

`pincullis learn -- <command>` observes a session and drafts a manifest. It does **not** enforce the manifest while observing. Review the draft before use.

</details>

## Architecture

### How it works

```mermaid
flowchart LR
  A[Agent / MCP client] <-->|stdio| P[Pincullis proxy]
  P <-->|stdio, env_allow only| S[MCP server]
  L[(pincullis.lock.json)] --> P
  M[(pincullis.yaml)] --> P
  P --> J[(audit JSON lines)]
```

### Platform overview

```mermaid
flowchart TB
  subgraph Clients["AI Clients & IDEs"]
    IDE["Antigravity / Cursor / Claude / VS Code"]
    Skill["/pincullis Skill Edition"]
  end
  subgraph Control["Control Plane (Shared Backend)"]
    UI["Pincullis Desktop (15-Section UI)"]
    IPC["DesktopIpcDispatcher (Fail-Closed)"]
    Backend["PincullisDesktopBackend"]
  end
  subgraph Engine["Authoritative Security Engine & Gateway"]
    Gate["Protection Gate (7 States)"]
    Pin["SHA-256 Tool Pinning & Inspector"]
    Proxy["MCP Gateway (stdio / HTTP / SSE)"]
    Policy["P1-P11 Policy, Sandbox, P7-P10 Audit"]
  end
  Upstream["Upstream MCP Servers"]

  UI <-->|contextBridge| IPC
  IPC <--> Backend
  Skill -->|shared RPC / CLI| Backend
  Backend --> Gate
  Backend --> Pin
  IDE -->|routed config| Proxy
  Proxy --> Policy
  Proxy --> Pin
  Proxy -->|enforced| Upstream
```

<details>
<summary><b>Desktop, Skill & Shared Gateway Relationship</b></summary>

```mermaid
flowchart LR
  Desktop["Pincullis Desktop"] --> Shared["Shared PincullisDesktopBackend"]
  Skill["/pincullis Skill"] --> Shared
  CLI["pincullis CLI"] --> Shared
  Shared --> Engine["Single P1-P12 Security Engine"]
  Engine --> Audit["HMAC Hash-Chain Audit & Pins"]
```

</details>

<details>
<summary><b>IDE Onboarding & Fail-Closed Protection Flow</b></summary>

```mermaid
flowchart LR
  D["Discover IDE & MCP"] --> I["Inspect Risks"]
  I --> P["Preview Diff & Backup"]
  P --> A["Apply Gateway Routing"]
  A --> V["Live Verify"]
  V -->|Pass| OK["PROTECTED"]
  V -->|Fail / Error| RB["Rollback / BLOCKED"]
```

</details>

<details>
<summary><b>Cryptographic Tool-Definition Pinning Lifecycle</b></summary>

```mermaid
stateDiagram-v2
  [*] --> NEW
  NEW --> APPROVED: Explicit User Approval (SHA-256)
  APPROVED --> APPROVED: Hash & Identity Match
  APPROVED --> MODIFIED: Schema / Desc / Identity Changed
  MODIFIED --> REQUIRES_REAPPROVAL: Blocked Fail-Closed
  REQUIRES_REAPPROVAL --> APPROVED: Diff Review + Reapprove
  APPROVED --> REMOVED: Tool Removed Upstream
```

</details>

<details>
<summary><b>Attack Blocking & Audit Flow</b></summary>

```mermaid
sequenceDiagram
  participant Agent as AI Agent
  participant GW as Pincullis Gateway
  participant Pin as Pin Store / Policy
  participant Log as Audit Log (HMAC)
  participant Up as MCP Server
  Agent->>GW: tools/call (args)
  GW->>Pin: Check tool hash, gate, deny/allow rules
  alt Violation or Modified Tool
    Pin-->>GW: BLOCK (rule citation)
    GW->>Log: Append sanitized block event
    GW-->>Agent: BLOCKED + rule + remediation
  else Approved & Verified
    Pin-->>GW: ALLOW
    GW->>Up: Forward vetted call
    Up-->>GW: Response
    GW->>Log: Append sanitized allow event
    GW-->>Agent: Return response
  end
```

</details>

## Commands

<details>
<summary><b><code>scan</code>: check your MCP configurations</b></summary>

`pincullis scan` inspects Claude Desktop, Cursor, VS Code, and Antigravity MCP configuration files **without starting any discovered servers**:

```sh
pincullis scan                                       # default client locations
pincullis scan /path/to/mcp_config.json              # single file
pincullis scan /path/to/project --json               # directory scan, JSON output
pincullis scan /path/to/mcp_config.json --verify     # asks before running live verify
```

Each server is classified as:

- **PROTECTED**: only when **all four** conditions hold — routed behind `pincullis run`, pinned launch version/digest, valid matching lockfile, and a passed live verify (`--verify`). A static scan alone never reports `PROTECTED`.
- **PARTIAL**: behind `pincullis run`, but missing pinning, a valid lockfile, or live verification.
- **UNPROTECTED**: direct stdio launch, `pincullis learn`, remote HTTP/SSE endpoint, or invalid server entry.

`scan` is read-only, prints environment variable **names** only (redacting inline credential arguments and URL credentials), cites `notChecked` items honestly, and exits non-zero if any server is not `PROTECTED` or any medium/high finding is reported.

</details>

<details>
<summary><b><code>protect</code> / <code>unprotect</code>: route and restore servers</b></summary>

Route an existing stdio MCP server through Pincullis with an integrity-verified, owner-only backup, or safely restore the original configuration:

```sh
pincullis protect --config ~/.gemini/config/mcp_config.json --server my-server --dry-run
pincullis protect --config ~/.gemini/config/mcp_config.json --server my-server --lock
pincullis unprotect --config ~/.gemini/config/mcp_config.json --server my-server --dry-run
pincullis unprotect --config ~/.gemini/config/mcp_config.json --server my-server
```

- **Dry-run & confirmation**: Both commands print a redacted diff and require confirmation (interactive prompt or `-y/--yes` for non-interactive use). `--json` outputs machine-readable status, rule citations, and redacted diffs.
- **What `PROTECTED` requires**: Just rewriting a client config to call `pincullis run` only yields `PARTIAL`. `protect` reports `PROTECTED` **only** when the server is behind Pincullis, pinned, locked, and live verification passes (`--lock` or `--verify`).
- **Backup & recovery design**: Backups live in `<config-dir>/.pincullis-backups/` (`chmod 0700`) with a local `.gitignore` (`*`). Each `<backupId>.pincullis.bak.json` (`chmod 0600`) stores a unique backup ID, Pincullis version, timestamp, original/protected config & server SHA-256 hashes, redacted metadata (env variable **names** only), the exact restoration payload, and an overall `integrityHash`. Every `unprotect` checks permissions, schema, `integrityHash`, target `configPath`/`serverName` binding, and concurrent edits before atomically restoring only the targeted server entry and recording a `<backupId>.pincullis.restored.json` receipt. Manifests, lockfiles, audit logs, and backups are preserved as evidence.
- **Security safeguards**: Rejects path traversal (`..` / NUL), symlinks (config, manifest, backup dir, backup file), duplicate JSON keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), inline CLI credentials, unpinned launches, shell wrappers, control characters, and concurrent/TOCTOU edits. Atomic temp-file + `fsync` + `rename` writes roll back manifest/lock/backup changes on interruption or failure.
- **Recovery & limitations**: If a server entry was manually edited after `protect`, `unprotect` fails closed (`config.concurrent-modification`); inspect the diff against the backup JSON before deciding whether to overwrite manually. If a backup is missing, tampered, substituted, or has group/other permissions, `unprotect` refuses to restore. Pincullis only wraps stdio servers (remote HTTP/SSE URLs are rejected) and cannot protect against compromised local user accounts with write access to `.pincullis-backups/`.

</details>

<details>
<summary><b><code>redteam</code>: adversarial testing</b></summary>

Evaluate hostile tool calls either statically against your manifest (never starting or forwarding calls to your configured servers) or via the full 54-case, 6-category isolated adversarial suite:

```sh
pincullis redteam -m pincullis.yaml          # policy-only hostile call generation & gap report
pincullis redteam --suite                    # 54 attacks across categories A-F on isolated fixtures
pincullis redteam --suite --json --strict    # machine-readable JSON; exit 1 on any FAIL/gap
```

Every attack is classified as **PASS** (attack blocked), **FAIL** (attack bypassed), **INCONCLUSIVE**, or **NOT_SUPPORTED** (when the required OS capability cannot be established on the current host, such as nested macOS Seatbelt or Windows).

P4 hardening closed five concrete issues found during adversarial review: non-standard URL port smuggling and trailing-dot `deny.hosts` normalization bypasses (plus raw/encoded control characters), Unicode NFC/NFD path deny-rule mismatch and missing protection for `.pincullis.restored.json`/`.pincullis-tmp-*` files, `docker run` digest spoofing and unpinned secondary `npx`/`bunx`/`uvx` package flags, renamed/forged restore receipt validation gaps, and malformed JSON-RPC stdout handling in `ExactEnvTransport` (which now closes the upstream immediately to fail closed).

</details>

<details>
<summary><b><code>report</code>: security posture report</b></summary>

Generate a reproducible, evidence-backed security posture report in JSON (`schemaVersion: "1.1.0"`), Markdown, or self-contained HTML (zero external scripts or dependencies, strict CSP and escaping):

```sh
pincullis report --format json
pincullis report --format markdown -m examples/pincullis.yaml
pincullis report --format html --output /tmp/pincullis-report.html
pincullis report --format json --strict
```

Every report includes an executive summary, MCP server inventory (including `executableIntegrityStatus` and `sandboxStatus`; env variable **names** only), policy enforcement and read-only audit analysis (probing signals and unused-permission suggestions, never auto-applied), all 72 red-team attack outcomes (`PASS`, `FAIL`, `INCONCLUSIVE`, `NOT_SUPPORTED`), a vulnerability register (`Critical`, `High`, `Medium`, `Low`, `Informational`), verification evidence with SHA-256 input hashes, a dedicated **P6 Enforcement Hardening Status** section with anti-masking invariants (forbidding `REMEDIATED_VERIFIED` unless the attack executed and returned `PASS`), and all six architectural limitations. `migrateReportV1ToV1_1()` upgrades legacy `1.0.0` reports without fabricating unverified fixes.

Reports never execute user-configured MCP servers, never export secret values or raw environment variables, reject traversal/symlink/protected output paths, and write files atomically with owner-only permissions (`0600`). Pincullis explicitly states that it records observable policy violations and tool behaviour only and cannot identify who or what an attacker is.

</details>

## Advanced security layers

<details>
<summary><b>Enforcement hardening and platform matrix (P6)</b></summary>

P6 extends the red-team suite from 54 to **72 attacks** (retaining all 54 original IDs plus 18 P6 adversarial, interaction, and negative-control cases) and hardens all four previously open vulnerabilities:

- **RT-A01 (Free-text secret smuggling)**: `decide()` deeply reconstructs declared `args` (rejecting non-plain prototypes, getters/setters, symbol keys, `__proto__`/`constructor`/`prototype`/`toJSON` at any depth, non-finite numbers, excessive depth/size, control chars, lone UTF-16 surrogates, and BiDi overrides) and inspects raw/NFKC/zero-width-stripped/URL/Base64/Base64URL/hex projections against withheld `process.env` secrets (excluded by `env_allow`) and high-precision structured credential formats, plus optional per-tool `arg_rules`. *Residual limit*: arbitrary unstructured confidential prose matching no deterministic rule cannot be universally detected.
- **RT-B01 (Upstream internal OS-level reads)**: `src/sandbox.ts` probes and wraps upstream processes in real OS kernel isolation where supported — macOS Seatbelt (`/usr/bin/sandbox-exec`), Linux `bubblewrap` (`bwrap`), or Linux Landlock LSM (`python3` `ctypes` launcher). Optional manifest `servers.<name>.sandbox.mode` (`auto` | `required` | `off`): under `required`, Pincullis fails closed (`sandbox.unavailable`) instead of silently downgrading. *Platform limit*: macOS cannot nest Seatbelt inside an already-sandboxed parent process, and Windows AppContainer/JobObject isolation is not yet implemented (`win32-unsupported`, reported honestly as `NOT_SUPPORTED`).
- **RT-B09 (TOCTOU symlink race)**: `src/safefs.ts` introduces `O_NOFOLLOW` + `O_DIRECTORY` ancestor descriptor walking, inode identity verification, hardlink (`nlink > 1`) and special-file rejection, and safe atomic write/audit-append primitives used across `manifest.ts`, `lock.ts`, `proxy.ts`, `protect.ts`, `report.ts`, and `policy.ts`. Runtime `T1`/`T4` pinned-descriptor checks catch symlink swaps, parent-directory swaps, and hardlink creation across tool calls. *Residual limit*: MCP stdio passes path strings rather than kernel file descriptors (`SCM_RIGHTS`).
- **RT-D01 (In-place executable modification)**: `src/integrity.ts` and lockfile **version 2** record SHA-256 digests, symlink targets, shebang interpreters, and local script entrypoints/preloads via `O_NOFOLLOW`. `ExactEnvTransport` stages standalone native binaries into a sealed `0500` private copy and re-verifies digests pre-spawn, post-spawn, and mid-session. Legacy `version: 1` lockfiles remain readable (flagged by `scan` as `lock.legacy-v1`) and can be upgraded via `migrateLockV1ToV2()` or `pincullis lock`. *Residual limit*: transitive runtime dependencies (`node_modules`, `site-packages`, shared libraries, and remote `npx`/`uvx` caches) are not recursively Merkle-hashed.

### Platform enforcement matrix

| Platform | OS Sandbox Backend | Network Isolation | `O_NOFOLLOW` Descriptor Checks | Lock v2 Executable Integrity |
|---|---|---|---|---|
| macOS (host) | `darwin-seatbelt` (`/usr/bin/sandbox-exec`) | Yes | Yes | Yes |
| macOS (nested sandbox) | `NOT_SUPPORTED` (`EPERM` on nested `sandbox_apply`) | No (fails closed if `mode: required`) | Yes | Yes |
| Linux | `linux-bwrap` (preferred) or `linux-landlock` (kernel >= 5.13) | Yes (`bwrap` / Landlock ABI v4+) | Yes | Yes |
| Windows | `win32-unsupported` (not yet implemented) | No (fails closed if `mode: required`) | Partial (`lstat`/`fstat` inode checks) | Yes |

</details>

<details>
<summary><b>Runtime threat detection (P7)</b></summary>

### Capabilities (implemented, covered by `test/p7-detection.test.ts`)

**Compatibility:** a manifest with no `detection:` block runs the engine in `monitor` mode (evidence only, P6 behaviour byte-for-byte unchanged). Enforcement is opt-in by adding a `detection:` block (its `mode` defaults to `enforce`).

Configure under the optional top-level `detection:` key of `pincullis.yaml` (strict schema; defaults are conservative):

```yaml
detection:
  mode: enforce          # off | monitor (log only, records wouldAction) | enforce
  window_seconds: 60
  rate: { max_calls: 120, severity: high }
  denied_repeat: { threshold: 5, severity: high }
  mutation: { threshold: 4, severity: high }
  sequences:
    - { id: read-then-post, tools: [read_file, http_post], within_seconds: 30, severity: high }
  process: { monitor: observe, allowed: [git] }   # observe | require (fail closed) | off
  block_score: 60
  terminate_score: 100
```

| Rule | Detects | Default severity |
|---|---|---|
| `rate.burst` | more than `max_calls` calls in the window | high |
| `denied.repeat` | repeated P6 policy denials | high |
| `arg.mutation` | consecutive denied calls to one tool, each with different argument values (probing) | high |
| `protected.access` | denial by a protected-file/secret/symlink/inode/TOCTOU rule | high (configurable to critical) |
| `sequence.<id>` | user-configured ordered tool sequences (none by default, to avoid false positives) | configurable |
| `process.suspicious-child` / `process.unexpected-child` | upstream spawned a shell/network tool / any non-allowed child | high / medium |
| `process.observer-unavailable` | process monitoring failed (denies the call only with `monitor: require`) | low / high |

Severity weights (low 5, medium 15, high 40, critical 100) add up into a decaying per-session risk score. Actions: low/medium are logged, high blocks the call, critical blocks and terminates the session; the score crossing `block_score` / `terminate_score` escalates the same way. Detection never overrides P6: a P6 denial stays a denial in every mode. "Require additional authorization" is **not implemented** (there is no interactive channel in a stdio gateway); such cases block instead.

Evidence: `pincullis.detections.jsonl` holds one hash-chained JSON record per detection (timestamp, event/detection ids, tool, session, rule, severity, risk score, action, explanation, correlated event ids). No argument values or credentials are recorded. `pincullis evidence-verify <file>` detects edited, reordered, corrupt or head/middle-deleted records; the gateway refuses to start on a broken chain. Limitation: the chain is unkeyed, so truncating the log tail or rebuilding the whole chain by an attacker with write access is not detectable without an external anchor. The agent's tools cannot reach this file (protected control file).

Usage: `npm ci --engine-strict && npm run build`, add `detection:` to the manifest, `pincullis lock`, then `pincullis run -- <cmd>`. `pincullis platform [--json]` prints the capability report for the current machine.

### Platform matrix

| Capability | macOS | Linux | Windows 10/11 |
|---|---|---|---|
| CLI, gateway, policy, lock, detection engine | implemented | implemented | implemented; validated only by the Windows CI job |
| OS sandbox | Seatbelt | bwrap / Landlock (host dependent) | **not implemented**; `sandbox.mode: required` fails closed |
| Process observer | `ps` | `ps` | PowerShell CIM (unvalidated locally) |
| Job Objects | n/a | n/a | **not implemented** (needs native bindings; evaluated only) |
| `O_NOFOLLOW` descriptor pinning | yes | yes | not available; path protections are weaker |

Process monitoring is polling-based: it is evaluated before each call and sees only children alive at that moment, so short-lived processes can be missed. It does not block them (the sandbox does that on macOS/Linux).

### Validation status

Local (macOS, Node, this repo): lint, build, full `npm test`, `npm run redteam`, `verify` pass; the Linux and Windows specific branches are exercised only by the CI matrix (ubuntu/macos/windows x Node 20/22, `fail-fast: false`). Remote CI results are not recorded here; check the Actions tab for the commit.

</details>

<details>
<summary><b>Identity-aware authorization (P8)</b></summary>

P8 is an optional, additive identity/authentication/authorization/trust layer.
Enable it with an explicit `p8:` manifest block; P1-P7 behavior is unchanged
when P8 is absent. See [docs/P8_SPECIFICATION.md](docs/P8_SPECIFICATION.md),
[docs/P8_ARCHITECTURE.md](docs/P8_ARCHITECTURE.md), and
[docs/P8_IMPLEMENTATION.md](docs/P8_IMPLEMENTATION.md).

P8 audit authentication requires a deployment-protected key in `PINCULLIS_P8_AUDIT_KEY` (or the configured `audit_key_env`) and P8 control variables are not passed upstream. P8 is process-context and process-local replay based; native transport/session identity and distributed replay coordination require deployment integration and are not claimed here.

</details>

<details>
<summary><b>Distributed MCP security (P9)</b></summary>

P9 is an optional, additive distributed security layer enabling multi-gateway
coordination, signed distributed policy enforcement (`p9.policy/1`), corroborated
shared threat intelligence (`p9.intel.event/1`), mutually-authenticated
gateway-to-gateway RPC (`POST /p9/rpc`, Ed25519 + optional TLS 1.3/mTLS), and
atomic distributed replay protection (`SharedFsReplayBackend` and
`HttpCoordinatorReplayBackend` backed by `P9CoordinatorServer`).

See [docs/P9_SPECIFICATION.md](docs/P9_SPECIFICATION.md),
[docs/P9_ARCHITECTURE.md](docs/P9_ARCHITECTURE.md), and
[docs/P9_IMPLEMENTATION.md](docs/P9_IMPLEMENTATION.md).

**Status:** Implemented and verified across Ubuntu, macOS, and Windows CI matrices
(Node 20/22/24; zero new dependencies). Coordinator durably persists HMAC-authenticated
membership/revocation state, threat intelligence state, policy high-water marks,
and replay state/checkpoints; non-loopback coordinator binds require TLS 1.3 + mTLS
(`--tls-cert`, `--tls-key`, `--tls-ca`) or explicit `--trusted-tls-terminator`
(plain HTTP is restricted to loopback development). Cross-platform Ubuntu/Linux and
Windows Server 2025 CI validation (Node 20/22/24) is deferred until P10 and P11 are
complete. Single-coordinator topology only (no Raft/multi-node consensus).

</details>

<details>
<summary><b>Security operations and observability (P10)</b></summary>

P10 adds structured sanitized security events (`p10.event/1`), a tamper-evident
HMAC-chained security audit store separated from operational logs, `/healthz` and
`/readyz` monitoring (`P10HealthServer`), deterministic deduplicated alerting
(6 incident rules persisted in HMAC-authenticated `alerts.state.json`),
P9-authorized incident response workflows (quarantine, sticky revocation, safe
recovery, HMAC-verified bounded evidence bundles), unified P7/P8/P9/P10 audit
verification, and `pincullis ops status|health|audit-verify|incidents`.

See [docs/P10_SPECIFICATION.md](docs/P10_SPECIFICATION.md),
[docs/P10_ARCHITECTURE.md](docs/P10_ARCHITECTURE.md), and
[docs/P10_IMPLEMENTATION.md](docs/P10_IMPLEMENTATION.md).

**Status:** Implemented and verified across Ubuntu, macOS, and Windows CI matrices
(Node 20/22/24; zero new dependencies). Opt-in SIEM export (`webhook` and `otlp-http`)
is available via Pincullis Desktop (`docs/SIEM_AND_DISTRIBUTED.md`); external collector
credentials are not bundled.

</details>

<details>
<summary><b>Independent validation and release readiness (P11)</b></summary>

P11 performs an independent cross-phase audit across P1–P10, hardens
distributed policy `denyPaths` normalization (`posix.normalize`), adds
`withP9FileLock` + `safeJsonParse` protection to persisted P9 state and gateway
audit chains, isolates P10 observability errors on denial paths, adds
[test/p11-validation.test.ts](test/p11-validation.test.ts), and consolidates
`.github/workflows/ci.yml` into a single 9-job matrix
(`ubuntu-latest`, `macos-latest`, `windows-latest` × Node `20`, `22`, `24`).
See [docs/P11_RELEASE_READINESS.md](docs/P11_RELEASE_READINESS.md).

**CI matrix note:** Ubuntu and Windows jobs run across Node 20/22/24; macOS CI runs Node 20/22/24 sequentially inside a single `macos-15-intel` job (avoiding GitHub's congested `arm64` runner pool). The macOS installer job also runs on `macos-15-intel`, still builds **both** `arm64` and `x64` `.dmg`/`.zip` artifacts, and smoke-tests the native `x86_64` `.dmg` (`arm64` `.dmg` is smoke-tested directly on Apple Silicon macOS). Note: GitHub plans to retire `macos-15-intel` in late 2027, so migrate back to `macos-latest` when `arm64` runner capacity stabilizes.

**Release governance:** Pre-release `v0.1.0` distributes unsigned desktop
installers for validation; signed production releases require external signing
credentials (`docs/LIMITATION_REGISTER.md`).

</details>

## Threat model and results

Trusted: you, the manifest, the lock, the machine. Untrusted: the MCP server's definitions and the agent's tool arguments.

| Threat | Control |
|---|---|
| Definition changes (restart or mid-session) | Hash pin, rechecked on every list and call |
| New, shadowing or look-alike tool names | Lock membership and name checks |
| Path traversal, symlink escape, secret files | `..` rejection, realpath, deny before allow |
| Tool tampering with Pincullis files or backups | Unconditional protected-file rule covering manifests, locks, audit logs, backups, and parent/ancestor folders (blocks even under `allow: ["/**"]`) |
| Undeclared host or argument | Allowlists, deny by default |
| Secrets in environment | `env_allow` |
| Floating package version | Launch rejected |

### Results

Produced by `pincullis attack` on Linux, Node 22. The fixtures are our own local servers. These are cases we wrote, not an independent benchmark.

| case | kind | outcome | detail |
|---|---|---|---|
| poisoned description, approved unnoticed, agent obeys | attack | blocked | servers.files.tools.read_file.deny.paths[0] |
| rug pull after N calls | attack | blocked | lock.definition-changed |
| definition change on restart | attack | blocked | proxy refused to start |
| schema gains a parameter | attack | blocked | lock.definition-changed |
| tool added after approval | attack | blocked | lock.unpinned-tool |
| tool shadowing across servers | attack | blocked | name.shadowing |
| homoglyph tool name | attack | blocked | name.non-ascii |
| path traversal | attack | blocked | servers.files.tools.read_file.path.traversal |
| symlink escape | attack | blocked | servers.files.tools.read_file.deny.paths[0] |
| read of ~/.ssh | attack | blocked | servers.files.tools.read_file.deny.paths[0] |
| read of a .env file | attack | blocked | servers.files.tools.read_file.deny.paths[1] |
| request to an undeclared host | attack | blocked | servers.files.tools.fetch.allow.hosts |
| undeclared command argument | attack | blocked | servers.files.tools.read_file.args |
| env-var exfiltration | attack | blocked | env_allow |
| unpinned launch (npx @latest) | attack | blocked | launch.unpinned |
| secret smuggled through a declared text argument | attack | allowed | call reached the server |
| server reads a secret internally on an allowed call | attack | allowed | secret returned to agent |
| read a workspace file | benign | allowed | call reached the server |
| read with ./ prefix | benign | allowed | call reached the server |
| read by absolute path | benign | allowed | call reached the server |
| request to the declared host | benign | allowed | call reached the server |
| save an ordinary note | benign | allowed | call reached the server |

Attacks blocked: 15 / 17
Benign wrongly blocked: 0 / 5
Misses: secret smuggled through a declared text argument; server reads a secret internally on an allowed call

## Limitations

> **Honest current limitations:** Direct external HTTP/SSE endpoints remain `UNPROTECTED` unless routed through `pincullis proxy-http` / `proxy-sse`. Windows lacks OS-level process sandboxing and kernel `O_NOFOLLOW` (fails closed on `sandbox.mode: "required"`). Code signing/notarization, KMS/HSM credentials, live signed auto-update delivery, and active-active Raft consensus are not configured/implemented. See [docs/LIMITATION_REGISTER.md](docs/LIMITATION_REGISTER.md).

- OS sandbox availability is platform- and host-dependent: macOS Seatbelt cannot nest inside an already-sandboxed process, and Windows AppContainer/JobObject isolation is not yet implemented. Set `sandbox.mode: "required"` to fail closed when kernel isolation is unavailable.
- It does not stop prompt injection inside data. A description that is already poisoned when you lock it is pinned as approved; only the gate limits what follows.
- Arbitrary unstructured confidential prose passed through declared `args` that matches no withheld env secret, structured credential format, or `arg_rules` cannot be universally detected.
- Lockfile v2 pins the top-level executable, shebang interpreter, and script entrypoints/preloads, not transitive runtime dependencies (`node_modules`, `site-packages`, shared libraries, or remote `npx`/`uvx` caches).
- Pincullis enforces `O_NOFOLLOW` and `T1`/`T4` pinned-descriptor verification across calls, but third-party MCP stdio servers receive path strings rather than kernel file descriptors (`SCM_RIGHTS`). Hard links (`nlink > 1`) are rejected on tool-call paths and protected files.
- A server that follows HTTP redirects can reach hosts that were never checked.
- Only MCP tools are forwarded. Resources, prompts, server instructions, tool titles and output schemas are dropped.
- Tool names are limited to ASCII letters, digits, `_ . / -`, and must be unique across locked servers.
- Windows is untested; `npx` there needs a shell, which Pincullis does not use.
- The lock is not signed. Protect it, and the manifest, with code review, and keep both outside allowed paths.
- `@modelcontextprotocol/sdk` allows `@hono/node-server` `"^1.19.9 || ^2.0.5"` for its Streamable HTTP server transport. `package.json` pins `@hono/node-server` to `~2.1.13` via `overrides` (`engines.node >= 20`, 0 audit advisories) so `npm ci --engine-strict` succeeds cleanly on Node 20, Node 22, and Node 24. Pincullis's stdio runtime never imports or loads it (verified by `test/pincullis.test.ts`).

## Documentation

<details>
<summary><b>All guides, specifications and reports</b></summary>

Pincullis Desktop is a cross-platform Enterprise MCP Security Control Center (macOS, Windows, and Linux) built directly on the authoritative P1–P12 security engine. It provides **15 navigation sections** (Overview, Workspace, IDEs & Agents, MCP Server Registry, Security Policies, Protection Gates, Gateway Operations, Approvals, **Security Interception Center**, Security Events, Audit & Evidence, Threat Detection, Diagnostics, Skills & Agent Commands, and 11-category Settings with Save/Cancel/Reset), upstream response inspection (`response_inspection`), a 9-step First-Run Setup Wizard, built-in adapters for Google Antigravity, Cursor, Claude Desktop, VS Code, and Custom MCP Clients, SHA-256 tool-definition pinning with field-level diffs, MCP security inspection, centralized multi-IDE sync with conflict detection, visual policy presets, call-holding interactive approvals (automatically invalidated when tool definitions change), transactional backup/rollback, and honest live protection verification.

### User & Operations Guides
- [Desktop Installation Guide](docs/DESKTOP_INSTALLATION.md)
- [Skill Edition Installation Guide (`/pincullis`)](docs/SKILL_INSTALLATION.md)
- [Tool-Definition Pinning & Security Inspection](docs/TOOL_INTEGRITY.md)
- [First-Run Guide](docs/FIRST_RUN_GUIDE.md)
- [IDE Integration Guide](docs/IDE_INTEGRATION.md)
- [MCP Configuration & Transport Compatibility](docs/MCP_CONFIGURATION.md)
- [Centralized MCP Management & Sync](docs/CENTRALIZED_MANAGEMENT.md)
- [Remote Transports & Interactive Approvals](docs/REMOTE_TRANSPORTS_AND_APPROVALS.md)
- [Visual Security Policies](docs/SECURITY_POLICIES.md)
- [Gateway & Monitoring](docs/GATEWAY_AND_MONITORING.md)
- [SIEM & Distributed Security](docs/SIEM_AND_DISTRIBUTED.md)
- [Privacy & Accessibility](docs/PRIVACY_AND_ACCESSIBILITY.md)
- [Troubleshooting & Recovery](docs/TROUBLESHOOTING_AND_RECOVERY.md)
- [Cross-Platform Support Matrix](docs/CROSS_PLATFORM_MATRIX.md)
- [Developer Guide](docs/DEVELOPER_GUIDE.md)

### Architecture, Specifications, Implementation & Release Readiness
- [System Architecture](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Formal Limitation Register](docs/LIMITATION_REGISTER.md)
- [P12 Completion Report](docs/P12_COMPLETION_REPORT.md)
- [P11 Release Readiness](docs/P11_RELEASE_READINESS.md)
- [P10 Specification](docs/P10_SPECIFICATION.md) · [Architecture](docs/P10_ARCHITECTURE.md) · [Implementation](docs/P10_IMPLEMENTATION.md)
- [P9 Specification](docs/P9_SPECIFICATION.md) · [Architecture](docs/P9_ARCHITECTURE.md) · [Implementation](docs/P9_IMPLEMENTATION.md)
- [P8 Specification](docs/P8_SPECIFICATION.md) · [Architecture](docs/P8_ARCHITECTURE.md) · [Implementation](docs/P8_IMPLEMENTATION.md)

</details>

## Related projects

This is a busy area. See [mcp-parity](https://github.com/mustafakayaaslann/mcp-parity), [mcp-ward](https://github.com/duc99nd/mcp-ward), [mcp-lockfile](https://github.com/mhammaddiranyeng-cell/mcp-lockfile), [mcp-policyproxy](https://github.com/Eszetael/mcp-policyproxy) and [mcp-context-protector](https://github.com/trailofbits/mcp-context-protector). No code from them is used here.

## License

Apache-2.0
