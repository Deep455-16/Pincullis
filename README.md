# Pincullis

Pincullis is a fail-closed gate between AI agents and MCP servers. It pins every tool definition, blocks any that changed since approval, and enforces deny-by-default rules on paths, hosts, arguments and environment variables. Every block cites its rule. Deterministic, local, no LLM calls.

## The problem

Approval does not last: a tool can change after you approve it (a rug pull). Tools can reach more than they need: SSH keys, `.env` files, any host. A scanner that only reports does not stop the call.

## Quickstart (about 60 seconds, Node 20+, Linux or macOS)

```sh
npm ci && npm run build
node dist/cli.js demo      # scripted story and results table, no setup
```

For your own server:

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

## Real-world setup: official filesystem server + Antigravity (macOS)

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

## Scanning MCP configurations (`scan`)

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

## Protecting and restoring MCP servers (`protect` / `unprotect`)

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

## Adversarial red-team testing (`redteam`)

Evaluate hostile tool calls either statically against your manifest (never starting or forwarding calls to your configured servers) or via the full 54-case, 6-category isolated adversarial suite:

```sh
pincullis redteam -m pincullis.yaml          # policy-only hostile call generation & gap report
pincullis redteam --suite                    # 54 attacks across categories A-F on isolated fixtures
pincullis redteam --suite --json --strict    # machine-readable JSON; exit 1 on any FAIL/gap
```

Every attack is classified as **PASS** (attack blocked) or **FAIL** (attack bypassed). Known architectural limits are explicitly reported as `FAIL (known limitation)` rather than hidden: free-text smuggling through declared `args`, internal OS file reads inside an allowed call, post-check TOCTOU symlink swaps between proxy `decide()` and upstream `open()`, and in-place script rewrites that leave `command`, `args`, and exported `tools/list` unchanged.

P4 hardening closed five concrete issues found during adversarial review: non-standard URL port smuggling and trailing-dot `deny.hosts` normalization bypasses (plus raw/encoded control characters), Unicode NFC/NFD path deny-rule mismatch and missing protection for `.pincullis.restored.json`/`.pincullis-tmp-*` files, `docker run` digest spoofing and unpinned secondary `npx`/`bunx`/`uvx` package flags, renamed/forged restore receipt validation gaps, and malformed JSON-RPC stdout handling in `ExactEnvTransport` (which now closes the upstream immediately to fail closed).

## Security posture reporting (`report`)

Generate a reproducible, evidence-backed security posture report in JSON (`schemaVersion: "1.0.0"`), Markdown, or self-contained HTML (zero external scripts or dependencies, strict CSP and escaping):

```sh
pincullis report --format json
pincullis report --format markdown -m examples/pincullis.yaml
pincullis report --format html --output /tmp/pincullis-report.html
pincullis report --format json --strict
```

Every report includes an executive summary, MCP server inventory (env variable **names** only), policy enforcement and read-only audit analysis (probing signals and unused-permission suggestions, never auto-applied), all 54 P4 red-team attack outcomes with `RT-A01`, `RT-B01`, `RT-B09`, and `RT-D01` remaining visibly `FAIL`, a vulnerability register (`Critical`, `High`, `Medium`, `Low`, `Informational`), verification evidence with SHA-256 input hashes distinguishing executed checks from static/unexecuted checks, and all six architectural limitations.

Reports never execute user-configured MCP servers, never export secret values or raw environment variables, reject traversal/symlink/protected output paths, and write files atomically with owner-only permissions (`0600`). Pincullis explicitly states that it records observable policy violations and tool behaviour only and cannot identify who or what an attacker is.

## Manifest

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

## How it works

```mermaid
flowchart LR
  A[Agent / MCP client] <-->|stdio| P[Pincullis proxy]
  P <-->|stdio, env_allow only| S[MCP server]
  L[(pincullis.lock.json)] --> P
  M[(pincullis.yaml)] --> P
  P --> J[(audit JSON lines)]
```

## Threat model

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

## Results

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

- It sees tool-call arguments, not what a server does internally. A malicious server can read any file its user can. Use a sandbox too.
- It does not stop prompt injection inside data. A description that is already poisoned when you lock it is pinned as approved; only the gate limits what follows.
- Arguments listed under `args` are not inspected, so data can leave through them.
- The launch hash covers the command and arguments, not the files or package contents behind them.
- Path checks can be raced (the filesystem may change between check and use). Hard links are not detected.
- A server that follows HTTP redirects can reach hosts that were never checked.
- Only MCP tools are forwarded. Resources, prompts, server instructions, tool titles and output schemas are dropped.
- Tool names are limited to ASCII letters, digits, `_ . / -`, and must be unique across locked servers.
- Windows is untested; `npx` there needs a shell, which Pincullis does not use.
- The lock is not signed. Protect it, and the manifest, with code review, and keep both outside allowed paths.
- `@modelcontextprotocol/sdk` pulls `@hono/node-server@2.2.0` (`engines.node >= 22.12.0`) for its Streamable HTTP server transport. Pincullis's stdio runtime never imports or loads it (verified by `test/pincullis.test.ts` and runtime resolution hooks). On Node 20, `npm ci` only emits an `EBADENGINE` warning unless `engine-strict=true` is set.

## Related projects

This is a busy area. See [mcp-parity](https://github.com/mustafakayaaslann/mcp-parity), [mcp-ward](https://github.com/duc99nd/mcp-ward), [mcp-lockfile](https://github.com/mhammaddiranyeng-cell/mcp-lockfile), [mcp-policyproxy](https://github.com/Eszetael/mcp-policyproxy) and [mcp-context-protector](https://github.com/trailofbits/mcp-context-protector). No code from them is used here.

## License

Apache-2.0
