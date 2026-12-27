# Drawbridge

A deterministic, fail-closed gate for AI agent tools (MCP servers over stdio). Every tool gets only the access you declared, and every block names the rule and how to change it. No API keys, no LLM calls.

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
drawbridge init            # edit drawbridge.yaml: exact version, allowed paths and hosts
drawbridge lock            # starts each server and pins its tools; read what it prints
drawbridge verify          # exit 1 and a diff on any change
```

Then point your MCP client at the proxy. The command after `--` must match the manifest exactly:

```json
{ "command": "drawbridge", "args": ["run", "-m", "/abs/path/drawbridge.yaml", "--", "npx", "-y", "<package>@<version>", "./workspace"] }
```

`drawbridge learn -- <command>` observes a session and drafts a manifest. It does **not** enforce the manifest while observing. Review the draft before use.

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
  A[Agent / MCP client] <-->|stdio| P[Drawbridge proxy]
  P <-->|stdio, env_allow only| S[MCP server]
  L[(drawbridge.lock.json)] --> P
  M[(drawbridge.yaml)] --> P
  P --> J[(audit JSON lines)]
```

## Threat model

Trusted: you, the manifest, the lock, the machine. Untrusted: the MCP server's definitions and the agent's tool arguments.

| Threat | Control |
|---|---|
| Definition changes (restart or mid-session) | Hash pin, rechecked on every list and call |
| New, shadowing or look-alike tool names | Lock membership and name checks |
| Path traversal, symlink escape, secret files | `..` rejection, realpath, deny before allow |
| Undeclared host or argument | Allowlists, deny by default |
| Secrets in environment | `env_allow` |
| Floating package version | Launch rejected |

## Results

Produced by `drawbridge attack` on Linux, Node 22. The fixtures are our own local servers. These are cases we wrote, not an independent benchmark.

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
- Windows is untested; `npx` there needs a shell, which Drawbridge does not use.
- The lock is not signed. Protect it, and the manifest, with code review, and keep both outside allowed paths.

## Related projects

This is a busy area. See [mcp-parity](https://github.com/mustafakayaaslann/mcp-parity), [mcp-ward](https://github.com/duc99nd/mcp-ward), [mcp-lockfile](https://github.com/mhammaddiranyeng-cell/mcp-lockfile), [mcp-policyproxy](https://github.com/Eszetael/mcp-policyproxy) and [mcp-context-protector](https://github.com/trailofbits/mcp-context-protector). No code from them is used here.

## License

Apache-2.0
