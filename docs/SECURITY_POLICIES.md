# Visual Security Policy Editor Guide

The Visual Policy Editor (`src/p12/policy-editor.ts` and **Security Policies** view) generates and validates real Pincullis v1 manifests (`default: deny`). It never uses a separate desktop-only enforcement engine.

## Policy Presets

| Preset | Enabled Tools | Sandbox Mode | Notes |
|---|---|---|---|
| `strict` | Read-only tools only | `required` | Strips sensitive env var names; denies destructive & write tools. Fails closed when OS sandbox is unavailable (e.g., Windows). |
| `balanced` | Read + write tools | `auto` | Denies destructive and exec tools; works across macOS, Linux, and Windows. |
| `development` | Read + write + exec tools | `auto` | Denies destructive tools; intended for controlled local development. |
| `read-only` | Read-only tools only | `required` | Adds SQL write-blocking `deny_patterns` for detected database query arguments. |
| `custom` | User-selected | Configurable | Full customization of tools, paths, hosts, and `env_allow`. |

## Security Domains & Honest Limitations

- **Tool Security**: Default-deny; omitted tools are blocked automatically.
- **Filesystem Security**: Realpath canonicalization, deny-overrides-allow, traversal/symlink blocking, protected control-file blocking, and macOS `/tmp` ↔ `/private/tmp` (plus `/var`, `/etc`) canonicalization.
- **Network Security**: Explicit `allow.hosts` and `deny.hosts` on declared `url_args`.
- **Database Security**: Tool-level allow/deny and argument regexes only. **No SQL AST parsing is performed.**
- **GitHub / Git Security**: Tool-level and argument regex rules only.
- **Terminal / Command Security**: Arbitrary shell execution inside an upstream process cannot be semantically parsed; keep exec tools denied unless strictly required and use OS sandboxing where supported.
- **Interactive Approvals**: **Not enforced** by the current stdio gateway. No fake approval button is exposed.

## Validation, History & Rollback

Every policy save:
1. Validates against the authoritative `manifestSchema` (`src/manifest.ts`).
2. Checks conflicts (broad globs, wildcard hosts, unpinned launches, sensitive env vars, deny-overrides-allow overlaps, traversal probe).
3. Snapshots the previous manifest with SHA-256 integrity verification in `<stateDir>/policy-history/` (0600 permissions) before atomic replacement.
