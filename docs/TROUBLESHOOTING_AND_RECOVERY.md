# Troubleshooting, Rollback & Recovery

## Server Still Blocked After Editing `pincullis.yaml`

`pincullis run` loads the manifest once at startup into memory. After saving a policy change, fully restart the AI client (or reload its MCP server connection) so a new `pincullis run` process picks up the updated manifest.

## macOS `/tmp` vs `/private/tmp`

Pincullis canonicalizes OS-level macOS system symlink roots (`/tmp`, `/var`, `/etc` → `/private/*`) for both allow and deny globs (merged in PR #4). Arbitrary user-controlled symlinks in allowlist globs are intentionally never resolved.

## `sandbox.unavailable` on `strict` / `read-only` Preset

The `strict` and `read-only` presets set `sandbox.mode: "required"`, which fails closed when OS-level sandboxing is unavailable (such as on Windows or inside nested macOS sandboxes). Use `balanced` (`sandbox.mode: "auto"`) when OS sandboxing is unavailable, or customize `sandbox.mode` explicitly after reviewing the risk trade-off.

## Restoring an Agent Configuration

1. Open **MCP Servers** and click **Restore** on a protected server (or run `pincullis unprotect --config <path> --server <name>`).
2. Review the redacted diff and confirm.
3. Pincullis checks backup schema, `integrityHash`, owner-only permissions, and concurrent edits before atomically restoring only the targeted server entry.
4. Manifests, lockfiles, audit logs, and backups are preserved as evidence.

## Concurrent Edit Detected During Rollback

If an IDE configuration file was modified externally after protection was activated, `unprotect` refuses to overwrite it. Inspect the file manually, reconcile the external change, and retry rollback or remove the backup entry explicitly.

## Policy Snapshot Rollback

Open **Security Policies**, choose the manifest path, locate a previous SHA-256-verified snapshot under **Policy History & Rollback**, and click **Rollback**.
