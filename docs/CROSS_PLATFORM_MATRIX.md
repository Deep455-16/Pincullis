# Cross-Platform Support Matrix (Honest Status)

## Node.js & OS Matrix

| Capability | macOS (arm64/x64) | Windows (x64) | Linux (x64/arm64) |
|---|---|---|---|
| Node.js 20 / 22 / 24 | Supported (CI matrix) | Supported (CI matrix) | Supported (CI matrix) |
| Core P1–P11 gateway (`stdio`) | Supported | Supported | Supported |
| OS kernel sandbox | Seatbelt (`sandbox-exec`) | **Unavailable** (fails closed on `required`) | `bubblewrap` / Landlock |
| Kernel `O_NOFOLLOW` | Supported | **Unavailable** (fallback checks) | Supported |
| Path normalization | `/tmp`, `/var`, `/etc` → `/private/*` | Drive-letter & case-insensitive | POSIX canonical |
| Process observer | `ps` | CIM / PowerShell / WMIC | `ps` |
| Desktop loopback UI (`pincullis desktop`) | Supported | Supported | Supported |
| Electron shell config (`desktop/electron/`) | Configured | Configured | Configured |
| Packaging config (`electron-builder.yml`) | `.dmg` / `.zip` | NSIS `.exe` / portable | `AppImage` / `deb` |
| Code signing / notarization | **Not configured** | **Not configured** | **Not configured** |
| System tray / menu bar | Implemented (`Tray`) | Implemented (`Tray`) | Implemented (`Tray`) |

## MCP Transport Support

| Transport | Gateway Enforcement | Status |
|---|---|---|
| `stdio` | Full P1–P11 + approvals + semantic enforcement | **SUPPORTED** |
| `streamable-http` | Enforced via `pincullis proxy-http` (`StreamableHttpMcpGateway`) | **SUPPORTED (via gateway)**; direct external URLs stay `UNPROTECTED` |
| `sse` | Enforced via `pincullis proxy-sse` (`LegacySseMcpGateway`) | **SUPPORTED (via gateway)**; direct external URLs stay `UNPROTECTED` |

## Built-in IDE Adapters

- Google Antigravity (`antigravity`)
- Cursor (`cursor`)
- Claude Desktop (`claude-desktop`)
- Visual Studio Code (`vscode`)
- Custom MCP Client (`custom`)

## CI Validation Note

Passing tests on macOS do **not** serve as evidence for Windows or Linux runtime behavior. Windows and Linux validation runs in `.github/workflows/ci.yml` across all 9 OS × Node combinations. Electron binary installers (`dist:mac`, `dist:win`, `dist:linux`) are configured and statically verified via `npm run verify:desktop`; full binary installer builds are not executed in the core Node-only CI job because `desktop/` keeps Electron dependencies isolated from root `package.json`.
