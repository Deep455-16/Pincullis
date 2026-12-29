# Pincullis Desktop Installation Guide

Pincullis Desktop provides a unified, zero-terminal MCP security control center for **macOS**, **Windows**, and **Linux**.

End users installing a built desktop distribution follow:

**Download → Install → Open → Use**

No manual Node.js, npm, Electron, Git, Python, or terminal setup is required. The packaged application bundles a production-only Pincullis engine (`resources/engine/`), the `/pincullis` Skill Edition (`resources/engine/skill/pincullis/`), and runs its embedded CLI/gateway through Electron's runtime (`ELECTRON_RUN_AS_NODE=1`) without needing a global Node.js installation. For standalone Skill Edition installation without Desktop, see [SKILL_INSTALLATION.md](SKILL_INSTALLATION.md).

## Platform Installers

Configured in `desktop/electron-builder.yml` and built via `.github/workflows/desktop-installers.yml`:

### macOS (`arm64` and `x64`)
- Targets: `.dmg` and `.zip`.
- Install: Open the `.dmg`, drag **Pincullis Desktop** to **Applications**, then launch it.
- First-run: Guided setup wizard checks the system, discovers IDEs/MCP servers, previews policy/config changes, and verifies protection.
- Uninstall: Quit Pincullis Desktop and move `Pincullis Desktop.app` from **Applications** to Trash. Original IDE config backups under `.pincullis-backups/` are preserved so you can restore configs safely.
- Hardened runtime enabled with `desktop/build/entitlements.mac.plist`.
- Signing and notarization require repository secrets listed below. Unsigned builds trigger standard macOS Gatekeeper warnings and are reported honestly as unsigned.

### Windows (`x64`)
- Targets: NSIS installer (`*Setup*.exe`, per-user by default) and portable `.exe`.
- Install: Run the NSIS Setup `.exe`. It supports custom installation directories, creates a **Start Menu** shortcut, and offers a **Desktop** shortcut.
- Uninstall: Use **Settings → Apps → Installed apps → Pincullis Desktop → Uninstall**, or run `Uninstall Pincullis Desktop.exe` in the install folder.
- Note: OS-level process sandboxing and kernel `O_NOFOLLOW` are unavailable on Windows; Pincullis reports this honestly in System Check and Gateway views and fails closed under `sandbox.mode: "required"`.

### Linux (`x64`)
- Targets: `.AppImage` and `.deb`.
- Install (`.deb`): `sudo apt install ./pincullis-desktop_*.deb` (or double-click in your distribution's software installer).
- Uninstall (`.deb`): `sudo dpkg -r pincullis-desktop`.
- Portable (`.AppImage`): Mark executable (`chmod +x`) and run directly.

## Code Signing & Notarization Secrets (External Dependencies)

When the following GitHub Actions secrets are not configured, `.github/workflows/desktop-installers.yml` builds **unsigned development installers** and reports signing as unavailable:

| Platform | Required GitHub Actions Secrets | Purpose |
|---|---|---|
| macOS | `MAC_CSC_LINK`, `MAC_CSC_KEY_PASSWORD` | Apple Developer ID Application certificate (`.p12`, base64-encoded) & password |
| macOS | `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID` | Apple notarization credentials |
| Windows | `WIN_CSC_LINK`, `WIN_CSC_KEY_PASSWORD` | Windows Authenticode code-signing certificate (`.pfx`, base64-encoded) & password |

Linux `.AppImage`/`.deb` builds are currently unsigned; integrity is verified via `SHA256SUMS.txt`.

## Building Installers from Source (Maintainers Only)

Requirements: Node.js 20, 22, or 24.

```sh
npm ci --engine-strict
npm run build
npm run verify:desktop
cd desktop
npm install
# Stage production-only engine bundle (excludes dev deps & checks for hardcoded dev paths)
npm run stage:engine
# Build for your current OS (unsigned locally):
CSC_IDENTITY_AUTO_DISCOVERY=false npm run dist:mac    # macOS
CSC_IDENTITY_AUTO_DISCOVERY=false npm run dist:win    # Windows
npm run dist:linux                                    # Linux
```

Verify built artifacts and generate `SHA256SUMS.txt`:

```sh
node desktop/scripts/verify-installer.mjs desktop/release
```

Run the packaged zero-terminal smoke test (restricted `PATH`, backend + gateway + embedded CLI + hidden UI window + clean shutdown):

```sh
PATH=/usr/bin:/bin "/Applications/Pincullis Desktop.app/Contents/MacOS/Pincullis Desktop" \
  --smoke-test \
  --state-dir=/tmp/pincullis-smoke-state \
  --smoke-out=/tmp/smoke-report.json
```

## Launching Locally Without Packaging (Developers)

```sh
npm ci --engine-strict
npm run build
node dist/cli.js desktop
```

This starts an authenticated, **loopback-only** (`127.0.0.1`) management server and serves the compiled desktop UI.

## Update Verification Architecture

Desktop updates use Ed25519 signature verification (`pincullis.desktop.update/1`), semver anti-downgrade checks, platform/architecture matching, minimum engine compatibility checks, and SHA-256 artifact digests. Unverified update manifests are rejected. Automatic network update checks remain disabled until a trusted release public key is configured.
