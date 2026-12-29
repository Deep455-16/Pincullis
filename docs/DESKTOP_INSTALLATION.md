# Pincullis Desktop Installation Guide

Pincullis Desktop provides a unified MCP security control center for **macOS** and **Windows** (with Linux architectural and AppImage/deb packaging support).

## Launching Today (from Repository)

Requirements: Node.js 20, 22, or 24.

```sh
npm ci --engine-strict
npm run build
node dist/cli.js desktop
```

This starts an authenticated, **loopback-only** (`127.0.0.1`) management server and serves the compiled desktop UI.

## Electron Desktop Shell

To run or package the Electron desktop application (`desktop/`):

```sh
cd desktop
npm install
npm run start
```

## Packaging Targets

Configured in `desktop/electron-builder.yml`:

### macOS
- Targets: `.dmg` and `.zip` (`arm64` and `x64`).
- Hardened runtime enabled with `desktop/build/entitlements.mac.plist`.
- Signing and notarization are **not** preconfigured in this repository; unsigned local builds are reported honestly as unsigned in Settings.

```sh
cd desktop && npm run dist:mac
```

### Windows
- Targets: NSIS installer (`.exe`, per-user by default) and portable (`x64`).
- Note: OS-level process sandboxing and kernel `O_NOFOLLOW` are unavailable on Windows; Pincullis reports this honestly in System Check and Gateway views.

```sh
cd desktop && npm run dist:win
```

### Linux
- Targets: `AppImage` and `deb`.

```sh
cd desktop && npm run dist:linux
```

## Verifying Packaging Configuration

Run from repository root:

```sh
npm run verify:desktop
```

## Update Verification Architecture

Desktop updates use Ed25519 signature verification (`pincullis.desktop.update/1`), semver anti-downgrade checks, platform/architecture matching, minimum engine compatibility checks, and SHA-256 artifact digests. Unverified update manifests are rejected. Automatic network update checks remain disabled until a trusted release public key is configured.
