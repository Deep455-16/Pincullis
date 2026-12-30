# Pincullis Release Security, Code Signing & Signed Updates

This document defines the release security architecture for **Pincullis Desktop** (covering `LIM-09` and `LIM-10`).

---

## 1. Current Release Classification

Until production certificates and an Ed25519 release-update signing key are provisioned in protected GitHub Actions secrets:

- Desktop installers built from `main` are **`UNSIGNED_DEVELOPMENT_PRE_RELEASE`** artifacts.
- Automatic network updates remain **disabled by default** (`autoUpdateEnabled: false`).
- End users must verify download SHA-256 checksums against `SHA256SUMS.txt`.
- Production `release` workflow events pass `--require-signed` to `desktop/scripts/verify-signing.mjs`, failing closed if signing credentials or valid signatures are absent.

---

## 2. Code Signing & Notarization (`LIM-09`)

### macOS Requirements

| GitHub Secret | Purpose |
|---|---|
| `MAC_CSC_LINK` | Base64-encoded `.p12` **Developer ID Application** certificate |
| `MAC_CSC_KEY_PASSWORD` | Password for the `.p12` archive |
| `APPLE_ID` | Apple Developer account email for notarization |
| `APPLE_APP_SPECIFIC_PASSWORD` | App-specific password for `notarytool` |
| `APPLE_TEAM_ID` | 10-character Apple Developer Team ID |

Configuration in `desktop/electron-builder.yml`:
- `hardenedRuntime: true`
- `timestamp: http://timestamp.apple.com/ts01` (secure RFC 3161 timestamping)
- Minimal entitlements in `desktop/build/entitlements.mac.plist` (`allow-jit: true`, `allow-unsigned-executable-memory: false`, `disable-library-validation: false`)

Post-packaging verification (`node desktop/scripts/verify-signing.mjs --verify desktop/release --require-signed`):
- `codesign --verify --deep --strict --verbose=2`
- Confirms Hardened Runtime flag and `Timestamp=` presence
- `spctl --assess --type open --context context:primary-signature -v` on `.dmg`
- `xcrun stapler validate` on `.dmg`

### Windows Requirements

| GitHub Secret | Purpose |
|---|---|
| `WIN_CSC_LINK` | Base64-encoded `.pfx` Authenticode code-signing certificate (EV recommended) |
| `WIN_CSC_KEY_PASSWORD` | Password for the `.pfx` archive |

Configuration in `desktop/electron-builder.yml`:
- `verifyUpdateCodeSignature: true`
- `signtoolOptions.rfc3161TimeStampServer: http://timestamp.digicert.com`
- `signtoolOptions.signingHashAlgorithms: [sha256]`

Post-packaging verification:
- PowerShell `Get-AuthenticodeSignature` checks `Status == Valid`, publisher `Subject`, `Thumbprint`, and `TimeStamperCertificate` presence on **both** the NSIS Setup EXE and the Portable EXE.

### Linux Integrity

- AppImage and `.deb` packages ship with `SHA256SUMS.txt` and Ed25519-signed update manifests.

---

## 3. Ed25519 Signed Update System (`LIM-10`)

Pincullis implements an independent Ed25519 manifest & artifact verification engine (`src/p12/updates.ts`) rather than relying solely on `electron-updater` defaults:

- **Domain separation:** Signatures cover `pincullis.desktop.update/1\n<canonical-json-payload>`.
- **Artifact integrity:** Checks both `sha256` (constant-time `safeEqualHex`) and `artifactBytes` before staging.
- **Metadata binding:** Binds releases to `version`, `minEngineVersion`, `platform`, `arch`, `channel` (`stable` | `beta` | `canary` | `dev`), `keyId`, `sequence`, and `expiresAt`.
- **Anti-rollback & replay protection:** `UpdateStateStore` (`<stateDir>/update-state.json`, `0600` atomic `O_NOFOLLOW`) tracks `highestSeenVersion`, `highestSeenSequence`, canonical `appliedManifestHashes`, and `revokedKeyIds`. Tampered or corrupted state fails closed.
- **Test-key isolation:** Manifests marked `isTestManifest: true` (and keys marked `isTestKey: true`) are rejected unless `allowTestKeys: true` (`--allow-test-keys`) is explicitly passed.
- **No unsigned fallback:** Missing key, invalid signature, expired metadata, downgrade, or tampered artifact always fails closed.

### `electron-updater` Security Limitations

- Standard `electron-updater` SHA-512 checks do not independently enforce Ed25519 metadata signatures, monotonic sequence anti-rollback, channel pinning, or revoked-key tracking. Pincullis therefore keeps `publish: null` in `electron-builder.yml` and gates all staging through `verifyUpdatePackage()`.

### Generating & Verifying Signed Manifests

```bash
# Generate (requires Ed25519 private key strictly in env / protected CI secret)
PINCULLIS_RELEASE_SIGNING_KEY="$(cat private.pem)" node desktop/scripts/generate-update-manifest.mjs \
  --artifact desktop/release/Pincullis-0.2.0-arm64.dmg \
  --version 0.2.0 \
  --url https://github.com/Deep455-16/Pincullis/releases/download/v0.2.0/Pincullis-0.2.0-arm64.dmg \
  --platform darwin --arch arm64 --channel stable --key-id rel-2026-q4 --sequence 2 --expires-hours 168 \
  --out update-manifest.json

# Verify (production mode rejects --test-key manifests automatically)
PINCULLIS_UPDATE_PUBLIC_KEY="$(cat public.pem)" node desktop/scripts/verify-update-manifest.mjs \
  --manifest update-manifest.json \
  --artifact desktop/release/Pincullis-0.2.0-arm64.dmg \
  --channel stable --platform darwin --arch arm64
```

---

## 4. Certificate & Key Rotation / Revocation Runbook

1. **Routine rotation (planned):**
   - Generate the new Ed25519 key pair (or renew Developer ID / Authenticode cert) offline on a hardware-backed or ephemeral secure workstation.
   - Store only the new private key in protected GitHub Actions environment secrets (`release` approval gate).
   - Add the new public key as `status: "active"` in `UpdateTrustStore` while keeping the old key as `status: "retiring"` for one transition release.
   - Ship the transition release signed by the retiring key so clients acquire the new public key; sign subsequent releases with the new key, then mark the old key `status: "revoked"`.
2. **Emergency revocation (compromise):**
   - Immediately remove compromised secrets from GitHub Actions and revoke the Developer ID / Authenticode certificate with Apple / the CA.
   - Append the compromised `keyId` to `revokedKeyIds` in `UpdateTrustStore` and client `UpdateStateStore` (`stateStore.revokeKey(keyId)`).
   - Ship an emergency patch signed by the backup active key or instruct users to verify out-of-band SHA-256 checksums.
   - Audit all release artifacts published after the suspected compromise window.
