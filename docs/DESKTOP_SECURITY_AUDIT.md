# Pincullis Complete Platform Hardening & Desktop Security Audit

**Audit date:** 2026-12-29  
**Host platform:** macOS Apple Silicon (`darwin/arm64`, Node `24.24.0`)  
**Starting baseline commit:** `132bd60adf708fc365ba969f3deea7798b699373` (`main`)

This document records the structured vulnerability register, remediation evidence, live platform verification, packaged Electron `45.8.2` `arm64` smoke test, dependency audit results, and remaining honest limitations.

---

## 1. Initial vs. Post-Remediation Live Baseline (`darwin/arm64`)

| Metric | Before Remediation | After Remediation |
|---|---|---|
| Global Protection Gate | `PARTIALLY_PROTECTED` | `PROTECTED` (`12/12` criteria `pass`) |
| `pincullis_p1_test` | `PARTIALLY_PROTECTED` (`liveVerified: false`, `lock v1`) | `PROTECTED` (`liveVerified: true`, `8/8` checks `pass`, `lock v1` disclosed) |
| `filesystem-pincullis` | `PARTIALLY_PROTECTED` (`liveVerified: false`, `lock v2`) | `PROTECTED` (`liveVerified: true`, `8/8` checks `pass`, `lock v2`) |
| Central Registry | `v0 · 0 server(s) · 0 integration(s)` | `v1 · 2 server(s) · 2 integration(s) · 0 conflict(s)` (`0600`) |
| Drift Check (`/pincullis drift`) | `0` tracked baselines (blind spot) | `0 of 2 baselined integration(s) with drift or conflict` (canonical SHA-256) |
| SHA-256 Tool Pins (`tool-pins.json`) | `0` pins | `36` pins (`18` + `18`), `storeIntegrityOk: true`, `0600` |
| Bypass Posture | `MODERATE` (untracked ephemeral `/tmp` risk) | `MODERATE` (`2` findings explicitly flagging `/tmp` test fixtures) |
| Diagnostics (CLI/Node mode) | `overall=degraded` (`electron-main: unknown`, `update-subsystem: warn`) | `overall=healthy` (`electron-main: not-applicable`, `update-subsystem: unsupported`) |
| Electron Runtime | `^35.0.0` (`45` High Electron advisories + `extract-zip` High) | `^45.8.2` (`0` Electron runtime vulnerabilities) |
| Root Prod Dependencies (`npm audit --omit=dev`) | `0` vulnerabilities | `0` vulnerabilities |

> **Test-fixture disclosure:** Both Antigravity entries in `~/.gemini/config/mcp_config.json` (`pincullis_p1_test` → `/tmp/pincullis-antigravity-p1/pincullis.yaml` and `filesystem-pincullis` → `/tmp/pincullis-live-test/pincullis.yaml`) are **preserved live-test fixtures**, not migrated or deleted. They are now explicitly flagged by `inspectMcpServerSecurity()` and `assessBypassPosture()` as ephemeral `/tmp` paths. Use `migrateManifestToStateDir()` with explicit confirmation to relocate persistent production manifests into an owner-only (`0700`/`0600`) state directory.

---

## 2. Vulnerability & Finding Register (`VULN-01` – `VULN-13`)

| ID | Component | Severity | Root Cause | Fix Implemented | Regression Test / Evidence | Status | Residual Limitation |
|---|---|---|---|---|---|---|---|
| `VULN-01` | `desktop/electron/main.mjs` | **High** | IPC handlers (`pincullis:status`, `reinitialize`, `invoke`) did not verify `event.sender` / `event.senderFrame` origin; `will-navigate` accepted any `file://` URL without checking exact `trustedIndexUrl`, missing `will-redirect` & `will-attach-webview` guards and default-deny permission handlers. | Added `assertTrustedIpcSender(event)`, exact `trustedIndexUrl` guards on `will-navigate` & `will-redirect`, `will-attach-webview` deny, default-deny `setPermissionRequestHandler` / `setPermissionCheckHandler`, and `allowRunningInsecureContent: false`, `webviewTag: false`, `navigateOnDragDrop: false`. | `test/p12-hardening-audit.test.ts` (#1), `verify-package-config.mjs`, packaged macOS `arm64` smoke test | **RESOLVED** | Non-fatal Electron 45 deprecation warning on positional `console-message` args |
| `VULN-02` | `desktop/electron/ipc-dispatcher.mjs` | **Medium** | `validateJsonSafe()` limited nesting depth/array length but did not bound cumulative payload byte size or object key count. | Exported `MAX_IPC_PAYLOAD_BYTES` (`1 MiB`) and `MAX_IPC_OBJECT_KEYS` (`1000`); throws `PAYLOAD_TOO_LARGE` / `INVALID_REQUEST`. | `test/p12-hardening-audit.test.ts` (#2), packaged smoke test `securityAudit.oversizedRejected: true` | **RESOLVED** | None |
| `VULN-03` | `src/p12/server.ts` | **High** | `serveStatic()` used `target.startsWith(this.uiDir)` without trailing path separator or `realpathSync()`/`lstatSync()`, risking sibling-prefix traversal & symlink escape; `Origin` check accepted any loopback port and `Origin: null` on POST; `/api/approvals/request` lacked strict Zod validation; 500 errors lacked `redactSecrets()`; CSP allowed `'unsafe-inline'`. | Added `realpathSync` + `lstatSync` regular-file checks with `realUiDir + sep`, `boundPort`-exact Origin check blocking `Origin: null` on state-changing methods, strict Zod schema for `/api/approvals/request`, `redactSecrets()` on 500 messages, and `style-src 'self'` CSP. | `test/p12-hardening-audit.test.ts` (#3), `test/p12-desktop-shell.test.ts` | **RESOLVED** | None |
| `VULN-04` | `desktop/ui/index.html`, `styles.css`, `src/app.ts` | **Medium** | Missing CSP meta tag in `index.html` and inline `style="..."` attributes in `app.ts`. | Added strict `<meta http-equiv="Content-Security-Policy">` without `'unsafe-inline'` and replaced all inline styles with utility classes in `styles.css`. | `test/p12-hardening-audit.test.ts` (#1), `test/p12-ui-accessibility.test.ts`, packaged smoke test `securityAudit.hasCspMeta: true` | **RESOLVED** | None |
| `VULN-05` | `src/p12/registry.ts`, `backend.ts`, `types.ts`, `preload.cjs` | **High** | Central registry started empty (`v0 · 0 integrations`) for pre-existing IDE configs, leaving `/pincullis drift` blind without baselines; raw byte hashing risked false positives on formatting changes. | Added `extractCanonicalConfigFingerprint()` (stores SHA-256 of env values, never raw secrets), non-destructive `reconcileDiscovered()`, granular `driftDetails` (`wrapper-removed`, `command-modified`, `args-modified`, `env-modified`, `cwd-modified`, `endpoint-modified`, `server-removed`, `external-server-added`, `config-deleted`), and `reconcileRegistry` RPC (exact `65`-method 1:1 parity). Auto-reconciles on `discoverAgents()`. | `test/p12-hardening-audit.test.ts` (#5), `test/p12-central-registry.test.ts`, live `reconcile` & `drift` verification | **RESOLVED** | Clients must reload/restart to pick up synced configs (`LIM-01`) |
| `VULN-06` | `src/lock.ts`, `verify.ts`, `backend.ts`, `approvals.ts`, `protection-gate.ts` | **High** | Desktop `tool-pins.json` had `0` pins even for lock-verified servers; `backend.ts` hashed partial `{ required, keys }` summaries instead of full `inputSchema` & `annotations`; `ApprovalBroker.decide()` did not reject mismatched `toolDefinitionHash` or post-expiry timer jitter; `evaluateProtectionGates()` did not consume `toolReports`. | Added `verifyWithTools()`, preserved full `inputSchema`/`annotations`, bootstrapped Desktop pins ONLY for `NEW` tools matching verified `pincullis.lock.json` hashes (never auto-approving `MODIFIED`), invalidated approvals and downgraded gate to `BLOCKED` on modified/tampered pins, and enforced `expectedToolDefinitionHash` + expiry checks in `decide()`. | `test/p12-hardening-audit.test.ts` (#6), `test/p12-tool-integrity.test.ts`, live verification (`36` pins) | **RESOLVED** | Matching hash proves immutability, not inherent safety (`LIM-16`) |
| `VULN-07` | `src/p12/security-inspector.ts`, `bypass-mitigation.ts` | **Medium** | Ephemeral `/tmp` manifests, registry `wrapper-removed` drift, and unmanaged running MCP processes were not flagged; no safe migration helper existed. | Added `isEphemeralTempPath()` (including macOS `realpathSync(tmpdir())`), `bypass.wrapper-removed`, optional unmanaged process check (non-destructive), and `migrateManifestToStateDir()` (`0700`/`0600` atomic `O_NOFOLLOW`, requires `confirm: true`). | `test/p12-hardening-audit.test.ts` (#7), live `threats` output (`2` `/tmp` findings) | **PARTIALLY RESOLVED** | Shared OS user can still launch local binaries directly (`LIM-07`) |
| `VULN-08` | `src/p12/protection-gate.ts` | **Low** | CLI/Node diagnostics reported `electron-main: unknown` and `update-subsystem: warn`, inflating `overall=degraded` even when no fault existed. | Added `not-applicable` and `unsupported` subsystem statuses; `electron-main` is `not-applicable` outside Electron and `update-subsystem` is `unsupported` without `PINCULLIS_UPDATE_PUBLIC_KEY`. | `test/p12-hardening-audit.test.ts` (#7), live `diagnostics` (`overall=healthy`) | **RESOLVED** | Automatic signed updates still require release signing key (`LIM-10`) |
| `VULN-09` | `src/p12/skill-manager.ts` | **Low** | `/pincullis drift` gave no warning when `baselineCount === 0`; `diagnostics` returned exit code `1` on expected `degraded` states; no `reconcile` or `threats` intents existed. | Added `reconcile` and `threats` intents; `drift` reports `baselineCount`/`driftedCount` and warns when `0` baselines exist; `diagnostics` returns `ok: overallStatus !== "critical"`. | `test/p12-hardening-audit.test.ts` (#7), live CLI verification | **RESOLVED** | None |
| `VULN-10` | `desktop/package.json` | **High** | `electron@^35.0.0` carried 45 High advisories plus transitive `extract-zip` High. | Upgraded `electron` to `^45.8.2` (requires Node `>= 22.12.0` for desktop packaging; core engine remains Node 20+). Dropped Electron runtime advisories to **`0`**. | `npm --prefix desktop audit`, macOS `arm64` DMG build & smoke test (`electronVersion: "45.8.2"`) | **PARTIALLY RESOLVED** | `8` build-time dev-dependency advisories remain in `electron-builder` chain (`7` moderate, `1` high `tar`); `LIM-17` |
| `VULN-11` | `desktop/ui/src/app.ts` | **Low** | Several async click handlers lacked `try/catch`, risking unhandled promise rejections; `NOT-APPLICABLE`/`UNSUPPORTED` badges not explicitly listed. | Wrapped all unguarded async click handlers in `try/catch` with error toasts and added neutral badge handling. | `npm run lint`, `npm run build`, packaged macOS smoke test | **RESOLVED** | None |
| `VULN-12` | `src/p12/remote-gateway.ts` | **Medium** | Remote `StreamableHttpMcpGateway` & `LegacySseMcpGateway` lacked `Origin` header rejection, session-ID charset validation, and active session caps. | Added non-loopback/`null` `Origin` rejection (`403`), session-ID validation (preserving `403 INVALID_SESSION` for unknown valid-charset IDs and `400 INVALID_SESSION_ID` for malformed chars), and `MAX_REMOTE_SESSIONS = 256` cap (`429`). | `test/p12-hardening-audit.test.ts` (#4), `test/p12-remote-transports.test.ts` (`2/2`) | **RESOLVED** | Direct remote URLs bypass gateway unless routed (`LIM-02`/`LIM-03`) |
| `VULN-13` | `adapters.ts`, `registry.ts`, `bypass-mitigation.ts`, `mcp.ts`, `backend.ts` | **Medium** | Several external config/manifest reads used raw `readFileSync` instead of `safeReadFileNoFollow`. | Migrated config/manifest reads to `safeReadFileNoFollow(..., { allowDarwinSystemRoots: true, maxBytes: 5 * 1024 * 1024 })` with graceful `SafeFsError` handling in `adapters.ts`. | `test/p12-hardening-audit.test.ts`, full `npm test` + `72/72` red-team | **RESOLVED** | Windows lacks kernel `O_NOFOLLOW` (`LIM-06`) |

---

## 3. Packaged macOS `arm64` Electron `45.8.2` Smoke Test

Built with `CSC_IDENTITY_AUTO_DISCOVERY=false npm run stage:engine && electron-builder --mac dmg --arm64 --publish never`, mounted `Pincullis Desktop-0.1.0-arm64.dmg`, copied `Pincullis Desktop.app` to a clean temp install dir, ejected the DMG, and ran with minimal `PATH=/usr/bin:/bin`:

- `ok: true`, `isPackaged: true`, `electronVersion: "45.8.2"`, `nodeVersion: "24.24.0"`
- `dispatcherState: "READY"`, `systemCheckOk: true`, `gatewayHealthy: true`, `gatewayMonitorStartedAndStopped: true`, `registryLoaded: true`, `auditHealthy: true`, `cliSelfTestOk: true` (`exitCode: 0`)
- `navSectionCount: 15`, **`21/21` renderer IPC methods `ok: true`** (including `reconcileRegistry`)
- `securityAudit: { ok: true, hasCspMeta: true, sandboxIsolated: true, unknownRejected: true, oversizedRejected: true }`
- `typingTest.serversSearch` & `typingTest.eventsSearch`: `{ ok: true, sameNode: true, keptFocus: true, keptValue: true, pasteOk: true }`
- `rendererConsoleErrors: []`, `errors: []`, uninstall check `UNINSTALL_OK=true`
- **Signing:** Unsigned pre-release (`codeSigningConfigured: false`; `LIM-09`).

---

## 4. Dependency Audit Summary

- **Root engine (`npm audit --omit=dev`):** `0` vulnerabilities (`0` info, `0` low, `0` moderate, `0` high, `0` critical).
- **Desktop (`npm --prefix desktop audit`):** `0` Electron runtime vulnerabilities after upgrading `electron@^45.8.2`. Remaining `8` advisories (`7` moderate, `1` high `tar`) are confined to build-time `electron-builder` dev dependencies and are **not** bundled into `Resources/engine/node_modules` or `app.asar`.

---

## 5. Honest Remaining Limitations

- `LIM-06`: Windows kernel sandbox & `O_NOFOLLOW` unavailable.
- `LIM-07`: Direct upstream bypass remains possible under a shared OS user account.
- `LIM-09`: Apple Developer ID / Windows Authenticode signing & notarization require external certificates.
- `LIM-10`: Automatic network update checks remain disabled until release Ed25519 signing key is configured.
- `LIM-15`: Manual screen-reader audit (VoiceOver/NVDA) not yet completed.
- `LIM-16`: Static/heuristic inspection cannot guarantee universal prompt-injection prevention.
- `LIM-17`: Build-time `electron-builder` transitive dev advisories (`7` moderate, `1` high `tar`) remain until upstream `electron-builder` releases clean major updates.
