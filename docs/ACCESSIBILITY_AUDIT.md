# Pincullis Desktop Accessibility Audit (`LIM-15`)

**Audit date:** 2026-12-30  
**Target standard:** WCAG 2.2 AA (where applicable to a desktop Electron application)  
**Test environment:** macOS Apple Silicon (`darwin/arm64`), Electron `45.8.2` (Chromium), Node `24.24.0`, packaged `Pincullis Desktop-0.1.0-arm64.dmg`

---

## 1. Status Summary

| Category | Status | Evidence |
|---|---|---|
| Automated static WCAG 2.2 AA checks (landmarks, contrast, reduced motion, media queries) | **PASSED** | `test/p12-ui-accessibility.test.ts` (`2/2` tests) |
| Automated packaged Chromium DOM/keyboard/focus-trap/live-region audit | **PASSED** | `Pincullis Desktop-0.1.0-arm64.dmg --smoke-test` (`accessibilityAudit.ok: true`) |
| **macOS VoiceOver** manual human auditory session | **PENDING** | Not performed in automated agent environment |
| **Windows Narrator** manual human auditory session | **PENDING** | Not performed in automated agent environment |
| **NVDA** manual human auditory session | **PENDING** | Not performed in automated agent environment |

> **Honest disclosure:** Automated DOM, ARIA, contrast, and Chromium focus-trap tests do **not** replace manual human screen-reader sessions. `LIM-15` therefore remains **`PARTIALLY_RESOLVED`** until manual audits with VoiceOver, Narrator, and NVDA are executed and recorded.

---

## 2. Defects Found & Fixed (`A11Y-01` – `A11Y-06`)

| ID | Severity | Issue Found | Fix Implemented | Files |
|---|---|---|---|---|
| `A11Y-01` | **High** | `#view-body` carried `aria-live="polite"`, risking noisy full-page re-announcements on every navigation/refresh | Changed `#view-body` to `role="tabpanel"` and added dedicated visually-hidden `#sr-announcer` (`role="status" aria-live="polite" aria-atomic="true"`) and `#sr-alert-announcer` (`role="alert" aria-live="assertive" aria-atomic="true"`) | `desktop/ui/index.html`, `desktop/ui/src/app.ts` |
| `A11Y-02` | **High** | Modals (`#modal-root`) and lifecycle overlay (`#lifecycle-overlay`) lacked keyboard `Tab`/`Shift+Tab` focus trapping and background `inert`/`aria-hidden` isolation | Implemented `attachFocusTrap()` and `setBackgroundInert(true/false)` on both modal and lifecycle overlays, preserving focus restoration to `lastFocusedBeforeModal` on close/`Escape` | `desktop/ui/src/app.ts` |
| `A11Y-03` | **Medium** | Sidebar `role="tablist"` lacked roving `tabindex`, `aria-controls`, `aria-labelledby` linkage, and `Home`/`End` navigation | Added `id="tab-<view>"`, roving `tabindex` (`0` active / `-1` inactive), `aria-controls="view-body"`, dynamic `aria-labelledby`, and `Home`/`End` keyboard handlers | `desktop/ui/src/app.ts` |
| `A11Y-04` | **Medium** | Data table header cells lacked explicit `scope="col"` attributes | Updated all `16` table headers across all control-center views to `<th scope="col">` | `desktop/ui/src/app.ts` |
| `A11Y-05` | **Low** | No `.sr-only` utility class, `@media (forced-colors: active)` high-contrast support, or appbar wrap rules for 200% zoom reflow | Added `.sr-only`, `@media (forced-colors: active)` rules, and `.appbar` flex-wrap reflow | `desktop/ui/styles.css` |
| `A11Y-06` | **Low** | Lifecycle error notices lacked `role="alert"` | Added `role="alert"` to fail-closed error banners and routed error toasts through `#sr-alert-announcer` | `desktop/ui/src/app.ts` |

---

## 3. Packaged Chromium `accessibilityAudit` Evidence (`arm64` DMG)

Executed against the installed `Pincullis Desktop.app` copied from `Pincullis Desktop-0.1.0-arm64.dmg` with restricted `PATH=/usr/bin:/bin`:

```json
{
  "ok": true,
  "hasSkipLink": true,
  "hasSrPolite": true,
  "hasSrAssertive": true,
  "tablistRole": true,
  "rovingOk": true,
  "homeEndOk": true,
  "missingThScope": 0,
  "unlabeledInputs": 0,
  "backgroundInertOk": true,
  "modalTrapOk": true,
  "escapeRestoreOk": true,
  "themeToggleOk": true
}
```

## 4. Verified Contrast Ratios (Dark & Light Palettes)

Mathematical contrast ratios verified in `test/p12-ui-accessibility.test.ts` (all `>= 4.5:1`):
- **Dark theme:** Primary text `#eef4ff` on `#070c16`, muted `#a9bad6` on `#10192b`, ok `#4ade80` on `#0f291c`, warn `#fbbf24` on `#2a1f08`, danger `#f87171` on `#31121a`, primary button `#ffffff` on `#1d4ed8`.
- **Light theme:** Primary text `#0f172a` on `#f1f5fb`, muted `#334155` on `#ffffff`, ok `#166534` on `#dcfce7`, warn `#92400e` on `#fef3c7`, danger `#991b1b` on `#fee2e2`, primary button `#ffffff` on `#1d4ed8`.

---

## 5. Pending Manual Screen-Reader Test Checklist

Before marking `LIM-15` as `RESOLVED`, complete and record these manual workflows with **macOS VoiceOver**, **Windows Narrator**, and **NVDA**:

1. Navigate across all 15 sidebar tabs using `ArrowUp`/`ArrowDown`/`Home`/`End` and confirm spoken tab names, selected state, and panel announcement.
2. Open Notifications, Add MCP Server, and Emergency Shutdown dialogs; verify focus stays trapped, background cannot be traversed by virtual cursor, and `Escape` restores focus to the trigger button.
3. Trigger a live security event/toast and verify polite vs. assertive announcements do not interrupt typing.
4. Test continuous typing, validation errors, and form labels in MCP Server Registry and Settings.
5. Verify dark mode, light mode, OS high-contrast / Forced Colors mode, and 200% browser zoom reflow without clipping.
