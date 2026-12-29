# Privacy, Ethical Security UX & Accessibility

## Privacy Principles

- **Zero undisclosed telemetry**: Pincullis transmits nothing externally by default.
- **Local-first storage**: Registry, policies, audit logs, secret vault, and backups live locally with owner-only permissions (`0700` dirs / `0600` files).
- **Secret isolation**: Literal env secrets can be moved out of IDE JSON configs into `<stateDir>/secrets/` via `isolateCredentialsFromConfig()`.
- **Opt-in SIEM export**: Disabled by default; redacts secrets before transmission; reports delivery strictly on confirmed HTTP 2xx.

## Accessibility (WCAG 2.2 AA Targets)

Verified in `test/p12-ui-accessibility.test.ts`:
- Skip-to-content link, semantic landmarks, `role="tablist"`, `role="dialog"`, `aria-modal="true"`.
- Keyboard navigation: `Escape` closes modals with focus restoration; Arrow Up/Down navigates sidebar tabs.
- Non-color status indicators: every status badge pairs a symbol (`✓`, `▲`, `✕`, `?`) with text.
- Contrast ratios >= 4.5:1 verified mathematically across Dark and Light palettes.
- `prefers-reduced-motion: reduce` and responsive `@media (max-width: 860px)` layout with collapsible menu.
- Live `System` theme tracking via `prefers-color-scheme`.

> Note: Automated checks do not substitute for full manual screen-reader audits (VoiceOver, NVDA, Narrator).
