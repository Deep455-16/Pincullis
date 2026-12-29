# P12 Developer Guide

## Module Architecture

- `src/p12/types.ts`: Strict Zod schemas, `DESKTOP_API_VERSION`, `DesktopBackendError`, `ALLOWED_DESKTOP_METHODS`.
- `src/p12/adapters.ts`: `AgentAdapter` interface and `AgentAdapterRegistry` (Antigravity, Cursor, Claude Desktop, VS Code, Custom).
- `src/p12/transports.ts`: `McpTransportAdapter` interface and `TransportRegistry` (`stdio`, `streamable-http`, `sse`, `unknown`).
- `src/p12/mcp.ts`: 9-category inference, JSON/YAML config import, `DesktopStateStore`.
- `src/p12/policy-editor.ts`: 5 presets, conflict/safety validation, `PolicyHistoryStore` with SHA-256 snapshots.
- `src/p12/gateway.ts`: `GatewaySupervisor` (stale PID detection, bounded restarts, fail-closed crash state).
- `src/p12/verify.ts`: 4-state evidence-based protection verifier.
- `src/p12/monitoring.ts`: Security event aggregation, audit chain verification, evidence export.
- `src/p12/updates.ts`: Ed25519 update manifest & SHA-256 artifact verifier.
- `src/p12/backend.ts`: `PincullisDesktopBackend` typed management facade.
- `src/p12/server.ts`: Loopback-only (`127.0.0.1`) authenticated HTTP JSON-RPC server.
- `desktop/ui/`: Strict TypeScript web UI (8 views + 9-step First-Run Wizard).
- `desktop/electron/`: Hardened Electron main process (`main.mjs`), `preload.cjs`, tray/menu bar.

## Adding a New IDE Adapter

Implement `AgentAdapter` (or pass a `CustomAgentDefinition` to `AgentAdapterRegistry.registerCustomAgent()`). Always delegate migration preview, activation, and rollback to `src/protect.ts`.

## Adding a New MCP Transport Adapter

Implement `McpTransportAdapter` and register it in `TransportRegistry`. Never set `supportedForProtection = true` until full request/response enforcement, authentication, TLS verification, and security regression tests are complete.

## Build, Lint & Test Commands

```sh
npm run lint            # Strict TS lint on src/ and desktop/ui/src/
npm run build           # Compile core engine (dist/) and desktop UI (desktop/ui/dist/)
npm run verify:desktop  # Verify packaging config, UI bundle, and Electron security invariants
npm test                # Full P1-P12 Vitest suite
npm run redteam         # 72-case adversarial red-team suite
```
