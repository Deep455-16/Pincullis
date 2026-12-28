# P8 Architecture

P8 is implemented as an additive module behind the Pincullis manifest:

- `src/p8.ts`: P8 schemas, trust ranking, HMAC-SHA256 authentication,
  replay detection, explicit allow/deny authorization, and hash-chained audit
  records.
- `src/manifest.ts`: strict P8 manifest parsing.
- `src/proxy.ts`: P8 startup verification and request/tool-list enforcement.

The P8 check precedes P1-P7 tool forwarding and is not permitted to relax P6/P7
decisions. In `enforce`, missing identities, invalid authentication, trust
deficits, unmatched allow rules, and deny matches fail closed. In `monitor`,
decisions are recorded but enforcement is not applied. P8 `off` preserves P7
behavior.

Identity is process-context based for cross-platform stdio gateways:
`identity_env` and `token_env` are read from Pincullis' environment. A
deployment may set these only through a trusted launcher or platform credential
integration. Pincullis never exports secret values or raw environment variables
to audit records.

P8 audit is a separate hash chain in `pincullis.p8.audit.jsonl`. Existing P6/P7
audit and detection logs remain intact. P8 startup and audit append failures
fail closed.

## Remediation architecture boundaries

- Authorization evaluates all applicable rules; explicit deny matches override allow matches. Allow-rule selection is deterministic (more-specific tool patterns before wildcards), and applicable allow trust minima must be met.
- Authentication verification and nonce consumption are separate operations. Tool-list requests verify but do not consume; call enforcement consumes synchronously and therefore blocks same-process concurrent duplicate use.
- P8 audit records are HMAC-authenticated with a configured environment key rather than a source-code key. Startup verifies existing chains and probes append usability. Cross-process append serialization and privileged-host key protection are deployment responsibilities not claimed by this implementation.
- P8 environment names are reserved and filtered from upstream environments. Pincullis' process environment is a trusted-launcher boundary; native per-MCP-client/session identity and distributed replay coordination are not provided.
