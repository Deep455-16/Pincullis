# P8 Implementation and Acceptance

## Implemented

- Strict P8 manifest schemas for modes, identities, trust levels, and permission rules.
- HMAC-SHA256 authentication with bounded timestamps and process-local replay
  detection.
- Explicit allow/deny authorization and trust minimum checks.
- Separate hash-chained identity-aware P8 audit log.
- P8 gateway integration for tool calls and enforced tool-list filtering.
- Unit adversarial coverage for spoofing, invalid/expired/missing auth, replay,
  deny precedence, and tampered audit logs.

## Acceptance criteria

P8 passes only when native macOS, Linux, and Windows validation demonstrates:

1. Valid configured identity and token is allowed only by matching policy.
2. Unknown/spoofed/missing identities and invalid or replayed tokens fail closed.
3. Deny rules override allow rules and trust minima are enforced.
4. P8 audit records contain identity attribution and decision integrity without
   authentication secrets or argument values.
5. P1-P7 suites pass unchanged.
6. P8 CI jobs execute on native macOS, Linux, and Windows runners.

Native CI and local P7/P8 statuses must be recorded separately; NOT RUN is not
reported as PASS.

## Testing

Run P8 unit tests locally with `npm test -- --run test/p8.test.ts` (the
repository's Vitest invocation may require the normal build wrapper). The CI
workflow should execute P8 tests and P1-P7 suites on native runners.

## Remediation status and limitations

Implemented now include global deny precedence, replay-safe tool-list authorization, configured audit authentication keys, P8 credential isolation, strict duplicate/permission schema validation, and startup audit usability checks. Tests cover key missing/tampering, replay/tool-list behavior, overlap precedence, trust deficits, schema rejection and upstream credential filtering where available.

Not implemented: distributed replay coordination across gateway processes, authenticated native transport/session identities, privileged-host compromise resistance, and a cross-process audit-write lock. These remain explicit deployment limitations rather than P8 guarantees.
