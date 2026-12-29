# P8 Specification: Identity-Aware Authorization and Trust Enforcement

P8 extends Pincullis' existing MCP gateway with optional, fail-closed identity,
authentication, authorization, trust, and identity-aware audit enforcement.
P8 is additive and P1-P7 behavior remains unchanged unless P8 is enabled.

## Scope

P8 establishes attribution for MCP invocations from Pincullis process identity
context. A client or agent supplies an identity and a short-lived signed
authentication token through environment variables; Pincullis verifies the token
against a configured secret environment variable, evaluates trust and tool
permissions, and records the decision.

## Configuration

```yaml
p8:
  mode: enforce
  identity_env: PINCULLIS_IDENTITY
  token_env: PINCULLIS_AUTH_TOKEN
  identities:
    - id: analyst
      secret_env: PINCULLIS_ANALYST_SECRET
      trust: verified
  permissions:
    - identity: analyst
      tools: ["read_file"]
      allow: ["read_file"]
      deny: ["delete_*"]
      trust_min: verified
```

Modes are `off`, `monitor`, and `enforce`. `monitor` authenticates and records
decisions but does not deny an invocation. `enforce` fails closed.

Authentication tokens use `base64url(timestamp).base64url(nonce).base64url(hmac)`
for the HMAC-SHA256 of `identity.timestamp.nonce`. The timestamp must be within
five minutes and nonces are accepted once per Pincullis process. HMAC secrets
are read only from environment variables named in the manifest and are never
recorded in logs or audit records.

## Trust

Supported levels are `untrusted`, `limited`, `verified`, and `privileged`.
Trust cannot be asserted by the caller; it is bound to the configured identity.
An identity's configured trust must meet `trust_min` on the matching permission
rule.

## Authorization

Each tool invocation is matched against explicit configured permission rules.
An identity rule or `*` wildcard may match. `deny` takes precedence over `allow`.
Tool matching supports exact names and trailing `*` wildcards. When no matching
allow rule exists, P8 denies in enforce mode. P8 never relaxes P1-P7 policy.

## Audit

P8 writes `pincullis.p8.audit.jsonl`. Records contain timestamps, identity,
tool, trust, decision, rule, and a hash-chain link. Authentication secrets,
argument values, and raw environment values are excluded. Startup refuses to
continue if the P8 audit chain is corrupt or tampered.

P8 audit appends are serialized with a PID-bearing exclusive lock file.
Lock/symlink/single-link failures fail closed. Concurrent gateway processes on
the same local audit file are supported; this is not a distributed database and
does not protect against privileged filesystem or process attackers.

Each append updates an authenticated local checkpoint. Deleting checkpointed
tail records is detected on the next P8 startup/audit. Replacing the entire log
and rebuilding both log/checkpoint requires possession of the audit key or a
privileged host attacker; P8 cannot detect that scenario. External immutable
logging or an anchored audit service is required for stronger non-repudiation.

Replay protection is process-local. Pincullis does not claim distributed replay
guarantees across replicas/processes. Multiple Pincullis gateway replicas can
accept the same token/nonce unless deployed with an external shared replay
backend, which P8 does not provide. Deployments requiring distributed replay
prevention must use a single gateway process or an external enforcement
boundary; P8 only guarantees replay detection within the process that observed
the nonce.

For the supported single-process deployment model, P8 holds an
`<audit>.instance.lock` file for the lifetime of the gateway process. A second
live gateway is rejected rather than being allowed to create an independent
replay store. A stale lock whose recorded PID is dead may be recovered. PID reuse
and lock-file deletion are fail-closed or unsupported rather than silently
treated as valid ownership: an apparently live unrelated PID is not stolen. This
is a local ownership guard, not an OS-supported lease or distributed lock.

## Fail-closed and cross-platform limits

Missing/invalid P8 configuration, missing identity or token context, unknown
identity, missing/invalid secret environment variables, clock-skew or replay
tokens, corrupt audit chains, and write failures deny P8 invocations. P8's
portable identity protocol is available on macOS, Linux, and Windows. Native
transport/session identity propagation outside process environment is not
provided: deployments requiring per-MCP-client transport identity must integrate
Pincullis' P8 context at the process boundary. Unsupported native credentials
must not be silently simulated.

## Remediation/security boundary (current implementation)

P8 additionally requires `audit_key_env` (default `PINCULLIS_P8_AUDIT_KEY`) to contain an authentication key of at least 32 characters. The key is configured outside the manifest and must be protected by the deployment. P8 startup fails closed if the key is missing, invalid, or the audit destination cannot be initialized/verified. The audit HMAC authenticates chaining against the configured key; it does not protect against an attacker who can obtain or modify that key, or against privileged local attackers who control the host and key store.

Tool-list authorization authenticates and evaluates P8 policy without consuming a nonce. A tool call consumes an authenticated nonce exactly once; repeated or concurrent use of the same nonce is replay-blocked. P8 process-local replay state does not itself provide distributed replay prevention across gateway processes.

P8 control variables (identity, token, configured audit key, and configured identity secret environment names) are reserved and are excluded from upstream `env_allow` and upstream process environments. Manifest servers that request reserved P8 variables fail configuration loading.
