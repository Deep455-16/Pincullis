# Remote MCP Transports & Interactive Approval Workflows

## Streamable HTTP & Legacy SSE Gateways

Implemented in `src/p12/remote-gateway.ts` (distinct from P9 coordinator HTTP):

```sh
pincullis proxy-http -m pincullis.yaml -s my-remote --upstream https://mcp.example.com/mcp
pincullis proxy-sse  -m pincullis.yaml -s my-sse    --upstream https://mcp.example.com/sse
```

Security guarantees:
- Loopback-only (`127.0.0.1`) bind with 256-bit ephemeral Bearer authentication.
- Upstream URLs must use `https://` on non-loopback hosts (no URL-embedded credentials).
- Enforces `default: deny`, live tool-definition pinning (`checkTool`), authoritative `decide()` policy + semantic rules, and `O_NOFOLLOW` audit logging.
- Fails closed on upstream error/timeout; never falls back to direct upstream connections.
- Direct external HTTP/SSE endpoints in IDE configs remain classified `UNPROTECTED`.

## Call-Holding Interactive Approvals

Add `approval` to any tool in `pincullis.yaml`:

```yaml
approval:
  required: true
  timeout_ms: 30000
  reason: "Confirm production deployment"
```

- Holds the tool call in `ApprovalBroker` (`src/p12/approvals.ts`) and displays it in **Alerts**.
- Single-use and bound to `requestHash` computed from trusted gateway context.
- Defaults to **DENY** on timeout.
- Fails closed (`approval.unavailable`) if no approval broker is attached (`PINCULLIS_APPROVAL_URL` / `PINCULLIS_APPROVAL_TOKEN`).
