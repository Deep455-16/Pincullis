import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { join } from "node:path";
import type { Lock } from "../lock.js";
import { checkTool, readLock } from "../lock.js";
import type { Manifest } from "../manifest.js";
import { canonical, type ToolDef } from "../pin.js";
import { isLoopbackHost, redactSecrets, safeJsonParse, sha256Hex } from "../p9/types.js";
import { decide } from "../policy.js";
import { safeAppendAuditNoFollow } from "../safefs.js";
import type { ApprovalRequester } from "./approvals.js";
import { inspectUpstreamResponse } from "./response-inspector.js";
import { DesktopBackendError } from "./types.js";

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_REMOTE_SESSIONS = 256;
const SESSION_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;

function isAllowedLoopbackOrigin(origin: string | undefined): boolean {
  if (!origin) return true;
  if (origin === "null") return false;
  try {
    const u = new URL(origin);
    return (u.protocol === "http:" || u.protocol === "https:") && isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

function tokensMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function isLoopbackGatewayUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr);
    return (u.protocol === "http:" || u.protocol === "https:") && isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

export function validateUpstreamRemoteUrl(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new DesktopBackendError("INVALID_UPSTREAM_URL", "remote.invalid-url", `invalid upstream URL "${rawUrl}"`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new DesktopBackendError("INVALID_UPSTREAM_SCHEME", "remote.invalid-scheme", "upstream MCP endpoint must use https:// (or http:// on loopback only)");
  }
  if (u.protocol === "http:" && !isLoopbackHost(u.hostname)) {
    throw new DesktopBackendError("INSECURE_UPSTREAM", "remote.insecure-http", `refusing insecure http:// upstream on non-loopback host "${u.hostname}"`);
  }
  if (u.username || u.password) {
    throw new DesktopBackendError("EMBEDDED_CREDENTIALS", "remote.credentials-in-url", "URL-embedded credentials are forbidden; use upstreamAuthEnv instead");
  }
  return u;
}

export interface RemoteGateOptions {
  manifest: Manifest;
  serverName: string;
  upstreamUrl: string;
  upstreamAuthEnv?: string;
  timeoutMs?: number;
  lock?: Lock;
  approvalBroker?: ApprovalRequester;
  agentId?: string;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/**
 * Authoritative security gate for remote MCP transports (Streamable HTTP & Legacy SSE).
 * Completely distinct from P9 coordinator HTTP. Enforces default-deny, tool pinning,
 * `decide()` policy evaluation, optional call-holding approvals, and O_NOFOLLOW audit logging.
 * Fails closed on any upstream error, timeout, or mismatch (never falls back to direct upstream).
 */
export class RemoteMcpSecurityGate {
  readonly upstreamUrl: URL;
  private readonly manifest: Manifest;
  private readonly serverName: string;
  private readonly auditFile: string;
  private readonly lock?: Lock;
  private readonly timeoutMs: number;
  private readonly upstreamAuthEnv?: string;
  private readonly approvalBroker?: ApprovalRequester;
  private readonly agentId: string;

  constructor(options: RemoteGateOptions) {
    this.upstreamUrl = validateUpstreamRemoteUrl(options.upstreamUrl);
    if (!Object.hasOwn(options.manifest.servers, options.serverName)) {
      throw new DesktopBackendError("SERVER_NOT_IN_MANIFEST", "remote.server-missing", `server "${options.serverName}" not declared in manifest`);
    }
    this.manifest = options.manifest;
    this.serverName = options.serverName;
    this.auditFile = join(options.manifest.dir, "pincullis.audit.jsonl");
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.upstreamAuthEnv = options.upstreamAuthEnv;
    this.approvalBroker = options.approvalBroker;
    this.agentId = options.agentId ?? "remote-client";
    this.lock = options.lock ?? this.tryReadLock();
  }

  private tryReadLock(): Lock | undefined {
    try {
      return readLock(this.manifest);
    } catch {
      return undefined;
    }
  }

  private audit(tool: string, decision: "allow" | "block", rule: string, reason: string): void {
    safeAppendAuditNoFollow(
      this.auditFile,
      JSON.stringify({
        timestamp: new Date().toISOString(),
        server: this.serverName,
        tool,
        decision,
        rule: redactSecrets(rule),
        reason: redactSecrets(reason),
      }) + "\n",
    );
  }

  private async forwardJsonRpc(req: JsonRpcRequest): Promise<JsonRpcResponse> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Accept: "application/json",
      };
      if (this.upstreamAuthEnv && process.env[this.upstreamAuthEnv]) {
        headers.Authorization = `Bearer ${process.env[this.upstreamAuthEnv]}`;
      }
      const res = await fetch(this.upstreamUrl.href, {
        method: "POST",
        headers,
        body: JSON.stringify(req),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`upstream returned HTTP ${res.status}`);
      }
      const text = await res.text();
      return safeJsonParse(text) as JsonRpcResponse;
    } finally {
      clearTimeout(timer);
    }
  }

  async handleJsonRpc(req: JsonRpcRequest, sessionId: string): Promise<JsonRpcResponse> {
    const id = req.id ?? null;
    const method = req.method ?? "";
    const serverCfg = this.manifest.servers[this.serverName];

    if (method === "initialize") {
      try {
        return await this.forwardJsonRpc(req);
      } catch (e) {
        this.audit("initialize", "block", "remote.upstream-failed", e instanceof Error ? e.message : String(e));
        return { jsonrpc: "2.0", id, error: { code: -32000, message: "BLOCKED: upstream initialization failed (fail-closed)" } };
      }
    }

    if (method === "tools/list") {
      try {
        const up = await this.forwardJsonRpc(req);
        if (up.error || !up.result || typeof up.result !== "object") return up;
        const tools = ((up.result as { tools?: ToolDef[] }).tools ?? []).filter((t) => {
          if (!this.lock) return true;
          const problem = checkTool(this.lock, this.serverName, t);
          if (problem) {
            this.audit(t.name, "block", problem.rule, problem.message);
            return false;
          }
          return true;
        });
        return { jsonrpc: "2.0", id, result: { tools } };
      } catch (e) {
        this.audit("tools/list", "block", "remote.upstream-failed", e instanceof Error ? e.message : String(e));
        return { jsonrpc: "2.0", id, error: { code: -32000, message: "BLOCKED: upstream tools/list failed (fail-closed)" } };
      }
    }

    if (method === "tools/call") {
      const params = req.params ?? {};
      const toolName = typeof params.name === "string" ? params.name : "";
      const callArgs =
        typeof params.arguments === "object" && params.arguments !== null && !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : {};
      const rulePrefix = `servers.${this.serverName}.tools.${toolName}`;

      if (!toolName || !Object.hasOwn(serverCfg.tools, toolName)) {
        const msg = `BLOCKED ${toolName || "(missing)"}: tool is not in the manifest matches rule default-deny.`;
        this.audit(toolName || "unknown", "block", "default-deny", "tool is not in the manifest");
        return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: msg }] } };
      }

      // Live tool-definition verification against lockfile (rug-pull protection)
      if (this.lock) {
        try {
          const listRes = await this.forwardJsonRpc({ jsonrpc: "2.0", id: "verify", method: "tools/list", params: {} });
          const liveTools = ((listRes.result as { tools?: ToolDef[] } | undefined)?.tools ?? []).filter((t) => t.name === toolName);
          if (liveTools.length !== 1) {
            this.audit(toolName, "block", "lock.tool-unavailable", "tool is missing or duplicated");
            return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: tool unavailable matches rule lock.tool-unavailable.` }] } };
          }
          const problem = checkTool(this.lock, this.serverName, liveTools[0]);
          if (problem) {
            this.audit(toolName, "block", problem.rule, problem.message);
            return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: ${problem.message.split("\n")[0]} matches rule ${problem.rule}.` }] } };
          }
        } catch (e) {
          this.audit(toolName, "block", "remote.verify-failed", e instanceof Error ? e.message : String(e));
          return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: upstream verification failed (fail-closed) matches rule remote.verify-failed.` }] } };
        }
      }

      const toolPolicy = serverCfg.tools[toolName];
      const decision = decide(toolPolicy, rulePrefix, callArgs, this.manifest.dir, [this.manifest.file]);
      if ("block" in decision) {
        const b = decision.block;
        this.audit(toolName, "block", b.rule, b.what);
        return {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: ${b.what} matches rule ${b.rule}. To allow: ${b.fix}.` }] },
        };
      }

      // Optional call-holding interactive approval (Milestone C).
      if (toolPolicy.approval?.required) {
        if (!this.approvalBroker) {
          this.audit(toolName, "block", "approval.unavailable", "approval required but no approval broker is attached");
          return {
            jsonrpc: "2.0",
            id,
            result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: interactive approval required but broker unavailable matches rule approval.unavailable.` }] },
          };
        }
        const requestHash = sha256Hex(
          canonical({ serverName: this.serverName, toolName, args: decision.args, sessionId }),
        );
        const approval = await this.approvalBroker.requestApproval({
          agentId: this.agentId,
          serverName: this.serverName,
          toolName,
          rule: `${rulePrefix}.approval`,
          sanitizedSummary: redactSecrets(`Call ${this.serverName}.${toolName} with keys: ${Object.keys(decision.args).join(", ") || "(none)"}`),
          requestHash,
          timeoutMs: toolPolicy.approval.timeout_ms,
          reason: toolPolicy.approval.reason ?? "Policy requires explicit user approval for this tool call.",
        });
        if (!approval.approved) {
          this.audit(toolName, "block", approval.rule, approval.reason);
          return {
            jsonrpc: "2.0",
            id,
            result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: ${approval.reason} matches rule ${approval.rule}.` }] },
          };
        }
      }

      // Audit before forwarding (no audit, no call).
      this.audit(toolName, "allow", rulePrefix, "all arguments passed");
      try {
        const upstreamRes = await this.forwardJsonRpc({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name: toolName, arguments: decision.args },
        });
        const effRespCfg = toolPolicy.response_inspection ?? serverCfg.response_inspection;
        if (effRespCfg && effRespCfg.mode !== "off" && upstreamRes.result !== undefined) {
          const inspected = inspectUpstreamResponse(upstreamRes.result, effRespCfg);
          if (inspected.action === "block") {
            this.audit(toolName, "block", inspected.rule ?? "response.blocked", inspected.reason ?? "response blocked");
            return { jsonrpc: "2.0", id, result: inspected.response };
          }
          if (inspected.action === "redact") {
            this.audit(toolName, "allow", "response.redacted", inspected.reason ?? "response redacted");
            return { jsonrpc: "2.0", id, result: inspected.response };
          }
        }
        return upstreamRes;
      } catch (e) {
        this.audit(toolName, "block", "remote.upstream-failed", e instanceof Error ? e.message : String(e));
        return {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: `BLOCKED ${toolName}: upstream call failed (fail-closed) matches rule remote.upstream-failed.` }] },
        };
      }
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method "${method}" is not allowed by Pincullis remote gateway` } };
  }
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) throw new Error("request body exceeds 2 MiB limit");
    chunks.push(buf);
  }
  return safeJsonParse(Buffer.concat(chunks).toString("utf8"));
}

/**
 * Authenticated loopback-only Streamable HTTP MCP Gateway (`POST /mcp`, `DELETE /mcp`, `GET /healthz`).
 */
export class StreamableHttpMcpGateway {
  private server?: Server;
  private sessions = new Set<string>();
  readonly sessionToken: string;
  private readonly host: string;
  private readonly port: number;
  private readonly gate: RemoteMcpSecurityGate;

  constructor(options: { gate: RemoteMcpSecurityGate; host?: string; port?: number; sessionToken?: string }) {
    this.host = options.host ?? "127.0.0.1";
    if (!isLoopbackHost(this.host)) {
      throw new DesktopBackendError("INSECURE_BIND", "remote.loopback-only", "Streamable HTTP gateway must bind to loopback only");
    }
    this.port = options.port ?? 0;
    this.gate = options.gate;
    this.sessionToken = options.sessionToken ?? randomBytes(32).toString("hex");
  }

  async start(): Promise<{ url: string; port: number; host: string; sessionToken: string }> {
    const server = createServer(async (req, res) => {
      try {
        const url = new URL(req.url ?? "/", `http://${this.host}`);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");

        if (!isAllowedLoopbackOrigin(req.headers.origin)) {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }));
          return;
        }

        if (req.method === "GET" && url.pathname === "/healthz") {
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ ok: true, transport: "streamable-http", gateway: "pincullis" }));
          return;
        }

        const auth = req.headers.authorization ?? "";
        if (!tokensMatch(`Bearer ${this.sessionToken}`, auth)) {
          res.statusCode = 401;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "UNAUTHORIZED" }));
          return;
        }

        if (req.method === "DELETE" && url.pathname === "/mcp") {
          const sid = String(req.headers["mcp-session-id"] ?? "");
          this.sessions.delete(sid);
          res.statusCode = 204;
          res.end();
          return;
        }

        if (req.method === "POST" && url.pathname === "/mcp") {
          const headerSid = typeof req.headers["mcp-session-id"] === "string" ? req.headers["mcp-session-id"].trim() : "";
          let sid = headerSid;
          if (sid) {
            if (!SESSION_ID_RE.test(sid)) {
              res.statusCode = 400;
              res.setHeader("Content-Type", "application/json");
              res.end(JSON.stringify({ error: "INVALID_SESSION_ID" }));
              return;
            }
          } else {
            sid = randomBytes(16).toString("hex");
          }
          if (!this.sessions.has(sid) && this.sessions.size >= MAX_REMOTE_SESSIONS) {
            res.statusCode = 429;
            res.setHeader("Content-Type", "application/json");
            res.end(JSON.stringify({ error: "TOO_MANY_SESSIONS" }));
            return;
          }
          this.sessions.add(sid);
          const body = (await readJsonBody(req)) as JsonRpcRequest;
          const reply = await this.gate.handleJsonRpc(body, sid);
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          res.setHeader("Mcp-Session-Id", sid);
          res.end(JSON.stringify(reply));
          return;
        }

        res.statusCode = 404;
        res.end("Not found");
      } catch (e) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
      }
    });

    await new Promise<void>((resolvePromise, rejectPromise) => {
      server.once("error", rejectPromise);
      server.listen(this.port, this.host, () => resolvePromise());
    });
    this.server = server;
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : this.port;
    return { url: `http://${this.host}:${port}/mcp`, port, host: this.host, sessionToken: this.sessionToken };
  }

  async close(): Promise<void> {
    this.sessions.clear();
    if (!this.server) return;
    await new Promise<void>((r) => this.server!.close(() => r()));
    this.server = undefined;
  }
}

/**
 * Authenticated loopback-only Legacy SSE MCP Gateway (`GET /sse`, `POST /messages?sessionId=...`).
 */
export class LegacySseMcpGateway {
  private server?: Server;
  private sessions = new Map<string, ServerResponse>();
  readonly sessionToken: string;
  private readonly host: string;
  private readonly port: number;
  private readonly gate: RemoteMcpSecurityGate;

  constructor(options: { gate: RemoteMcpSecurityGate; host?: string; port?: number; sessionToken?: string }) {
    this.host = options.host ?? "127.0.0.1";
    if (!isLoopbackHost(this.host)) {
      throw new DesktopBackendError("INSECURE_BIND", "remote.loopback-only", "Legacy SSE gateway must bind to loopback only");
    }
    this.port = options.port ?? 0;
    this.gate = options.gate;
    this.sessionToken = options.sessionToken ?? randomBytes(32).toString("hex");
  }

  async start(): Promise<{ url: string; port: number; host: string; sessionToken: string }> {
    const server = createServer(async (req, res) => {
      try {
        const url = new URL(req.url ?? "/", `http://${this.host}`);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");

        if (!isAllowedLoopbackOrigin(req.headers.origin)) {
          res.statusCode = 403;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }));
          return;
        }

        if (req.method === "GET" && url.pathname === "/healthz") {
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ ok: true, transport: "sse", gateway: "pincullis" }));
          return;
        }

        const auth = req.headers.authorization ?? "";
        if (!tokensMatch(`Bearer ${this.sessionToken}`, auth)) {
          res.statusCode = 401;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "UNAUTHORIZED" }));
          return;
        }

        if (req.method === "GET" && url.pathname === "/sse") {
          if (this.sessions.size >= MAX_REMOTE_SESSIONS) {
            res.statusCode = 429;
            res.setHeader("Content-Type", "application/json");
            res.end(JSON.stringify({ error: "TOO_MANY_SESSIONS" }));
            return;
          }
          const sid = randomBytes(16).toString("hex");
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            Connection: "keep-alive",
          });
          this.sessions.set(sid, res);
          res.write(`event: endpoint\ndata: /messages?sessionId=${sid}\n\n`);
          req.on("close", () => {
            this.sessions.delete(sid);
          });
          return;
        }

        if (req.method === "POST" && url.pathname === "/messages") {
          const sid = url.searchParams.get("sessionId") ?? "";
          if (!/^[A-Za-z0-9_-]{1,128}$/.test(sid)) {
            res.statusCode = 400;
            res.setHeader("Content-Type", "application/json");
            res.end(JSON.stringify({ error: "INVALID_SESSION_ID" }));
            return;
          }
          const stream = this.sessions.get(sid);
          if (!stream) {
            res.statusCode = 403;
            res.setHeader("Content-Type", "application/json");
            res.end(JSON.stringify({ error: "INVALID_SESSION" }));
            return;
          }
          const body = (await readJsonBody(req)) as JsonRpcRequest;
          const reply = await this.gate.handleJsonRpc(body, sid);
          stream.write(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
          res.statusCode = 202;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        res.statusCode = 404;
        res.end("Not found");
      } catch (e) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
      }
    });

    await new Promise<void>((resolvePromise, rejectPromise) => {
      server.once("error", rejectPromise);
      server.listen(this.port, this.host, () => resolvePromise());
    });
    this.server = server;
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : this.port;
    return { url: `http://${this.host}:${port}/sse`, port, host: this.host, sessionToken: this.sessionToken };
  }

  async close(): Promise<void> {
    for (const stream of this.sessions.values()) {
      stream.end();
    }
    this.sessions.clear();
    if (!this.server) return;
    await new Promise<void>((r) => this.server!.close(() => r()));
    this.server = undefined;
  }
}
