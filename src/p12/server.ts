import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, normalize, resolve } from "node:path";
import { isLoopbackHost, safeJsonParse } from "../p9/types.js";
import type { PincullisDesktopBackend } from "./backend.js";
import { ALLOWED_DESKTOP_METHODS, DesktopBackendError } from "./types.js";

const MAX_BODY_BYTES = 1_048_576; // 1 MiB
const ALLOWED_METHOD_SET = new Set<string>(ALLOWED_DESKTOP_METHODS);

const MIME_BY_EXT: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
};

function tokensMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
  );
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function isLoopbackOrigin(origin: string | undefined): boolean {
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return (u.protocol === "http:" || u.protocol === "https:") && isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

export interface DesktopServerOptions {
  backend: PincullisDesktopBackend;
  host?: string;
  port?: number;
  uiDir?: string;
  sessionToken?: string;
}

/**
 * Authenticated loopback-only HTTP server for Pincullis Desktop (`pincullis desktop`).
 * Strictly refuses non-loopback binds, requires ephemeral Bearer auth on all RPC calls,
 * rejects cross-origin requests, and serves hardened static UI assets.
 */
export class PincullisDesktopServer {
  private server?: Server;
  private readonly host: string;
  private readonly port: number;
  private readonly uiDir?: string;
  readonly sessionToken: string;

  constructor(private readonly options: DesktopServerOptions) {
    this.host = options.host ?? "127.0.0.1";
    if (!isLoopbackHost(this.host)) {
      throw new DesktopBackendError(
        "INSECURE_BIND",
        "desktop.loopback-only",
        `refusing to bind desktop management server to non-loopback host "${this.host}"`,
      );
    }
    this.port = options.port ?? 0;
    this.uiDir = options.uiDir ? resolve(options.uiDir) : undefined;
    this.sessionToken = options.sessionToken ?? randomBytes(32).toString("hex");
  }

  private async readJsonBody(req: IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_BODY_BYTES) {
        throw new DesktopBackendError("PAYLOAD_TOO_LARGE", "rpc.body-limit", "request payload exceeds 1 MiB limit");
      }
      chunks.push(buf);
    }
    const text = Buffer.concat(chunks).toString("utf8");
    return safeJsonParse(text);
  }

  private sendJson(res: ServerResponse, status: number, payload: unknown): void {
    setSecurityHeaders(res);
    res.statusCode = status;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(JSON.stringify(payload));
  }

  private serveStatic(reqPath: string, res: ServerResponse): void {
    if (!this.uiDir || !existsSync(this.uiDir)) {
      this.sendJson(res, 404, { error: "Desktop UI assets not found. Run `npm run build` first." });
      return;
    }
    const cleanRel = reqPath === "/" ? "index.html" : reqPath.replace(/^\/+/, "");
    const normalized = normalize(cleanRel).replace(/^(\.\.(\/|\\|$))+/, "");
    const target = resolve(this.uiDir, normalized);
    if (!target.startsWith(this.uiDir) || !existsSync(target)) {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    const ext = extname(target).toLowerCase();
    const mime = MIME_BY_EXT[ext] ?? "application/octet-stream";
    setSecurityHeaders(res);
    res.statusCode = 200;
    res.setHeader("Content-Type", mime);
    if (ext === ".html") {
      // Inject ephemeral loopback session token into meta tag for browser mode only.
      const html = readFileSync(target, "utf8").replace(
        "</head>",
        `  <meta name="pincullis-session-token" content="${this.sessionToken}">\n</head>`,
      );
      res.end(html);
      return;
    }
    res.end(readFileSync(target));
  }

  async start(): Promise<{ url: string; port: number; host: string }> {
    const server = createServer(async (req, res) => {
      try {
        setSecurityHeaders(res);
        const url = new URL(req.url ?? "/", `http://${this.host}`);

        if (!isLoopbackOrigin(req.headers.origin)) {
          this.sendJson(res, 403, { error: { code: "FORBIDDEN_ORIGIN", rule: "desktop.csrf", message: "cross-origin requests are blocked" } });
          return;
        }

        if (req.method === "GET" && url.pathname === "/api/health") {
          this.sendJson(res, 200, { ok: true, service: "pincullis-desktop" });
          return;
        }

        if (req.method === "POST" && url.pathname === "/api/approvals/request") {
          const authHeader = req.headers.authorization ?? "";
          if (!tokensMatch(`Bearer ${this.sessionToken}`, authHeader)) {
            this.sendJson(res, 401, { error: { code: "UNAUTHORIZED", rule: "desktop.auth", message: "valid Bearer session token required" } });
            return;
          }
          const body = (await this.readJsonBody(req)) as Record<string, unknown>;
          const outcome = await this.options.backend.requestApprovalFromProxy({
            agentId: String(body.agentId ?? "unknown"),
            serverName: String(body.serverName ?? "unknown"),
            toolName: String(body.toolName ?? "unknown"),
            rule: String(body.rule ?? "approval"),
            sanitizedSummary: String(body.sanitizedSummary ?? ""),
            requestHash: String(body.requestHash ?? ""),
            timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : 30_000,
            reason: typeof body.reason === "string" ? body.reason : undefined,
          });
          this.sendJson(res, 200, outcome);
          return;
        }

        if (req.method === "POST" && url.pathname === "/api/rpc") {
          const authHeader = req.headers.authorization ?? "";
          const expected = `Bearer ${this.sessionToken}`;
          if (!tokensMatch(expected, authHeader)) {
            this.sendJson(res, 401, { error: { code: "UNAUTHORIZED", rule: "desktop.auth", message: "valid Bearer session token required" } });
            return;
          }

          const body = await this.readJsonBody(req);
          if (typeof body !== "object" || body === null || Array.isArray(body)) {
            this.sendJson(res, 400, { error: { code: "BAD_REQUEST", rule: "rpc.invalid-envelope", message: "JSON body must be an object" } });
            return;
          }
          const { method, params } = body as { method?: unknown; params?: unknown };
          if (typeof method !== "string" || !ALLOWED_METHOD_SET.has(method)) {
            this.sendJson(res, 404, { error: { code: "METHOD_NOT_ALLOWED", rule: "rpc.unknown-method", message: `method "${String(method)}" is not allowed` } });
            return;
          }

          const result = await this.options.backend.dispatch(method, params);
          this.sendJson(res, 200, { ok: true, result });
          return;
        }

        if (req.method === "GET") {
          this.serveStatic(url.pathname, res);
          return;
        }

        this.sendJson(res, 405, { error: "Method not allowed" });
      } catch (e) {
        if (e instanceof DesktopBackendError) {
          this.sendJson(res, e.code === "UNAUTHORIZED" ? 401 : e.code === "PAYLOAD_TOO_LARGE" ? 413 : 400, {
            ok: false,
            error: e.toJSON(),
          });
          return;
        }
        this.sendJson(res, 500, {
          ok: false,
          error: {
            code: "INTERNAL_ERROR",
            rule: "desktop.internal",
            message: e instanceof Error ? e.message : String(e),
          },
        });
      }
    });

    await new Promise<void>((resolvePromise, rejectPromise) => {
      server.once("error", rejectPromise);
      server.listen(this.port, this.host, () => resolvePromise());
    });
    this.server = server;
    const addr = server.address();
    const boundPort = typeof addr === "object" && addr ? addr.port : this.port;
    return { url: `http://${this.host}:${boundPort}`, port: boundPort, host: this.host };
  }

  async close(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolvePromise) => {
      this.server!.close(() => resolvePromise());
    });
    this.server = undefined;
  }
}
