import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, normalize, resolve, sep } from "node:path";
import { z } from "zod";
import { isLoopbackHost, redactSecrets, safeJsonParse } from "../p9/types.js";
import { safeReadFileNoFollow } from "../safefs.js";
import type { PincullisDesktopBackend } from "./backend.js";
import { ALLOWED_DESKTOP_METHODS, DesktopBackendError } from "./types.js";

const MAX_BODY_BYTES = 1_048_576; // 1 MiB
const ALLOWED_METHOD_SET = new Set<string>(ALLOWED_DESKTOP_METHODS);

const approvalRequestBodySchema = z.strictObject({
  agentId: z.string().min(1).max(128).default("unknown"),
  serverName: z.string().min(1).max(256).default("unknown"),
  toolName: z.string().min(1).max(256).default("unknown"),
  rule: z.string().min(1).max(512).default("approval"),
  sanitizedSummary: z.string().max(1024).default(""),
  requestHash: z.string().regex(/^[0-9a-f]{64}$/, "requestHash must be a 64-character lowercase hex SHA-256"),
  timeoutMs: z.number().int().min(100).max(300_000).optional(),
  reason: z.string().max(512).optional(),
  toolDefinitionHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  policyVersion: z.string().max(64).optional(),
});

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
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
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
  private boundPort?: number;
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

  private isAllowedOrigin(origin: string | undefined, method: string | undefined): boolean {
    if (!origin) return true;
    if (origin === "null") {
      return method !== "POST" && method !== "PUT" && method !== "DELETE";
    }
    if (!isLoopbackOrigin(origin)) return false;
    if (this.boundPort === undefined) return false;
    try {
      const u = new URL(origin);
      const allowedHosts = new Set([this.host.toLowerCase(), "127.0.0.1", "localhost", "[::1]", "::1"]);
      const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
      return u.protocol === "http:" && allowedHosts.has(u.hostname.toLowerCase()) && port === this.boundPort;
    } catch {
      return false;
    }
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
    let realUiDir: string;
    try {
      realUiDir = realpathSync(this.uiDir);
    } catch {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    const target = resolve(realUiDir, normalized);
    if (!target.startsWith(realUiDir + sep) || !existsSync(target)) {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    let st;
    try {
      st = lstatSync(target);
    } catch {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    let realTarget: string;
    try {
      realTarget = realpathSync(target);
    } catch {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    if (!realTarget.startsWith(realUiDir + sep)) {
      this.sendJson(res, 404, { error: "Not found" });
      return;
    }
    const ext = extname(realTarget).toLowerCase();
    const mime = MIME_BY_EXT[ext] ?? "application/octet-stream";
    setSecurityHeaders(res);
    res.statusCode = 200;
    res.setHeader("Content-Type", mime);
    if (ext === ".html") {
      // Inject ephemeral loopback session token into meta tag for browser mode only.
      const html = safeReadFileNoFollow(realTarget, { allowDarwinSystemRoots: true, maxBytes: 2 * 1024 * 1024 }).replace(
        "</head>",
        `  <meta name="pincullis-session-token" content="${this.sessionToken}">\n</head>`,
      );
      res.end(html);
      return;
    }
    res.end(readFileSync(realTarget));
  }

  async start(): Promise<{ url: string; port: number; host: string }> {
    const server = createServer(async (req, res) => {
      try {
        setSecurityHeaders(res);
        const url = new URL(req.url ?? "/", `http://${this.host}`);

        if (!this.isAllowedOrigin(req.headers.origin, req.method)) {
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
          const rawBody = await this.readJsonBody(req);
          const parsedBody = approvalRequestBodySchema.safeParse(rawBody);
          if (!parsedBody.success) {
            this.sendJson(res, 400, {
              ok: false,
              error: {
                code: "VALIDATION_ERROR",
                rule: "approvals.invalid-body",
                message: parsedBody.error.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`).join("; "),
              },
            });
            return;
          }
          const outcome = await this.options.backend.requestApprovalFromProxy(parsedBody.data);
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
            message: redactSecrets(e instanceof Error ? e.message : String(e)),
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
    this.boundPort = boundPort;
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
