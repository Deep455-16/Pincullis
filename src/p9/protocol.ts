import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import type { CoordinationRegistry, GatewayStatusView } from "./coordination.js";
import {
  P9_DEFAULT_TIMEOUT_MS,
  P9_MAX_IN_FLIGHT,
  P9_MAX_NONCE_CACHE,
  P9_MAX_PAYLOAD_BYTES,
  P9_MAX_SKEW_MS,
  P9_MIN_PROTOCOL_VERSION,
  P9_PROTOCOL_VERSION,
  P9_SUPPORTED_VERSIONS,
  compareProtocolVersion,
  fingerprintPublicKey,
  isLoopbackHost,
  p9GatewayIdSchema,
  safeEqualHex,
  safeJsonParse,
  signPayload,
  verifyPayload,
  type P9Role,
  type P9TlsConfig,
} from "./types.js";

export const p9RequestEnvelopeSchema = z.strictObject({
  protocolVersion: z.string().min(1).max(16),
  messageId: z.string().min(4).max(128),
  senderId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  operation: z.string().regex(/^[a-z][a-z0-9._-]{0,63}$/),
  timestamp: z.number().int().positive(),
  nonce: z.string().min(8).max(128),
  payload: z.unknown(),
  signature: z.string().min(1),
});

export const p9ResponseEnvelopeSchema = z.strictObject({
  protocolVersion: z.string().min(1).max(16),
  messageId: z.string().min(4).max(128),
  requestMessageId: z.string().min(1).max(128),
  requestNonce: z.string().min(1).max(128),
  responderId: p9GatewayIdSchema,
  keyFingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  ok: z.boolean(),
  statusCode: z.number().int().min(100).max(599),
  rule: z.string().optional(),
  error: z.string().optional(),
  payload: z.unknown().optional(),
  timestamp: z.number().int().positive(),
  signature: z.string().min(1),
});

export type P9RequestEnvelope = z.infer<typeof p9RequestEnvelopeSchema>;
export type P9ResponseEnvelope = z.infer<typeof p9ResponseEnvelopeSchema>;

export interface P9HandlerContext {
  senderId: string;
  keyFingerprint: string;
  senderStatus?: GatewayStatusView;
  now: number;
}

export interface P9HandlerResult {
  ok: boolean;
  statusCode?: number;
  rule?: string;
  error?: string;
  payload?: unknown;
}

export interface P9OperationSpec {
  /** If true, sender does not need to be in registry yet (used strictly for membership.register). */
  allowUnregistered?: boolean;
  /** If true, sender must be registered, authenticated, authorized, and not revoked. */
  requireAuthorized?: boolean;
  /** If true, sender lease must also be reachable/non-stale. */
  requireReachable?: boolean;
  /** Any one of these roles satisfies authorization when requireAuthorized is true. */
  requiredRoles?: readonly P9Role[];
  handler: (payload: unknown, ctx: P9HandlerContext) => Promise<P9HandlerResult> | P9HandlerResult;
}

export interface P9TransportServerOptions {
  responderId: string;
  privateKeyPem: string;
  publicKeyPem: string;
  registry: CoordinationRegistry;
  operations: Record<string, P9OperationSpec>;
  tls?: P9TlsConfig;
  trustedTlsTerminator?: boolean;
  maxPayloadBytes?: number;
  maxInFlight?: number;
  maxSkewMs?: number;
  requestTimeoutMs?: number;
  nowFn?: () => number;
}

function loadTlsMaterial(
  tlsCfg: P9TlsConfig,
  requireServerKeyPair: boolean,
): { ca?: Buffer; cert?: Buffer; key?: Buffer; rejectUnauthorized: true } {
  if ((tlsCfg as { reject_unauthorized?: boolean }).reject_unauthorized === false) {
    throw new Error("P9 TLS certificate verification cannot be disabled (reject_unauthorized must be true)");
  }
  const hasCert = Boolean(tlsCfg.cert_file);
  const hasKey = Boolean(tlsCfg.key_file);
  if (hasCert !== hasKey) {
    throw new Error("P9 TLS configuration invalid: cert_file and key_file must both be specified together");
  }
  if (requireServerKeyPair && !hasCert) {
    throw new Error("P9 server TLS configuration requires both cert_file and key_file (refusing silent HTTP fallback)");
  }
  const readPem = (label: string, path: string): Buffer => {
    let data: Buffer;
    try {
      data = readFileSync(path);
    } catch (e) {
      throw new Error(`P9 TLS ${label} could not be read from "${path}": ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!data.toString("utf8").includes("-----BEGIN ")) {
      throw new Error(`P9 TLS ${label} file "${path}" is not a valid PEM file`);
    }
    return data;
  };
  return {
    ca: tlsCfg.ca_file ? readPem("ca_file", tlsCfg.ca_file) : undefined,
    cert: tlsCfg.cert_file ? readPem("cert_file", tlsCfg.cert_file) : undefined,
    key: tlsCfg.key_file ? readPem("key_file", tlsCfg.key_file) : undefined,
    rejectUnauthorized: true,
  };
}

export class P9TransportServer {
  private readonly server: http.Server | https.Server;
  private readonly keyFingerprint: string;
  private readonly maxPayloadBytes: number;
  private readonly maxInFlight: number;
  private readonly maxSkewMs: number;
  private readonly nowFn: () => number;
  private readonly nonces = new Map<string, number>();
  private inFlight = 0;
  private closed = false;

  constructor(private readonly options: P9TransportServerOptions) {
    this.keyFingerprint = fingerprintPublicKey(options.publicKeyPem);
    this.maxPayloadBytes = options.maxPayloadBytes ?? P9_MAX_PAYLOAD_BYTES;
    this.maxInFlight = options.maxInFlight ?? P9_MAX_IN_FLIGHT;
    this.maxSkewMs = options.maxSkewMs ?? P9_MAX_SKEW_MS;
    this.nowFn = options.nowFn ?? (() => Date.now());

    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
      void this.handleRequest(req, res);
    };

    if (options.tls) {
      const mat = loadTlsMaterial(options.tls, true);
      this.server = https.createServer(
        {
          cert: mat.cert,
          key: mat.key,
          ca: mat.ca,
          requestCert: Boolean(mat.ca),
          rejectUnauthorized: true,
          minVersion: "TLSv1.3",
        },
        handler,
      );
    } else {
      this.server = http.createServer(handler);
    }
    this.server.requestTimeout = options.requestTimeoutMs ?? P9_DEFAULT_TIMEOUT_MS;
    this.server.headersTimeout = options.requestTimeoutMs ?? P9_DEFAULT_TIMEOUT_MS;
    this.server.keepAliveTimeout = 5_000;
  }

  private signResponse(
    statusCode: number,
    ok: boolean,
    requestMessageId: string,
    requestNonce: string,
    extras: { rule?: string; error?: string; payload?: unknown },
  ): P9ResponseEnvelope {
    const unsigned: Omit<P9ResponseEnvelope, "signature"> = {
      protocolVersion: P9_PROTOCOL_VERSION,
      messageId: `res-${randomUUID()}`,
      requestMessageId: requestMessageId || "unknown",
      requestNonce: requestNonce || "unknown",
      responderId: this.options.responderId,
      keyFingerprint: this.keyFingerprint,
      ok,
      statusCode,
      ...(extras.rule !== undefined ? { rule: extras.rule } : {}),
      ...(extras.error !== undefined ? { error: extras.error } : {}),
      ...(extras.payload !== undefined ? { payload: extras.payload } : {}),
      timestamp: this.nowFn(),
    };
    return {
      ...unsigned,
      signature: signPayload("p9.rpc.res/1", unsigned, this.options.privateKeyPem),
    };
  }

  private sendSigned(
    res: http.ServerResponse,
    statusCode: number,
    ok: boolean,
    reqId: string,
    reqNonce: string,
    extras: { rule?: string; error?: string; payload?: unknown },
  ): void {
    if (res.writableEnded || res.destroyed) return;
    const envelope = this.signResponse(statusCode, ok, reqId, reqNonce, extras);
    const body = JSON.stringify(envelope);
    res.writeHead(statusCode, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(body, "utf8"),
      "X-P9-Protocol-Version": P9_PROTOCOL_VERSION,
    });
    res.end(body);
  }

  private readBoundedBody(req: http.IncomingMessage): Promise<{ ok: true; raw: string } | { ok: false; status: number; rule: string; error: string }> {
    return new Promise((resolve) => {
      const contentLen = req.headers["content-length"];
      if (contentLen !== undefined) {
        const parsedLen = Number(contentLen);
        if (!Number.isFinite(parsedLen) || parsedLen < 0) {
          resolve({ ok: false, status: 400, rule: "p9.comm.malformed", error: "invalid Content-Length header" });
          return;
        }
        if (parsedLen > this.maxPayloadBytes) {
          resolve({ ok: false, status: 413, rule: "p9.comm.payload-too-large", error: `payload exceeds ${this.maxPayloadBytes} bytes` });
          return;
        }
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let done = false;
      const finish = (result: { ok: true; raw: string } | { ok: false; status: number; rule: string; error: string }) => {
        if (done) return;
        done = true;
        resolve(result);
      };
      req.on("data", (chunk: Buffer) => {
        if (done) return;
        total += chunk.length;
        if (total > this.maxPayloadBytes) {
          finish({ ok: false, status: 413, rule: "p9.comm.payload-too-large", error: `payload exceeds ${this.maxPayloadBytes} bytes` });
          req.resume();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        finish({ ok: true, raw: Buffer.concat(chunks).toString("utf8") });
      });
      req.on("error", () => {
        finish({ ok: false, status: 400, rule: "p9.comm.read-error", error: "request stream error" });
      });
    });
  }

  private checkReplayNonce(senderId: string, nonce: string, now: number): boolean {
    const key = `${senderId}:${nonce}`;
    const existing = this.nonces.get(key);
    if (existing !== undefined && existing > now) return false;
    if (this.nonces.size >= P9_MAX_NONCE_CACHE) {
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
      if (this.nonces.size >= P9_MAX_NONCE_CACHE) return false;
    }
    this.nonces.set(key, now + this.maxSkewMs * 2);
    return true;
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (this.inFlight >= this.maxInFlight) {
      this.sendSigned(res, 503, false, "unknown", "unknown", {
        rule: "p9.comm.overloaded",
        error: "server in-flight request limit reached",
      });
      return;
    }
    this.inFlight += 1;
    try {
      if (this.options.tls?.ca_file) {
        const sock = req.socket as tls.TLSSocket;
        if (!sock.encrypted || sock.authorized !== true) {
          this.sendSigned(res, 401, false, "unknown", "unknown", {
            rule: "p9.comm.tls-peer-unverified",
            error: "mutual TLS client certificate verification failed",
          });
          return;
        }
      }
      if (req.method !== "POST" || (req.url ?? "").split("?")[0] !== "/p9/rpc") {
        this.sendSigned(res, 404, false, "unknown", "unknown", {
          rule: "p9.comm.not-found",
          error: "endpoint not found",
        });
        return;
      }
      const ctype = String(req.headers["content-type"] ?? "");
      if (!ctype.toLowerCase().startsWith("application/json")) {
        this.sendSigned(res, 415, false, "unknown", "unknown", {
          rule: "p9.comm.unsupported-media",
          error: "Content-Type must be application/json",
        });
        return;
      }

      const bodyRes = await this.readBoundedBody(req);
      if (!bodyRes.ok) {
        this.sendSigned(res, bodyRes.status, false, "unknown", "unknown", {
          rule: bodyRes.rule,
          error: bodyRes.error,
        });
        return;
      }

      let rawObj: unknown;
      try {
        rawObj = safeJsonParse(bodyRes.raw);
      } catch (e) {
        this.sendSigned(res, 400, false, "unknown", "unknown", {
          rule: "p9.comm.malformed",
          error: e instanceof Error ? e.message : "malformed JSON",
        });
        return;
      }

      // Check protocol version & downgrade BEFORE full schema handling so downgrade errors are explicit.
      if (rawObj && typeof rawObj === "object" && "protocolVersion" in rawObj) {
        const pv = (rawObj as Record<string, unknown>).protocolVersion;
        if (typeof pv === "string") {
          const cmp = compareProtocolVersion(pv, P9_MIN_PROTOCOL_VERSION);
          if (cmp !== undefined && cmp < 0) {
            this.sendSigned(res, 426, false, "unknown", "unknown", {
              rule: "p9.protocol.downgrade",
              error: `protocol version ${pv} rejected; minimum supported is ${P9_MIN_PROTOCOL_VERSION}`,
            });
            return;
          }
          if (!P9_SUPPORTED_VERSIONS.has(pv)) {
            this.sendSigned(res, 400, false, "unknown", "unknown", {
              rule: "p9.protocol.unsupported",
              error: `unsupported protocol version ${pv}`,
            });
            return;
          }
        }
      }

      const parsed = p9RequestEnvelopeSchema.safeParse(rawObj);
      if (!parsed.success) {
        this.sendSigned(res, 400, false, "unknown", "unknown", {
          rule: "p9.comm.malformed",
          error: "invalid P9 request envelope schema",
        });
        return;
      }
      const env = parsed.data;
      const now = this.nowFn();

      if (Math.abs(now - env.timestamp) > this.maxSkewMs) {
        this.sendSigned(res, 401, false, env.messageId, env.nonce, {
          rule: "p9.comm.stale-timestamp",
          error: "request timestamp outside freshness window",
        });
        return;
      }

      const spec = Object.hasOwn(this.options.operations, env.operation)
        ? this.options.operations[env.operation]
        : undefined;
      if (!spec) {
        this.sendSigned(res, 404, false, env.messageId, env.nonce, {
          rule: "p9.comm.unknown-operation",
          error: `unknown RPC operation: ${env.operation}`,
        });
        return;
      }

      // Verify sender Ed25519 signature (mutual authentication).
      const { signature, ...unsigned } = env;
      let senderPublicKeyPem: string | undefined;
      let senderStatus = this.options.registry.getStatus(env.senderId, now);

      if (spec.allowUnregistered && !senderStatus) {
        // Self-signed proof of possession for initial membership.register only.
        if (env.payload && typeof env.payload === "object" && typeof (env.payload as Record<string, unknown>).publicKeyPem === "string") {
          const candidateKey = (env.payload as Record<string, unknown>).publicKeyPem as string;
          try {
            const candidateFp = fingerprintPublicKey(candidateKey);
            if (safeEqualHex(candidateFp, env.keyFingerprint)) {
              senderPublicKeyPem = candidateKey;
            }
          } catch {
            senderPublicKeyPem = undefined;
          }
        }
      } else if (senderStatus) {
        if (senderStatus.revoked) {
          this.sendSigned(res, 401, false, env.messageId, env.nonce, {
            rule: "p9.coord.revoked",
            error: "sender gateway has been revoked",
          });
          return;
        }
        if (safeEqualHex(senderStatus.keyFingerprint, env.keyFingerprint)) {
          senderPublicKeyPem = senderStatus.publicKeyPem;
        }
      }

      if (!senderPublicKeyPem || !verifyPayload("p9.rpc.req/1", unsigned, signature, senderPublicKeyPem)) {
        this.sendSigned(res, 401, false, env.messageId, env.nonce, {
          rule: "p9.comm.auth-failed",
          error: "sender authentication or signature verification failed",
        });
        return;
      }

      // Enforce freshness & replay protection AFTER authentication so unauthenticated junk cannot fill the cache.
      if (!this.checkReplayNonce(env.senderId, env.nonce, now)) {
        this.sendSigned(res, 401, false, env.messageId, env.nonce, {
          rule: "p9.comm.replay",
          error: "RPC message nonce replay detected",
        });
        return;
      }

      // Separate operation-level authorization (authenticated !== authorized).
      if (spec.requireAuthorized) {
        const auth = this.options.registry.requireAuthorized(
          env.senderId,
          spec.requiredRoles ?? [],
          now,
          spec.requireReachable ?? false,
        );
        if (!auth.ok) {
          const status = auth.rule === "p9.coord.revoked" ? 401 : 403;
          const mappedRule =
            auth.rule === "p9.coord.stale" || auth.rule === "p9.coord.revoked" ? auth.rule : "p9.comm.unauthorized";
          this.sendSigned(res, status, false, env.messageId, env.nonce, {
            rule: mappedRule,
            error: auth.reason,
          });
          return;
        }
        senderStatus = auth.data;
      }

      const result = await spec.handler(env.payload, {
        senderId: env.senderId,
        keyFingerprint: env.keyFingerprint,
        senderStatus,
        now,
      });
      this.sendSigned(
        res,
        result.statusCode ?? (result.ok ? 200 : 400),
        result.ok,
        env.messageId,
        env.nonce,
        {
          rule: result.rule,
          error: result.error,
          payload: result.payload,
        },
      );
    } catch (e) {
      this.sendSigned(res, 500, false, "unknown", "unknown", {
        rule: "p9.comm.internal-error",
        error: e instanceof Error ? e.message.slice(0, 200) : "internal error",
      });
    } finally {
      this.inFlight -= 1;
    }
  }

  async listen(port = 0, host = "127.0.0.1"): Promise<{ host: string; port: number; url: string }> {
    const loopback = isLoopbackHost(host);
    const hasTls = Boolean(this.options.tls?.cert_file && this.options.tls?.key_file);
    const hasMtls = hasTls && Boolean(this.options.tls?.ca_file);
    if (!loopback && !hasMtls && !this.options.trustedTlsTerminator) {
      throw new Error(
        `Refusing to bind P9 coordinator on non-loopback host "${host}" without TLS 1.3 + mutual TLS (tls.cert_file, tls.key_file, tls.ca_file) or explicit trustedTlsTerminator=true`,
      );
    }
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        this.server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        this.server.off("error", onError);
        resolve();
      };
      this.server.once("error", onError);
      this.server.once("listening", onListening);
      this.server.listen(port, host);
    });
    const addr = this.server.address() as AddressInfo;
    const scheme = hasTls ? "https" : "http";
    const h = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
    return { host: addr.address, port: addr.port, url: `${scheme}://${h}:${addr.port}` };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
  }
}

export interface P9TransportClientOptions {
  url: string;
  senderId: string;
  privateKeyPem: string;
  publicKeyPem: string;
  coordinatorGatewayId: string;
  coordinatorPublicKeyPem: string;
  tls?: P9TlsConfig;
  timeoutMs?: number;
  maxPayloadBytes?: number;
}

export interface P9RpcResponse<T = unknown> {
  ok: boolean;
  statusCode: number;
  rule?: string;
  error?: string;
  payload?: T;
}

export class P9TransportClient {
  private readonly parsedUrl: URL;
  private readonly keyFingerprint: string;
  private readonly coordinatorFingerprint: string;
  private readonly timeoutMs: number;
  private readonly maxPayloadBytes: number;
  private readonly agent: http.Agent | https.Agent;

  constructor(private readonly options: P9TransportClientOptions) {
    this.parsedUrl = new URL("/p9/rpc", options.url);
    this.keyFingerprint = fingerprintPublicKey(options.publicKeyPem);
    this.coordinatorFingerprint = fingerprintPublicKey(options.coordinatorPublicKeyPem);
    this.timeoutMs = options.timeoutMs ?? P9_DEFAULT_TIMEOUT_MS;
    this.maxPayloadBytes = options.maxPayloadBytes ?? P9_MAX_PAYLOAD_BYTES;

    if (this.parsedUrl.protocol === "http:" && !isLoopbackHost(this.parsedUrl.hostname)) {
      throw new Error(`Refusing plain http:// P9 transport to non-loopback host "${this.parsedUrl.hostname}"; use https://`);
    }
    if (this.parsedUrl.protocol === "https:") {
      const mat = options.tls ? loadTlsMaterial(options.tls, false) : { rejectUnauthorized: true as const };
      this.agent = new https.Agent({
        // Avoid stale idle keep-alive socket resets (ECONNRESET) across slow NTFS/icacls pauses and restarts.
        keepAlive: false,
        maxSockets: 16,
        ca: mat.ca,
        cert: mat.cert,
        key: mat.key,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      });
    } else {
      if (options.tls) {
        loadTlsMaterial(options.tls, false);
      }
      this.agent = new http.Agent({ keepAlive: false, maxSockets: 16 });
    }
  }

  async call<T = unknown>(
    operation: string,
    payload: unknown,
    opts?: { protocolVersion?: string; nonce?: string; timestamp?: number; timeoutMs?: number },
  ): Promise<P9RpcResponse<T>> {
    const unsigned: Omit<P9RequestEnvelope, "signature"> = {
      protocolVersion: opts?.protocolVersion ?? P9_PROTOCOL_VERSION,
      messageId: `req-${randomUUID()}`,
      senderId: this.options.senderId,
      keyFingerprint: this.keyFingerprint,
      operation,
      timestamp: opts?.timestamp ?? Date.now(),
      nonce: opts?.nonce ?? randomBytes(16).toString("base64url"),
      payload,
    };
    const envelope: P9RequestEnvelope = {
      ...unsigned,
      signature: signPayload("p9.rpc.req/1", unsigned, this.options.privateKeyPem),
    };
    return this.sendRawEnvelope<T>(JSON.stringify(envelope), unsigned.messageId, unsigned.nonce, opts?.timeoutMs);
  }

  /** Low-level helper used by adversarial tests to send tampered/downgraded/malformed JSON. */
  async sendRawEnvelope<T = unknown>(
    body: string,
    expectedRequestId?: string,
    expectedNonce?: string,
    timeoutMs?: number,
  ): Promise<P9RpcResponse<T>> {
    const isHttps = this.parsedUrl.protocol === "https:";
    const transport = isHttps ? https : http;
    const rawResp = await new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
      const req = transport.request(
        {
          protocol: this.parsedUrl.protocol,
          hostname: this.parsedUrl.hostname,
          port: this.parsedUrl.port || (isHttps ? 443 : 80),
          path: this.parsedUrl.pathname,
          method: "POST",
          agent: this.agent,
          timeout: timeoutMs ?? this.timeoutMs,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body, "utf8"),
            Connection: "close",
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total > this.maxPayloadBytes) {
              req.destroy(new Error(`response exceeds ${this.maxPayloadBytes} bytes`));
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            resolve({ statusCode: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => {
        req.destroy(new Error("P9 coordinator RPC timed out"));
      });
      req.on("error", reject);
      req.write(body);
      req.end();
    });

    let parsedObj: unknown;
    try {
      parsedObj = safeJsonParse(rawResp.body);
    } catch {
      throw new Error("P9 coordinator returned malformed JSON response");
    }
    const parsed = p9ResponseEnvelopeSchema.safeParse(parsedObj);
    if (!parsed.success) {
      throw new Error("P9 coordinator response envelope schema invalid");
    }
    const resp = parsed.data;
    if (!P9_SUPPORTED_VERSIONS.has(resp.protocolVersion)) {
      throw new Error(`P9 coordinator returned unsupported protocol version: ${resp.protocolVersion}`);
    }
    if (resp.responderId !== this.options.coordinatorGatewayId) {
      throw new Error(`P9 coordinator responderId mismatch: expected ${this.options.coordinatorGatewayId}, got ${resp.responderId}`);
    }
    if (!safeEqualHex(resp.keyFingerprint, this.coordinatorFingerprint)) {
      throw new Error("P9 coordinator keyFingerprint mismatch");
    }
    if (expectedRequestId && (resp.ok ? resp.requestMessageId !== expectedRequestId : resp.requestMessageId !== "unknown" && resp.requestMessageId !== expectedRequestId)) {
      throw new Error("P9 coordinator response requestMessageId mismatch");
    }
    if (expectedNonce && (resp.ok ? resp.requestNonce !== expectedNonce : resp.requestNonce !== "unknown" && resp.requestNonce !== expectedNonce)) {
      throw new Error("P9 coordinator response requestNonce mismatch");
    }
    const { signature, ...unsigned } = resp;
    if (!verifyPayload("p9.rpc.res/1", unsigned, signature, this.options.coordinatorPublicKeyPem)) {
      throw new Error("P9 coordinator response Ed25519 signature verification failed");
    }
    return {
      ok: resp.ok,
      statusCode: resp.statusCode,
      rule: resp.rule,
      error: resp.error,
      payload: resp.payload as T | undefined,
    };
  }

  close(): void {
    this.agent.destroy();
  }
}
