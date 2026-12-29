import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { afterEach, describe, expect, it } from "vitest";
import { loadManifest } from "../src/manifest.js";
import {
  CoordinationRegistry,
  DistributedPolicyStore,
  MembershipAuditLog,
  P9CoordinatorServer,
  P9TransportClient,
  ThreatIntelEngine,
  defaultMembershipAuditPath,
  generateGatewayKeyPair,
  signMembershipAction,
  signPolicyBundle,
  signRegisterRequest,
} from "../src/p9.js";
import {
  IncidentResponseWorkflow,
  P10AlertEngine,
  P10HealthServer,
  P10OperationsRuntime,
  P10SecurityAuditStore,
  buildSecurityEvent,
  computeSecurityHealth,
  verifyAllSecurityAudits,
  verifyEvidenceBundle,
} from "../src/p10.js";
import { removeTempDirSync } from "../src/platform.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(HERE, "../dist/cli.js");

const P9_AUDIT_KEY = "p9-audit-key-0123456789abcdef0123456789";
const P9_REPLAY_KEY = "p9-replay-key-0123456789abcdef01234567";
const P10_AUDIT_KEY = "p10-audit-key-0123456789abcdef0123456789";
const HEALTH_TOKEN = "p10-health-bearer-token-0123456789abcdef";

const dirs: string[] = [];
const healthServers: P10HealthServer[] = [];
const coordServers: P9CoordinatorServer[] = [];
const rpcClients: P9TransportClient[] = [];

function makeDir(prefix = "pc-p10-ops-"): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(d);
  return d;
}

function httpGet(url: string, headers: Record<string, string> = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolveReq, reject) => {
    const req = http.get(url, { headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolveReq({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    req.on("error", reject);
  });
}

afterEach(async () => {
  while (rpcClients.length) rpcClients.pop()!.close();
  while (coordServers.length) await coordServers.pop()!.close().catch(() => {});
  while (healthServers.length) await healthServers.pop()!.close().catch(() => {});
  while (dirs.length) removeTempDirSync(dirs.pop()!);
});

describe("P10 Health & Readiness Endpoints", () => {
  it("reports healthy/degraded/unhealthy states safely, enforces non-loopback auth, and leaks no secrets", async () => {
    // Non-loopback bind without authToken MUST be rejected.
    expect(
      () =>
        new P10HealthServer({
          host: "0.0.0.0",
          port: 0,
          getHealth: () => computeSecurityHealth({ gatewayId: "gw-1", mode: "active", startedAt: Date.now() }),
        }),
    ).toThrow(/non-loopback host/i);

    let mode: "healthy" | "outage" = "healthy";
    const hs = new P10HealthServer({
      host: "127.0.0.1",
      port: 0,
      authToken: HEALTH_TOKEN,
      getHealth: () =>
        computeSecurityHealth({
          gatewayId: "gw-health",
          mode: "active",
          startedAt: Date.now() - 1_000,
          coordinator:
            mode === "healthy"
              ? { status: "healthy" }
              : { status: "unhealthy", reason: "failed Bearer sk-ant-api03-1234567890abcdef1234567890" },
          policy: { status: "healthy" },
          replay: mode === "healthy" ? { status: "healthy" } : { status: "unhealthy", reason: "backend down" },
        }),
    });
    healthServers.push(hs);
    const { url } = await hs.start();

    // Missing/wrong token -> 401.
    expect((await httpGet(`${url}/healthz`)).status).toBe(401);
    expect((await httpGet(`${url}/healthz`, { Authorization: "Bearer wrong-token" })).status).toBe(401);

    // Healthy -> 200 on both /healthz and /readyz.
    const hOk = await httpGet(`${url}/healthz`, { Authorization: `Bearer ${HEALTH_TOKEN}` });
    expect(hOk.status).toBe(200);
    expect(JSON.parse(hOk.body)).toMatchObject({ status: "healthy", ready: true });
    expect((await httpGet(`${url}/readyz`, { Authorization: `Bearer ${HEALTH_TOKEN}` })).status).toBe(200);

    // Outage -> 503 and secret scrubbed from reason.
    mode = "outage";
    const hBad = await httpGet(`${url}/healthz`, { Authorization: `Bearer ${HEALTH_TOKEN}` });
    expect(hBad.status).toBe(503);
    expect(hBad.body).not.toContain("sk-ant-api03");
    expect(hBad.body).toContain("[REDACTED:");
    expect((await httpGet(`${url}/readyz`, { Authorization: `Bearer ${HEALTH_TOKEN}` })).status).toBe(503);
    expect((await httpGet(`${url}/unknown`, { Authorization: `Bearer ${HEALTH_TOKEN}` })).status).toBe(404);
  });
});

describe("P10 Authorized Incident Response, Evidence Bundles & Unified Audit Verification", () => {
  it("enforces P9 authorization on quarantine/revocation/recovery and builds HMAC-verified bounded evidence bundles", () => {
    const dir = makeDir();
    const now = Date.now();
    const authKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();
    const rogueKp = generateGatewayKeyPair();

    const memAudit = new MembershipAuditLog(defaultMembershipAuditPath(dir), P9_AUDIT_KEY);
    const registry = new CoordinationRegistry({
      trustedAuthorities: [{ gateway_id: "auth-1", public_key_pem: authKp.publicKeyPem, roles: ["authority", "policy_publisher"] }],
      auditLog: memAudit,
      now,
    });
    const policyStore = new DistributedPolicyStore({ stateDir: join(dir, "pol"), hmacKey: P9_AUDIT_KEY });
    const intelEngine = new ThreatIntelEngine();
    const auditStore = new P10SecurityAuditStore({ stateDir: join(dir, "p10"), auditKey: P10_AUDIT_KEY });
    const alertEngine = new P10AlertEngine({ persistence: { stateDir: join(dir, "p10"), hmacKey: P10_AUDIT_KEY } });
    const workflow = new IncidentResponseWorkflow("auth-1");

    // Register & authorize gw-target.
    const regReq = signRegisterRequest(
      {
        gatewayId: "gw-target",
        publicKeyPem: gwKp.publicKeyPem,
        keyFingerprint: gwKp.fingerprint,
        incarnationId: "inc-1",
        timestamp: now,
        nonce: randomBytes(16).toString("base64url"),
      },
      gwKp.privateKeyPem,
    );
    expect(registry.register(regReq, now).ok).toBe(true);
    expect(
      registry.applyMembershipAction(
        signMembershipAction(
          {
            actorId: "auth-1",
            action: "authorize",
            targetGatewayId: "gw-target",
            roles: ["gateway"],
            reason: "initial",
            timestamp: now,
            nonce: randomBytes(16).toString("base64url"),
          },
          authKp.privateKeyPem,
        ),
        now,
      ).ok,
    ).toBe(true);

    // Unauthorized quarantine attempt (signed by regular gateway) MUST fail and be audited.
    const badQuarantine = workflow.quarantineTarget({
      signedPolicy: signPolicyBundle(
        {
          schemaVersion: "p9.policy/1",
          policyId: "q-bad",
          version: 1,
          parentHash: "genesis",
          issuedAt: now,
          expiresAt: now + 60_000,
          publisherId: "gw-target",
          keyFingerprint: gwKp.fingerprint,
          rules: { denyTools: [], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: ["srv-1"], minTrustByTool: {} },
        },
        gwKp.privateKeyPem,
      ),
      registry,
      policyStore,
      intelEngine,
      auditStore,
      alertEngine,
      now,
    });
    expect(badQuarantine.ok).toBe(false);

    // Authorized quarantine succeeds.
    const goodQuarantine = workflow.quarantineTarget({
      signedPolicy: signPolicyBundle(
        {
          schemaVersion: "p9.policy/1",
          policyId: "q-good",
          version: 1,
          parentHash: "genesis",
          issuedAt: now,
          expiresAt: now + 60_000,
          publisherId: "auth-1",
          keyFingerprint: authKp.fingerprint,
          rules: { denyTools: [], denyPaths: [], denyHosts: [], identityDeny: {}, serverQuarantine: ["srv-1"], minTrustByTool: {} },
        },
        authKp.privateKeyPem,
      ),
      registry,
      policyStore,
      intelEngine,
      auditStore,
      alertEngine,
      correlationId: "inc-cor-1",
      now,
    });
    expect(goodQuarantine.ok).toBe(true);
    expect(policyStore.evaluate({ server: "srv-1", tool: "read", now }).rule).toBe("p9.policy.server-quarantined");

    // Unauthorized revocation rejected.
    const badRevoke = workflow.revokeGateway({
      signedAction: signMembershipAction(
        {
          actorId: "gw-target",
          action: "revoke",
          targetGatewayId: "auth-1",
          reason: "rogue",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        rogueKp.privateKeyPem,
      ),
      registry,
      auditStore,
      alertEngine,
      now,
    });
    expect(badRevoke.ok).toBe(false);

    // Authorized revocation succeeds (sticky) and recovery of revoked gateway MUST fail.
    const goodRevoke = workflow.revokeGateway({
      signedAction: signMembershipAction(
        {
          actorId: "auth-1",
          action: "revoke",
          targetGatewayId: "gw-target",
          reason: "compromised",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        authKp.privateKeyPem,
      ),
      registry,
      auditStore,
      alertEngine,
      correlationId: "inc-cor-1",
      now,
    });
    expect(goodRevoke.ok).toBe(true);

    const recoverRevoked = workflow.recoverGateway({
      signedRegister: signRegisterRequest(
        {
          gatewayId: "gw-target",
          publicKeyPem: gwKp.publicKeyPem,
          keyFingerprint: gwKp.fingerprint,
          incarnationId: "inc-2",
          timestamp: now,
          nonce: randomBytes(16).toString("base64url"),
        },
        gwKp.privateKeyPem,
      ),
      registry,
      auditStore,
      alertEngine,
      now,
    });
    expect(recoverRevoked.ok).toBe(false);
    expect(recoverRevoked.rule).toBe("p9.coord.revoked");

    // Unified audit verification across P9 membership + P10 security logs.
    const unified = verifyAllSecurityAudits({
      p9MembershipFile: defaultMembershipAuditPath(dir),
      p9AuditKey: P9_AUDIT_KEY,
      p10File: auditStore.auditFile,
      p10AuditKey: P10_AUDIT_KEY,
    });
    expect(unified.ok).toBe(true);

    // Tampering a single log causes unified verification to fail closed.
    const badUnified = verifyAllSecurityAudits({
      p9MembershipFile: defaultMembershipAuditPath(dir),
      p9AuditKey: "wrong-key-0123456789abcdef0123456789",
      p10File: auditStore.auditFile,
      p10AuditKey: P10_AUDIT_KEY,
    });
    expect(badUnified.ok).toBe(false);

    // Evidence bundle is HMAC-verified, bounded, and contains zero private key material.
    const bundle = workflow.collectEvidenceBundle({
      correlationId: "inc-cor-1",
      health: computeSecurityHealth({ gatewayId: "auth-1", mode: "active", startedAt: now }),
      auditStore,
      alertEngine,
      registry,
      policyStore,
      auditVerification: unified,
      hmacKey: P10_AUDIT_KEY,
      now,
    });
    expect(verifyEvidenceBundle(bundle, P10_AUDIT_KEY)).toBe(true);
    expect(verifyEvidenceBundle({ ...bundle, truncated: true }, P10_AUDIT_KEY)).toBe(false);
    expect(JSON.stringify(bundle)).not.toContain("PRIVATE KEY");
  });

  it("integrates live P9CoordinatorServer events, manifest env isolation, and P10 ops CLI commands", async () => {
    const dir = makeDir("pc-p10-cli-");
    const p10Dir = join(dir, "p10-state");
    const coordKp = generateGatewayKeyPair();
    const gwKp = generateGatewayKeyPair();

    const opsRuntime = new P10OperationsRuntime(
      {
        mode: "active",
        audit_key_env: "PINCULLIS_P10_AUDIT_KEY",
        state_dir: p10Dir,
        alerts: { auth_failure_threshold: 2, replay_threshold: 1, window_ms: 60_000, dedup_window_ms: 30_000, max_alerts: 100 },
        retention: { max_events: 1000, max_evidence_bytes: 262_144 },
      },
      dir,
      "coord-1",
      { PINCULLIS_P10_AUDIT_KEY: P10_AUDIT_KEY },
    );
    await opsRuntime.start();

    const coord = new P9CoordinatorServer({
      gatewayId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      auditKey: P9_AUDIT_KEY,
      replayHmacKey: P9_REPLAY_KEY,
      stateDir: join(dir, "coord"),
      onSecurityEvent: (ev) => {
        opsRuntime.recordEvent(ev);
      },
    });
    coordServers.push(coord);
    const { url } = await coord.start(0, "127.0.0.1");

    const coordCli = new P9TransportClient({
      url,
      senderId: "coord-1",
      privateKeyPem: coordKp.privateKeyPem,
      publicKeyPem: coordKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    const gwCli = new P9TransportClient({
      url,
      senderId: "gw-1",
      privateKeyPem: gwKp.privateKeyPem,
      publicKeyPem: gwKp.publicKeyPem,
      coordinatorGatewayId: "coord-1",
      coordinatorPublicKeyPem: coordKp.publicKeyPem,
    });
    rpcClients.push(coordCli, gwCli);

    // Register, authorize, replay twice -> coordinator emits P10 replay event + alert!
    await gwCli.call(
      "membership.register",
      signRegisterRequest(
        {
          gatewayId: "gw-1",
          publicKeyPem: gwKp.publicKeyPem,
          keyFingerprint: gwKp.fingerprint,
          incarnationId: "inc-1",
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        gwKp.privateKeyPem,
      ),
    );
    await coordCli.call(
      "membership.action",
      signMembershipAction(
        {
          actorId: "coord-1",
          action: "authorize",
          targetGatewayId: "gw-1",
          roles: ["gateway"],
          reason: "ok",
          timestamp: Date.now(),
          nonce: randomBytes(16).toString("base64url"),
        },
        coordKp.privateKeyPem,
      ),
    );
    const dupPayload = { replayKeyHash: "d".repeat(64), expiresAt: Date.now() + 60_000, gatewayId: "gw-1", operation: "rt:read" };
    expect((await gwCli.call("replay.consume", dupPayload)).ok).toBe(true);
    expect((await gwCli.call("replay.consume", dupPayload)).rule).toBe("p9.replay.duplicate");
    expect(opsRuntime.getAlertEngine().listAlerts().some((a) => a.ruleId === "p10.alert.replay-attack")).toBe(true);
    await opsRuntime.close();

    // Manifest rejects exposing P10 reserved env var to upstream server.
    const badMf = join(dir, "bad.yaml");
    writeFileSync(
      badMf,
      stringify({
        version: 1,
        default: "deny",
        servers: { s: { command: process.execPath, args: [], env_allow: ["PINCULLIS_P10_AUDIT_KEY"], tools: {} } },
        p10: { mode: "active", audit_key_env: "PINCULLIS_P10_AUDIT_KEY", state_dir: p10Dir },
      }),
    );
    expect(() => loadManifest(badMf)).toThrow(/reserved P10 environment variable/i);

    // Valid manifest for CLI ops commands.
    const mf = join(dir, "pincullis.yaml");
    writeFileSync(
      mf,
      stringify({
        version: 1,
        default: "deny",
        servers: { s: { command: process.execPath, args: [], env_allow: [], tools: {} } },
        p10: { mode: "active", audit_key_env: "PINCULLIS_P10_AUDIT_KEY", state_dir: p10Dir },
      }),
    );
    const cliEnv = {
      ...process.env,
      PINCULLIS_P9_AUDIT_KEY: P9_AUDIT_KEY,
      PINCULLIS_P10_AUDIT_KEY: P10_AUDIT_KEY,
    };

    const statusOut = JSON.parse(execFileSync(process.execPath, [CLI, "ops", "status", "-m", mf, "--json"], { env: cliEnv, encoding: "utf8" }));
    expect(statusOut.p10.enabled).toBe(true);

    const healthOut = JSON.parse(execFileSync(process.execPath, [CLI, "ops", "health", "-m", mf, "--json"], { env: cliEnv, encoding: "utf8" }));
    expect(healthOut.subsystems.audit.status).toBe("healthy");

    const verifyOut = JSON.parse(
      execFileSync(
        process.execPath,
        [
          CLI,
          "ops",
          "audit-verify",
          "--p9-membership",
          defaultMembershipAuditPath(join(dir, "coord")),
          "--p10",
          join(p10Dir, "pincullis.p10.audit.jsonl"),
          "--json",
        ],
        { env: cliEnv, encoding: "utf8" },
      ),
    );
    expect(verifyOut.ok).toBe(true);

    const incOut = JSON.parse(
      execFileSync(process.execPath, [CLI, "ops", "incidents", "--state-dir", p10Dir, "--json"], { env: cliEnv, encoding: "utf8" }),
    );
    expect(incOut.alerts.some((a: { ruleId: string }) => a.ruleId === "p10.alert.replay-attack")).toBe(true);

    // Ensure event record helper works cleanly via public export.
    const sample = buildSecurityEvent({
      gatewayId: "gw-1",
      source: "cli",
      category: "lifecycle",
      severity: "info",
      outcome: "allow",
      rule: "p10.cli.checked",
      summary: "cli verification passed",
    });
    expect(sample.schemaVersion).toBe("p10.event/1");
  });
});
