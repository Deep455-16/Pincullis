#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { Command } from "commander";
import { formatTable, runSuite } from "./attack/suite.js";
import { demo } from "./demo.js";
import { STARTER } from "./init.js";
import { learn } from "./learn.js";
import { createLock, verify } from "./lock.js";
import { loadManifest, type Manifest } from "./manifest.js";
import { launchHash } from "./pin.js";
import { formatProtectResult, protect, ProtectError, unprotect } from "./protect.js";
import { serve } from "./proxy.js";
import { verifyEvidenceLog } from "./detect.js";
import { detectCapabilities } from "./platform.js";
import { readFileSync } from "node:fs";
import { evaluateManifestRedteam, formatRedteamReport, redteamExitCode, runRedteamSuite } from "./redteam.js";
import {
  generateReport,
  renderReport,
  reportExitCode,
  ReportError,
  writeReportFile,
  type ReportFormat,
} from "./report.js";
import { formatScanReport, scan, scanExitCode } from "./scan.js";
import { derivePublicKeyPem, generateGatewayKeyPair, P9CoordinatorServer } from "./p9.js";
import {
  P10AlertEngine,
  computeSecurityHealth,
  verifyAllSecurityAudits,
  type P10Severity,
} from "./p10.js";
import {
  LegacySseMcpGateway,
  PincullisDesktopBackend,
  PincullisDesktopServer,
  PincullisSkillManager,
  RemoteMcpSecurityGate,
  StreamableHttpMcpGateway,
  executeSkillIntent,
} from "./p12.js";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join, resolve } from "node:path";

const program = new Command("pincullis").description("A fail-closed gate between AI agents and MCP servers").version("0.1.0");
const command = (name: string, description: string) =>
  program.command(name).description(description).option("-m, --manifest <file>", "manifest file", "pincullis.yaml");

function serverFor(manifest: Manifest, [cmd, ...args]: string[]): string {
  const found = Object.entries(manifest.servers).find(([, s]) => launchHash(s.command, s.args) === launchHash(cmd, args));
  if (!found) throw new Error(`BLOCKED ${cmd}: launch matches rule default-deny. To allow: add this command and args under servers, then run \`pincullis lock\`.`);
  return found[0];
}

command("init", "create a starter manifest").action(({ manifest }) => {
  writeFileSync(manifest, STARTER, { flag: "wx" });
  console.log(`wrote ${manifest}`);
});
command("lock", "pin every server launch and tool definition").action(async ({ manifest }) => {
  const lock = await createLock(loadManifest(manifest));
  for (const [name, server] of Object.entries(lock.servers))
    for (const [tool, t] of Object.entries(server.tools)) console.log(`pinned ${name}.${tool}: ${t.descriptionPreview}`);
  console.log("Read the descriptions above: locking approves them.");
});
command("verify", "compare live tools to the lock").action(async ({ manifest }) => {
  const problems = await verify(loadManifest(manifest));
  for (const p of problems) console.error(`MISMATCH ${p.tool} (rule ${p.rule}): ${p.message}`);
  if (problems.length) process.exitCode = 1;
  else console.log("All tools match the lock.");
});
command("run", "proxy a server: run -- <command> [args]").argument("<server...>").action(async (server, { manifest }) => {
  const m = loadManifest(manifest);
  await serve(m, serverFor(m, server));
});
command("learn", "observe a session and draft a manifest").argument("<server...>").action(async (server, { manifest }) => {
  const m = loadManifest(manifest);
  await learn(m, serverFor(m, server));
});
program
  .command("scan [paths...]")
  .description("passively scan MCP client configs without starting servers")
  .option("--json", "output scan report as JSON")
  .option("--verify", "run live verify on locked Pincullis servers (asks confirmation first)")
  .option("-y, --yes", "confirm live verify without prompting")
  .action(async (paths: string[], opts: { json?: boolean; verify?: boolean; yes?: boolean }) => {
    const confirm = opts.verify
      ? opts.yes
        ? async () => true
        : async (candidates: { name: string }[]) => {
            if (!process.stdin.isTTY) {
              process.stderr.write("Skipping live verify: non-interactive stdin (pass -y/--yes to confirm).\n");
              return false;
            }
            const rl = createInterface({ input: process.stdin, output: process.stderr });
            try {
              const names = candidates.map((c) => c.name).join(", ");
              const ans = await rl.question(`Live verify will start ${candidates.length} locked MCP server(s) (${names}). Continue? [y/N] `);
              return /^y(es)?$/i.test(ans.trim());
            } finally {
              rl.close();
            }
          }
      : undefined;
    const report = await scan(paths, { verify: opts.verify, confirm });
    console.log(opts.json ? JSON.stringify(report, null, 2) : formatScanReport(report));
    process.exitCode = scanExitCode(report);
  });
program
  .command("protect [config]")
  .description("safely route an MCP server behind Pincullis with an integrity-verified backup")
  .option("-c, --config <file>", "MCP client configuration file")
  .option("-s, --server <name>", "server name to protect (required when multiple exist)")
  .option("-m, --manifest <file>", "Pincullis manifest file")
  .option("--require-manifest", "fail if the manifest file does not already exist")
  .option("--lock", "create or update the lockfile and verify live tool definitions")
  .option("--verify", "run live verify against an existing lockfile before writing config")
  .option("--dry-run", "preview the redacted diff without modifying any files")
  .option("--json", "output result as JSON")
  .option("-y, --yes", "confirm changes without prompting")
  .action(async (positionalConfig: string | undefined, opts: {
    config?: string;
    server?: string;
    manifest?: string;
    requireManifest?: boolean;
    lock?: boolean;
    verify?: boolean;
    dryRun?: boolean;
    json?: boolean;
    yes?: boolean;
  }) => {
    const configPath = opts.config ?? positionalConfig;
    try {
      if (!configPath) throw new ProtectError("config.missing", "pass a config file via --config <file> or positional argument");
      const result = await protect({
        configPath,
        serverName: opts.server,
        manifestPath: opts.manifest,
        requireManifest: opts.requireManifest,
        lock: opts.lock,
        verify: opts.verify,
        dryRun: opts.dryRun,
        yes: opts.yes,
        confirm: async (preview) => {
          if (!process.stdin.isTTY) {
            process.stderr.write("Confirmation required: non-interactive stdin (pass -y/--yes to apply).\n");
            return false;
          }
          if (preview.diff) process.stderr.write(`${preview.diff}\n`);
          const rl = createInterface({ input: process.stdin, output: process.stderr });
          try {
            const ans = await rl.question(`Apply protection to server "${preview.serverName}" in ${preview.configPath}? [y/N] `);
            return /^y(es)?$/i.test(ans.trim());
          } finally {
            rl.close();
          }
        },
      });
      console.log(opts.json ? JSON.stringify(result, null, 2) : formatProtectResult(result));
    } catch (e) {
      const rule = e instanceof ProtectError ? e.rule : "protect.failed";
      const message = e instanceof Error ? e.message : String(e);
      if (opts.json) {
        console.log(JSON.stringify({ action: "protect", status: "FAILED", rule, error: message }, null, 2));
      } else {
        console.error(message);
      }
      process.exitCode = 1;
    }
  });
program
  .command("unprotect [config]")
  .description("restore an MCP server from its integrity-verified Pincullis backup")
  .option("-c, --config <file>", "MCP client configuration file")
  .option("-s, --server <name>", "server name to restore (required when multiple exist)")
  .option("--backup-id <id>", "specific backup identifier to restore")
  .option("--dry-run", "preview the redacted restore diff without modifying any files")
  .option("--json", "output result as JSON")
  .option("-y, --yes", "confirm restoration without prompting")
  .action(async (positionalConfig: string | undefined, opts: {
    config?: string;
    server?: string;
    backupId?: string;
    dryRun?: boolean;
    json?: boolean;
    yes?: boolean;
  }) => {
    const configPath = opts.config ?? positionalConfig;
    try {
      if (!configPath) throw new ProtectError("config.missing", "pass a config file via --config <file> or positional argument");
      const result = await unprotect({
        configPath,
        serverName: opts.server,
        backupId: opts.backupId,
        dryRun: opts.dryRun,
        yes: opts.yes,
        confirm: async (preview) => {
          if (!process.stdin.isTTY) {
            process.stderr.write("Confirmation required: non-interactive stdin (pass -y/--yes to restore).\n");
            return false;
          }
          if (preview.diff) process.stderr.write(`${preview.diff}\n`);
          const rl = createInterface({ input: process.stdin, output: process.stderr });
          try {
            const ans = await rl.question(`Restore server "${preview.serverName}" in ${preview.configPath} from backup ${preview.backupId}? [y/N] `);
            return /^y(es)?$/i.test(ans.trim());
          } finally {
            rl.close();
          }
        },
      });
      console.log(opts.json ? JSON.stringify(result, null, 2) : formatProtectResult(result));
    } catch (e) {
      const rule = e instanceof ProtectError ? e.rule : "unprotect.failed";
      const message = e instanceof Error ? e.message : String(e);
      if (opts.json) {
        console.log(JSON.stringify({ action: "unprotect", status: "FAILED", rule, error: message }, null, 2));
      } else {
        console.error(message);
      }
      process.exitCode = 1;
    }
  });
program
  .command("platform")
  .description("report honest per-platform security capabilities (sandbox, process monitoring, Job Objects)")
  .option("--json", "output JSON")
  .action((opts: { json?: boolean }) => {
    const caps = detectCapabilities();
    if (opts.json) return void console.log(JSON.stringify(caps, null, 2));
    console.log(`platform: ${caps.platform}\nos sandbox: ${caps.osSandbox.available ? "available" : "UNAVAILABLE"} (${caps.osSandbox.backend}) - ${caps.osSandbox.reason}`);
    console.log(`process observer: ${caps.processObserver.available ? "available" : "UNAVAILABLE"} (${caps.processObserver.id}) - ${caps.processObserver.reason}`);
    console.log(`process isolation: ${caps.processIsolation}; job objects: ${caps.jobObject}`);
    for (const n of caps.notes) console.log(`note: ${n}`);
  });
program
  .command("evidence-verify <file>")
  .description("verify the hash chain of a pincullis.detections.jsonl evidence log")
  .action((file: string) => {
    const v = verifyEvidenceLog(readFileSync(file, "utf8"));
    console.log(v.ok ? `OK: ${v.records} records, chain intact (head ${v.lastHash})` : `TAMPERED:\n${v.problems.join("\n")}`);
    process.exitCode = v.ok ? 0 : 1;
  });
program
  .command("redteam")
  .description("evaluate hostile tool calls against policy only (or run the 6-category --suite)")
  .option("-m, --manifest <file>", "manifest file", "pincullis.yaml")
  .option("--suite", "run the 54-case isolated adversarial suite against controlled fixtures")
  .option("--strict", "exit non-zero on known limitations and medium gaps too")
  .option("--json", "output report as JSON")
  .action(async (opts: { manifest: string; suite?: boolean; strict?: boolean; json?: boolean }) => {
    const report = opts.suite ? await runRedteamSuite() : evaluateManifestRedteam(opts.manifest);
    console.log(opts.json ? JSON.stringify(report, null, 2) : formatRedteamReport(report));
    process.exitCode = redteamExitCode(report, Boolean(opts.strict));
  });
program
  .command("report [paths...]")
  .description("generate a security posture report in JSON, Markdown, or self-contained HTML")
  .option("-m, --manifest <file>", "explicit Pincullis manifest file")
  .option("-a, --audit <file>", "explicit Pincullis audit log file")
  .option("-f, --format <format>", "output format: json, markdown, or html", "markdown")
  .option("--json", "shorthand for --format json")
  .option("-o, --output <path>", "write report atomically (0600) to file")
  .option("--no-suite", "skip running the isolated 54-case P4 red-team suite")
  .option("--strict", "exit non-zero unless posture is PROTECTED with no open findings or missing evidence")
  .action(async (paths: string[], opts: {
    manifest?: string;
    audit?: string;
    format: string;
    json?: boolean;
    output?: string;
    suite?: boolean;
    strict?: boolean;
  }) => {
    try {
      const normalized = opts.format.toLowerCase();
      if (normalized !== "json" && normalized !== "markdown" && normalized !== "html") {
        throw new ReportError("report.invalid-format", `unsupported format "${opts.format}" (expected json, markdown, or html)`);
      }
      if (opts.json && normalized !== "json" && normalized !== "markdown") {
        throw new ReportError("report.invalid-format", "cannot combine --json with non-json --format");
      }
      const format: ReportFormat = opts.json ? "json" : (normalized as ReportFormat);
      const report = await generateReport({
        paths,
        manifestPath: opts.manifest,
        auditPath: opts.audit,
        runSuite: opts.suite !== false,
      });
      const rendered = renderReport(report, format);
      if (opts.output) {
        const written = writeReportFile(opts.output, rendered);
        process.stderr.write(`wrote ${format} report ${report.reportId} to ${written}\n`);
      } else {
        process.stdout.write(rendered);
      }
      process.exitCode = reportExitCode(report, Boolean(opts.strict));
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      console.error(message);
      process.exitCode = 1;
    }
  });
const p9Cmd = program.command("p9").description("distributed MCP security (P9) utilities");
p9Cmd
  .command("keygen")
  .description("generate an Ed25519 gateway identity keypair")
  .option("--json", "output JSON")
  .action((opts: { json?: boolean }) => {
    const kp = generateGatewayKeyPair();
    if (opts.json) {
      console.log(JSON.stringify(kp, null, 2));
      return;
    }
    console.log(`fingerprint: ${kp.fingerprint}\n`);
    console.log(kp.publicKeyPem);
    console.log(kp.privateKeyPem);
  });
p9Cmd
  .command("coordinator")
  .description("run a P9 distributed coordination, policy, intel, and replay server")
  .requiredOption("--state-dir <dir>", "persistent coordinator state directory")
  .requiredOption("--gateway-id <id>", "coordinator gateway identity ID")
  .option("--host <host>", "bind host (non-loopback requires TLS 1.3 + mTLS or --trusted-tls-terminator)", "127.0.0.1")
  .option("--port <port>", "bind port", "8443")
  .option("--tls-cert <file>", "server TLS certificate PEM file (TLS 1.3)")
  .option("--tls-key <file>", "server TLS private key PEM file (TLS 1.3)")
  .option("--tls-ca <file>", "CA bundle PEM file for mutual TLS client certificate verification")
  .option("--trusted-tls-terminator", "explicitly allow plain HTTP behind a trusted external TLS terminator on non-loopback")
  .action(async (opts: {
    stateDir: string;
    gatewayId: string;
    host: string;
    port: string;
    tlsCert?: string;
    tlsKey?: string;
    tlsCa?: string;
    trustedTlsTerminator?: boolean;
  }) => {
    const priv = process.env.PINCULLIS_P9_PRIVATE_KEY;
    const auditKey = process.env.PINCULLIS_P9_AUDIT_KEY;
    const replayKey = process.env.PINCULLIS_P9_REPLAY_KEY;
    if (!priv || !auditKey || !replayKey) {
      throw new Error("PINCULLIS_P9_PRIVATE_KEY, PINCULLIS_P9_AUDIT_KEY, and PINCULLIS_P9_REPLAY_KEY are required");
    }
    const port = Number(opts.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`invalid port: ${opts.port}`);
    const hasAnyTls = Boolean(opts.tlsCert || opts.tlsKey || opts.tlsCa);
    const tlsCfg = hasAnyTls
      ? {
          cert_file: opts.tlsCert,
          key_file: opts.tlsKey,
          ca_file: opts.tlsCa,
          reject_unauthorized: true as const,
        }
      : undefined;
    const server = new P9CoordinatorServer({
      gatewayId: opts.gatewayId,
      privateKeyPem: priv,
      publicKeyPem: derivePublicKeyPem(priv),
      auditKey,
      replayHmacKey: replayKey,
      stateDir: opts.stateDir,
      tls: tlsCfg,
      trustedTlsTerminator: Boolean(opts.trustedTlsTerminator),
    });
    const info = await server.start(port, opts.host);
    process.stderr.write(`P9 coordinator ${opts.gatewayId} listening on ${info.url}\n`);
    await new Promise<void>((resolve) => {
      const stop = () => {
        void server.close().finally(resolve);
      };
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
  });
p9Cmd
  .command("status")
  .description("inspect P9 distributed security configuration in a manifest")
  .option("-m, --manifest <file>", "manifest file", "pincullis.yaml")
  .option("--json", "output JSON")
  .action((opts: { manifest: string; json?: boolean }) => {
    const m = loadManifest(opts.manifest);
    const info = m.p9
      ? {
          enabled: m.p9.mode !== "off",
          mode: m.p9.mode,
          gatewayId: m.p9.gateway_id,
          coordinatorUrl: m.p9.coordinator?.url ?? null,
          replayBackend: m.p9.replay?.backend ?? null,
          requireSignedPolicy: m.p9.policy.require_signed,
          intelEnabled: m.p9.intel.enabled,
          trustedAuthorities: m.p9.trusted_authorities.map((a) => a.gateway_id),
        }
      : { enabled: false, mode: "off" };
    console.log(opts.json ? JSON.stringify(info, null, 2) : JSON.stringify(info));
  });

const opsCmd = program.command("ops").description("security operations, observability, and audit utilities (P10)");
opsCmd
  .command("status")
  .description("inspect P8/P9/P10 security configuration status without exposing secrets")
  .option("-m, --manifest <file>", "manifest file", "pincullis.yaml")
  .option("--json", "output JSON")
  .action((opts: { manifest: string; json?: boolean }) => {
    const m = loadManifest(opts.manifest);
    const info = {
      servers: Object.keys(m.servers),
      p8: { enabled: Boolean(m.p8 && m.p8.mode !== "off"), mode: m.p8?.mode ?? "off" },
      p9: {
        enabled: Boolean(m.p9 && m.p9.mode !== "off"),
        mode: m.p9?.mode ?? "off",
        gatewayId: m.p9?.gateway_id ?? null,
        replayBackend: m.p9?.replay?.backend ?? null,
      },
      p10: {
        enabled: Boolean(m.p10 && m.p10.mode !== "off"),
        mode: m.p10?.mode ?? "off",
        healthEndpointEnabled: Boolean(m.p10?.health?.enabled),
        healthHost: m.p10?.health?.host ?? null,
        stateDir: m.p10?.state_dir ?? null,
      },
    };
    console.log(opts.json ? JSON.stringify(info, null, 2) : JSON.stringify(info));
  });
opsCmd
  .command("health")
  .description("run secret-free local security health diagnostics for a manifest")
  .option("-m, --manifest <file>", "manifest file", "pincullis.yaml")
  .option("--json", "output JSON")
  .action((opts: { manifest: string; json?: boolean }) => {
    const m = loadManifest(opts.manifest);
    const p10StateDir = m.p10
      ? isAbsolute(m.p10.state_dir)
        ? m.p10.state_dir
        : resolve(m.dir, m.p10.state_dir)
      : undefined;
    const p10AuditKey = m.p10 ? process.env[m.p10.audit_key_env] : undefined;
    const p10AuditFile = p10StateDir ? join(p10StateDir, "pincullis.p10.audit.jsonl") : undefined;
    const auditRes = p10AuditFile && p10AuditKey
      ? verifyAllSecurityAudits({ p10File: p10AuditFile, p10AuditKey })
      : undefined;
    const snap = computeSecurityHealth({
      gatewayId: m.p9?.gateway_id ?? "local",
      mode: m.p10?.mode ?? "off",
      startedAt: Date.now(),
      coordinator: m.p9?.coordinator ? { status: "degraded", reason: "static check only; not probed live" } : { status: "disabled", reason: "not configured" },
      policy: m.p9?.policy.require_signed ? { status: "degraded", reason: "requires live coordinator sync" } : { status: "healthy" },
      replay: m.p9?.replay ? { status: "degraded", reason: "static check only; not probed live" } : { status: "disabled", reason: "not configured" },
      audit: auditRes
        ? auditRes.ok
          ? { status: "healthy" }
          : { status: "unhealthy", reason: auditRes.checks[0]?.problem ?? "audit verification failed" }
        : { status: "disabled", reason: "no P10 audit key provided" },
    });
    console.log(opts.json ? JSON.stringify(snap, null, 2) : JSON.stringify(snap));
    process.exitCode = snap.status === "unhealthy" ? 1 : 0;
  });
opsCmd
  .command("audit-verify")
  .description("verify integrity across P7, P8, P9 membership, and P10 security audit logs")
  .option("--p7 <file>", "P7 pincullis.detections.jsonl file")
  .option("--p8 <file>", "P8 audit jsonl file (uses PINCULLIS_P8_AUDIT_KEY)")
  .option("--p9-membership <file>", "P9 membership audit jsonl file (uses PINCULLIS_P9_AUDIT_KEY)")
  .option("--p10 <file>", "P10 security audit jsonl file (uses PINCULLIS_P10_AUDIT_KEY)")
  .option("--json", "output JSON")
  .action((opts: { p7?: string; p8?: string; p9Membership?: string; p10?: string; json?: boolean }) => {
    const res = verifyAllSecurityAudits({
      p7File: opts.p7,
      p8File: opts.p8,
      p8Key: process.env.PINCULLIS_P8_AUDIT_KEY,
      p9MembershipFile: opts.p9Membership,
      p9AuditKey: process.env.PINCULLIS_P9_AUDIT_KEY,
      p10File: opts.p10,
      p10AuditKey: process.env.PINCULLIS_P10_AUDIT_KEY,
    });
    console.log(opts.json ? JSON.stringify(res, null, 2) : JSON.stringify(res));
    process.exitCode = res.ok ? 0 : 1;
  });
opsCmd
  .command("incidents")
  .description("inspect integrity-verified P10 security alerts and incidents")
  .requiredOption("--state-dir <dir>", "P10 state directory")
  .option("--severity <level>", "minimum severity (info|low|medium|high|critical)")
  .option("--json", "output JSON")
  .action((opts: { stateDir: string; severity?: string; json?: boolean }) => {
    const key = process.env.PINCULLIS_P10_AUDIT_KEY;
    if (!key) throw new Error("PINCULLIS_P10_AUDIT_KEY is required to verify and read alerts.state.json");
    const engine = new P10AlertEngine({ persistence: { stateDir: opts.stateDir, hmacKey: key } });
    const alerts = engine.listAlerts({ minSeverity: opts.severity as P10Severity | undefined });
    console.log(opts.json ? JSON.stringify({ alerts }, null, 2) : JSON.stringify({ alerts }));
  });

program
  .command("desktop")
  .description("launch the authenticated loopback-only Pincullis Desktop management UI and API")
  .option("--port <port>", "loopback port (0 for ephemeral)", "0")
  .option("--state-dir <dir>", "desktop state directory")
  .option("--json", "print server URL and metadata as JSON")
  .action(async (opts: { port: string; stateDir?: string; json?: boolean }) => {
    const port = Number(opts.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`invalid port: ${opts.port}`);
    const cliDir = dirname(fileURLToPath(import.meta.url));
    const uiDir = resolve(cliDir, "..", "desktop", "ui");
    const backend = new PincullisDesktopBackend({
      stateDir: opts.stateDir,
      cliPath: fileURLToPath(import.meta.url),
    });
    const server = new PincullisDesktopServer({ backend, host: "127.0.0.1", port, uiDir });
    const info = await server.start();
    if (opts.json) {
      console.log(JSON.stringify({ url: info.url, host: info.host, port: info.port, stateDir: backend.stateDir }));
    } else {
      console.log(`Pincullis Desktop listening at ${info.url} (loopback-only, authenticated)`);
      console.log(`State directory: ${backend.stateDir}`);
    }
    await new Promise<void>((resolvePromise) => {
      const stop = () => {
        void Promise.all([server.close(), backend.shutdown()]).finally(resolvePromise);
      };
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
  });

program
  .command("proxy-http")
  .description("run an authenticated loopback Streamable HTTP MCP gateway")
  .requiredOption("-m, --manifest <file>", "manifest file")
  .requiredOption("-s, --server <name>", "server name in manifest")
  .requiredOption("--upstream <url>", "upstream MCP Streamable HTTP URL (https:// or loopback http://)")
  .option("--auth-env <envVar>", "environment variable name containing upstream Bearer token")
  .option("--port <port>", "loopback port (0 for ephemeral)", "0")
  .action(async (opts: { manifest: string; server: string; upstream: string; authEnv?: string; port: string }) => {
    const manifest = loadManifest(opts.manifest);
    const gate = new RemoteMcpSecurityGate({
      manifest,
      serverName: opts.server,
      upstreamUrl: opts.upstream,
      upstreamAuthEnv: opts.authEnv,
    });
    const gw = new StreamableHttpMcpGateway({ gate, host: "127.0.0.1", port: Number(opts.port) });
    const info = await gw.start();
    console.log(JSON.stringify({ url: info.url, host: info.host, port: info.port, transport: "streamable-http", tokenConfigured: true }));
    await new Promise<void>((r) => {
      const stop = () => void gw.close().finally(r);
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
  });

program
  .command("proxy-sse")
  .description("run an authenticated loopback legacy SSE MCP gateway")
  .requiredOption("-m, --manifest <file>", "manifest file")
  .requiredOption("-s, --server <name>", "server name in manifest")
  .requiredOption("--upstream <url>", "upstream MCP HTTP endpoint (https:// or loopback http://)")
  .option("--auth-env <envVar>", "environment variable name containing upstream Bearer token")
  .option("--port <port>", "loopback port (0 for ephemeral)", "0")
  .action(async (opts: { manifest: string; server: string; upstream: string; authEnv?: string; port: string }) => {
    const manifest = loadManifest(opts.manifest);
    const gate = new RemoteMcpSecurityGate({
      manifest,
      serverName: opts.server,
      upstreamUrl: opts.upstream,
      upstreamAuthEnv: opts.authEnv,
    });
    const gw = new LegacySseMcpGateway({ gate, host: "127.0.0.1", port: Number(opts.port) });
    const info = await gw.start();
    console.log(JSON.stringify({ url: info.url, host: info.host, port: info.port, transport: "sse", tokenConfigured: true }));
    await new Promise<void>((r) => {
      const stop = () => void gw.close().finally(r);
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
  });

const skillCmd = program.command("skill").description("manage and run the /pincullis conversational skill edition");
skillCmd
  .command("status")
  .description("check /pincullis skill installation and version compatibility")
  .option("--home <dir>", "override home directory")
  .option("--json", "output JSON")
  .action((opts: { home?: string; json?: boolean }) => {
    const mgr = new PincullisSkillManager({ home: opts.home });
    const status = mgr.getStatus();
    console.log(opts.json ? JSON.stringify(status, null, 2) : `Pincullis Skill v${status.packageVersion}: ${status.installedCount}/${status.hosts.length} host(s) installed (compatible=${status.compatibility.compatible})`);
  });
skillCmd
  .command("install")
  .description("install the /pincullis skill into supported IDE/agent skill directories")
  .option("--host <id>", "target host (all|antigravity|cursor|claude-desktop|vscode)", "all")
  .option("--home <dir>", "override home directory")
  .option("--confirm", "explicitly confirm writing skill files", false)
  .option("--json", "output JSON")
  .action((opts: { host: string; home?: string; confirm: boolean; json?: boolean }) => {
    const mgr = new PincullisSkillManager({ home: opts.home });
    const res = mgr.install(opts.host, opts.confirm);
    console.log(opts.json ? JSON.stringify(res, null, 2) : res.results.map((r) => `Installed for ${r.displayName}: ${r.path}`).join("\n"));
  });
skillCmd
  .command("remove")
  .description("remove the /pincullis skill from supported IDE/agent skill directories")
  .option("--host <id>", "target host (all|antigravity|cursor|claude-desktop|vscode)", "all")
  .option("--home <dir>", "override home directory")
  .option("--confirm", "explicitly confirm removing skill files", false)
  .option("--json", "output JSON")
  .action((opts: { host: string; home?: string; confirm: boolean; json?: boolean }) => {
    const mgr = new PincullisSkillManager({ home: opts.home });
    const res = mgr.remove(opts.host, opts.confirm);
    console.log(opts.json ? JSON.stringify(res, null, 2) : res.results.map((r) => `${r.hostId}: ${r.removed ? "removed" : "not installed"}`).join("\n"));
  });
skillCmd
  .command("run <intent>")
  .description("execute a conversational /pincullis command through the shared Pincullis backend")
  .option("--state-dir <dir>", "desktop state directory")
  .option("--confirm", "explicitly confirm mutating action", false)
  .option("--json", "output JSON")
  .action(async (intent: string, opts: { stateDir?: string; confirm: boolean; json?: boolean }) => {
    const backend = new PincullisDesktopBackend({ stateDir: opts.stateDir });
    try {
      const res = await executeSkillIntent(backend, intent, { confirm: opts.confirm });
      console.log(opts.json ? JSON.stringify(res, null, 2) : res.summary);
      process.exitCode = res.ok ? 0 : 1;
    } finally {
      await backend.shutdown();
    }
  });

program.command("attack").description("run the attack suite").action(async () => console.log(formatTable(await runSuite())));
program.command("demo").description("run the scripted demo").action(demo);

program.parseAsync(process.argv, { from: "node" }).catch((e: Error) => {
  console.error(e.message);
  process.exit(1);
});
