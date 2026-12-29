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

program.command("attack").description("run the attack suite").action(async () => console.log(formatTable(await runSuite())));
program.command("demo").description("run the scripted demo").action(demo);

program.parseAsync().catch((e: Error) => {
  console.error(e.message);
  process.exit(1);
});
