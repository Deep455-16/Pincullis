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
import { serve } from "./proxy.js";
import { formatScanReport, scan, scanExitCode } from "./scan.js";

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
program.command("attack").description("run the attack suite").action(async () => console.log(formatTable(await runSuite())));
program.command("demo").description("run the scripted demo").action(demo);

program.parseAsync().catch((e: Error) => {
  console.error(e.message);
  process.exit(1);
});
