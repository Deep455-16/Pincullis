import { appendFileSync } from "node:fs";
import { join } from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import { checkAll, checkTool, launchProblem, readLock, type Problem } from "./lock.js";
import type { Manifest } from "./manifest.js";
import { canonical, type ToolDef } from "./pin.js";
import { decide, type Block } from "./policy.js";
import { connect, listTools } from "./upstream.js";

const message = (tool: string, b: Block) => `BLOCKED ${tool}: ${b.what} matches rule ${b.rule}. To allow: ${b.fix}.`;
const relock = (p: Problem): Block => ({
  rule: p.rule, what: p.message.split("\n")[0],
  fix: p.rule.startsWith("name.") ? "rename or remove the conflicting tool" : "review `drawbridge verify`, then run `drawbridge lock`",
});

export interface Observed { tool: string; args: Record<string, unknown> }

/** With observe set (learn mode) the lock is still enforced but the manifest is not. */
export async function serve(manifest: Manifest, serverName: string, observe?: (call: Observed) => void): Promise<void> {
  const config = manifest.servers[serverName];
  const lock = readLock(manifest);
  const auditFile = join(manifest.dir, "drawbridge.audit.jsonl");
  const audit = (tool: string, decision: "allow" | "block" | "observe", rule: string, reason: string) =>
    appendFileSync(auditFile, JSON.stringify({ timestamp: new Date().toISOString(), server: serverName, tool, decision, rule, reason }) + "\n");
  const refuse = (problems: Problem[]) => {
    for (const p of problems) audit(p.tool, "block", p.rule, p.message);
    throw new Error("Drawbridge refused to start:\n" + problems.map((p) => `${message(p.tool, relock(p))}\n${p.message}`).join("\n"));
  };

  const launch = launchProblem(lock, serverName, config);
  if (launch) refuse([launch]);
  const upstream = await connect(config, manifest.dir);
  const startProblems = checkAll(lock, serverName, await listTools(upstream));
  if (startProblems.length) { await upstream.close(); refuse(startProblems); }

  const proxy = new Server({ name: "drawbridge", version: "0.1.0" }, { capabilities: { tools: { listChanged: true } } });

  // Definitions are fetched again on every list and call, so nothing stale is ever trusted.
  proxy.setRequestHandler(ListToolsRequestSchema, async () => {
    const live = await listTools(upstream);
    const problems = checkAll(lock, serverName, live);
    for (const p of problems) audit(p.tool, "block", p.rule, p.message);
    const bad = new Set(problems.map((p) => p.tool));
    return { tools: live.filter((t) => !bad.has(t.name)) as (ToolDef & { inputSchema: { type: "object" } })[] };
  });

  proxy.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    const { name } = params;
    const args = params.arguments ?? {};
    const block = (b: Block) => {
      audit(name, "block", b.rule, b.what);
      process.stderr.write(message(name, b) + "\n");
      return { isError: true, content: [{ type: "text" as const, text: message(name, b) }] };
    };
    const matches = (await listTools(upstream)).filter((t) => t.name === name);
    if (matches.length !== 1) return block({ rule: "lock.tool-unavailable", what: "tool is missing or listed twice", fix: "none" });
    const problem = checkTool(lock, serverName, matches[0]);
    if (problem) return block(relock(problem));

    if (observe) {
      observe({ tool: name, args });
      audit(name, "observe", "learn", canonical(Object.keys(args)));
      return upstream.callTool({ name, arguments: args });
    }
    const rule = `servers.${serverName}.tools.${name}`;
    if (!Object.hasOwn(config.tools, name))
      return block({ rule: "default-deny", what: "tool is not in the manifest", fix: `add "${name}: {}" under servers.${serverName}.tools` });
    const decision = decide(config.tools[name], rule, args, manifest.dir, [manifest.file]);
    if ("block" in decision) return block(decision.block);
    audit(name, "allow", rule, "all arguments passed"); // written first: no audit, no call
    return upstream.callTool({ name, arguments: decision.args });
  });

  upstream.setNotificationHandler(ToolListChangedNotificationSchema, () => proxy.sendToolListChanged());
  upstream.onclose = () => process.exit(1);
  proxy.onclose = () => void upstream.close().finally(() => process.exit(0));
  process.stdin.on("end", () => void proxy.close());
  await proxy.connect(new StdioServerTransport());
}
