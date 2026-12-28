import { join } from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import { buildEffectiveEnv, verifyExecutableIntegrityStatic } from "./integrity.js";
import { checkAll, checkTool, launchProblem, readLock, serverIntegrity, type Problem } from "./lock.js";
import type { Manifest } from "./manifest.js";
import { canonical, type ToolDef } from "./pin.js";
import { decide, extractWithheldEnvSecrets, isResolvedPathPermitted, type Block } from "./policy.js";
import { pinPathForCall, releasePinnedPath, safeAppendAuditNoFollow, SafeFsError, verifyPinnedPathAfterCall, type PinnedPath } from "./safefs.js";
import { SandboxUnavailableError } from "./sandbox.js";
import { connect, listTools } from "./upstream.js";

const message = (tool: string, b: Block) => `BLOCKED ${tool}: ${b.what} matches rule ${b.rule}. To allow: ${b.fix}.`;
const relock = (p: Problem): Block => ({
  rule: p.rule, what: p.message.split("\n")[0],
  fix: p.rule.startsWith("name.") ? "rename or remove the conflicting tool" : "review `pincullis verify`, then run `pincullis lock`",
});

export interface Observed { tool: string; args: Record<string, unknown> }

/** With observe set (learn mode) the lock is still enforced but the manifest is not. */
export async function serve(manifest: Manifest, serverName: string, observe?: (call: Observed) => void): Promise<void> {
  const config = manifest.servers[serverName];
  const lock = readLock(manifest);
  const auditFile = join(manifest.dir, "pincullis.audit.jsonl");
  const audit = (tool: string, decision: "allow" | "block" | "observe", rule: string, reason: string) =>
    safeAppendAuditNoFollow(auditFile, JSON.stringify({ timestamp: new Date().toISOString(), server: serverName, tool, decision, rule, reason }) + "\n");
  const refuse = (problems: Problem[]) => {
    for (const p of problems) audit(p.tool, "block", p.rule, p.message);
    throw new Error("Pincullis refused to start:\n" + problems.map((p) => `${message(p.tool, relock(p))}\n${p.message}`).join("\n"));
  };

  const launch = launchProblem(lock, serverName, config, manifest.dir);
  if (launch) refuse([launch]);
  const integrity = serverIntegrity(lock, serverName);
  const effectiveEnv = buildEffectiveEnv(config, manifest.dir);
  const withheldSecrets = extractWithheldEnvSecrets(process.env, config.env_allow);

  let upstream;
  try {
    upstream = await connect(config, manifest.dir, { serverName, integrity });
  } catch (e) {
    if (e instanceof SandboxUnavailableError) {
      refuse([{ rule: e.rule, tool: serverName, message: e.message }]);
    }
    throw e;
  }

  const startProblems = checkAll(lock, serverName, await listTools(upstream));
  if (startProblems.length) { await upstream.close(); refuse(startProblems); }

  const proxy = new Server({ name: "pincullis", version: "0.1.0" }, { capabilities: { tools: { listChanged: true } } });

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

    // Re-verify executable integrity mid-session on lock v2 before forwarding any call.
    if (integrity) {
      const intProblems = verifyExecutableIntegrityStatic(serverName, integrity, config, manifest.dir, effectiveEnv);
      if (intProblems.length > 0) return block(relock(intProblems[0]));
    }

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
    const toolPolicy = config.tools[name];
    const protectedPaths = [manifest.file];
    const decision = decide(toolPolicy, rule, args, manifest.dir, protectedPaths, { withheldSecrets });
    if ("block" in decision) return block(decision.block);

    // Pin ancestor directory descriptors & inode identities for all checked path_args (T1).
    const pins: PinnedPath[] = [];
    try {
      for (const pathArg of toolPolicy.path_args) {
        if (!Object.hasOwn(decision.args, pathArg)) continue;
        const val = decision.args[pathArg];
        for (const p of Array.isArray(val) ? val : [val]) {
          if (typeof p === "string") {
            pins.push(pinPathForCall(p, protectedPaths));
          }
        }
      }
    } catch (e) {
      for (const pin of pins) releasePinnedPath(pin);
      const errRule = e instanceof SafeFsError ? `${rule}.${e.rule}` : `${rule}.path.toctou`;
      return block({
        rule: errRule,
        what: e instanceof Error ? e.message : String(e),
        fix: "none; filesystem path failed descriptor-pinning verification",
      });
    }

    audit(name, "allow", rule, "all arguments passed"); // written first: no audit, no call
    let response;
    try {
      response = await upstream.callTool({ name, arguments: decision.args });
    } catch (e) {
      for (const pin of pins) releasePinnedPath(pin);
      throw e;
    }

    // Re-verify pinned ancestor descriptors and target state before returning any upstream response (T4).
    for (const pin of pins) {
      const check = verifyPinnedPathAfterCall(pin, (resolvedPath) =>
        isResolvedPathPermitted(resolvedPath, toolPolicy, rule, manifest.dir, protectedPaths),
      );
      if (!check.ok) {
        for (const rest of pins) releasePinnedPath(rest);
        return block({
          rule: `${rule}.${check.rule}`,
          what: check.reason,
          fix: "none; filesystem path mutated during execution (TOCTOU detected)",
        });
      }
    }
    return response;
  });

  upstream.setNotificationHandler(ToolListChangedNotificationSchema, () => proxy.sendToolListChanged());
  upstream.onclose = () => process.exit(1);
  proxy.onclose = () => void upstream.close().finally(() => process.exit(0));
  process.stdin.on("end", () => void proxy.close());
  await proxy.connect(new StdioServerTransport());
}
