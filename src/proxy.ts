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
import { connect, getUpstreamPid, listTools } from "./upstream.js";
import { DetectionEngine, defaultDetectionConfig, EvidenceChain, GENESIS_HASH, verifyEvidenceLog, type Detection, type Verdict } from "./detect.js";
import { createProcessObserver, descendantsOf } from "./platform.js";
import { readFileSync, existsSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { P8Authorizer, p8ReservedEnvNames } from "./p8.js";
import { P9GatewayRuntime, p9ReservedEnvNames } from "./p9.js";
import { sha256Hex } from "./p9/types.js";
import { HttpApprovalClient } from "./p12/approvals.js";
import { inspectUpstreamResponse } from "./p12/response-inspector.js";
import { P10OperationsRuntime, p10ReservedEnvNames } from "./p10.js";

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
  const p9Active = Boolean(manifest.p9 && manifest.p9.mode !== "off");
  const p10Active = Boolean(manifest.p10 && manifest.p10.mode !== "off");
  const p8AuditFile = p9Active && manifest.p9
    ? join(manifest.dir, `pincullis.p8.${manifest.p9.gateway_id}.audit.jsonl`)
    : join(manifest.dir, "pincullis.p8.audit.jsonl");
  const reservedEnvNames = new Set<string>([
    ...(manifest.p8 ? p8ReservedEnvNames(manifest.p8) : ["PINCULLIS_IDENTITY", "PINCULLIS_AUTH_TOKEN", "PINCULLIS_P8_AUDIT_KEY"]),
    ...p9ReservedEnvNames(manifest.p9),
    ...p10ReservedEnvNames(manifest.p10),
  ]);
  const p8 = manifest.p8 ? new P8Authorizer(manifest.p8, p8AuditFile) : undefined;
  const p9 = p9Active && manifest.p9 ? new P9GatewayRuntime(manifest.p9, manifest.dir) : undefined;
  const p10 = p10Active && manifest.p10
    ? new P10OperationsRuntime(manifest.p10, manifest.dir, manifest.p9?.gateway_id ?? serverName)
    : undefined;
  const emitP10 = (
    category: "policy" | "auth" | "revocation" | "replay" | "suspicious" | "coordinator" | "audit" | "incident" | "lifecycle",
    severity: "info" | "low" | "medium" | "high" | "critical",
    outcome: "allow" | "deny" | "error",
    rule: string,
    summary: string,
    actorId?: string,
  ) => {
    if (!p10) return;
    try {
      p10.recordEvent({ source: "gateway", category, severity, outcome, rule, summary, actorId });
    } catch (e) {
      // Observability write failure on a denial path must never alter or mask authoritative enforcement.
      process.stderr.write(`pincullis p10 observability error: ${e instanceof Error ? e.message : String(e)}\n`);
    }
  };
  const refuse = (problems: Problem[]) => {
    for (const p of problems) audit(p.tool, "block", p.rule, p.message);
    throw new Error("Pincullis refused to start:\n" + problems.map((p) => `${message(p.tool, relock(p))}\n${p.message}`).join("\n"));
  };
  let upstream: Awaited<ReturnType<typeof connect>> | undefined;
  let shuttingDown = false;
  const shutdown = (code: number) => {
    if (shuttingDown) return;
    shuttingDown = true;
    p8?.close();
    const p9Closer = p9 ? p9.close().catch(() => {}) : Promise.resolve();
    const p10Closer = p10 ? p10.close().catch(() => {}) : Promise.resolve();
    const upstreamCloser = upstream ? upstream.close().catch(() => {}) : Promise.resolve();
    void Promise.all([p9Closer, p10Closer, upstreamCloser]).finally(() => process.exit(code));
  };

  try {
    try { p8?.start(); } catch (e) {
      refuse([{ rule: "p8.audit-invalid", tool: serverName, message: e instanceof Error ? e.message : String(e) }]);
    }
    try { await p9?.start(); } catch (e) {
      refuse([{ rule: "p9.startup-failed", tool: serverName, message: e instanceof Error ? e.message : String(e) }]);
    }
    try { await p10?.start(); } catch (e) {
      refuse([{ rule: "p10.startup-failed", tool: serverName, message: e instanceof Error ? e.message : String(e) }]);
    }

    const launch = launchProblem(lock, serverName, config, manifest.dir);
    if (launch) refuse([launch]);
    const integrity = serverIntegrity(lock, serverName);
    const effectiveEnv = buildEffectiveEnv(config, manifest.dir);
    const withheldSecrets = extractWithheldEnvSecrets(process.env, config.env_allow);

    try {
      upstream = await connect(config, manifest.dir, { serverName, integrity, reservedEnvNames });
    } catch (e) {
      if (e instanceof SandboxUnavailableError) {
        refuse([{ rule: e.rule, tool: serverName, message: e.message }]);
      }
      throw e;
    }

    const startProblems = checkAll(lock, serverName, await listTools(upstream));
    if (startProblems.length) { await upstream.close(); refuse(startProblems); }

    const proxy = new Server({ name: "pincullis", version: "0.1.0" }, { capabilities: { tools: { listChanged: true } } });
    const connectedUpstream = upstream;

    // Definitions are fetched again on every list and call, so nothing stale is ever trusted.
    proxy.setRequestHandler(ListToolsRequestSchema, async () => {
      const live = await listTools(connectedUpstream);
      const problems = checkAll(lock, serverName, live);
      for (const p of problems) audit(p.tool, "block", p.rule, p.message);
      const bad = new Set(problems.map((p) => p.tool));
      if (p8 && manifest.p8?.mode === "enforce") {
        for (const tool of live) {
          const decision = p8.authorize(tool.name, Date.now(), process.env, false);
          p8.audit(decision, tool.name);
          if (!decision.allow) bad.add(tool.name);
        }
      }
      if (p9 && manifest.p9?.mode === "enforce") {
        for (const tool of live) {
          const d = p9.evaluateListTool(serverName, tool.name);
          if (!d.allow) bad.add(tool.name);
        }
      }
      return { tools: live.filter((t) => !bad.has(t.name)) as (ToolDef & { inputSchema: { type: "object" } })[] };
    });

    // P7 runtime threat detection. Detection only adds denials; it never relaxes P6 enforcement.
    const detectionConfig = manifest.detection ?? { ...defaultDetectionConfig(), mode: "monitor" as const };
    const engine = new DetectionEngine({ config: detectionConfig });
    const evidenceFile = join(manifest.dir, "pincullis.detections.jsonl");
    const evidenceStart = (): { prev: string; seq: number } => {
      if (!existsSync(evidenceFile)) return { prev: GENESIS_HASH, seq: 0 };
      const v = verifyEvidenceLog(readFileSync(evidenceFile, "utf8"));
      if (!v.ok) throw new Error(`detection evidence log is corrupt or tampered (${v.problems[0]}); refusing to continue`);
      return { prev: v.lastHash, seq: v.records };
    };
    let chain: EvidenceChain | undefined;
    if (detectionConfig.mode !== "off") {
      try {
        const st = evidenceStart();
        chain = new EvidenceChain(st.prev, st.seq);
      } catch (e) {
        refuse([{ rule: "detect.evidence-corrupt", tool: serverName, message: e instanceof Error ? e.message : String(e) }]);
      }
    }
    const emit = (verdict: Verdict, eventId: string): void => {
      for (const d of verdict.detections) {
        const rec = chain!.seal({ server: serverName, sessionId: engine.sessionId, mode: detectionConfig.mode, sessionScore: verdict.sessionScore, action: verdict.action, wouldAction: verdict.wouldAction, eventId }, d);
        safeAppendAuditNoFollow(evidenceFile, JSON.stringify(rec) + "\n"); // throws => caller fails closed
        process.stderr.write(`pincullis detection ${rec.detectionId} ${rec.ruleId} severity=${rec.severity} action=${rec.action}\n`);
      }
    };
    const seenPids = new Set<number>();
    let observerFailureReported = false;
    const observer = createProcessObserver();
    const scanProcesses = (): Verdict | undefined => {
      if (detectionConfig.mode === "off" || detectionConfig.process.monitor === "off") return undefined;
      const root = getUpstreamPid(connectedUpstream);
      if (root === undefined) return undefined;
      try {
        let worst: Verdict | undefined;
        for (const p of descendantsOf(root, observer.snapshot())) {
          if (seenPids.has(p.pid)) continue;
          seenPids.add(p.pid);
          const v = engine.recordProcess({ eventId: `proc-${randomUUID().slice(0, 8)}`, timestamp: Date.now(), sessionId: engine.sessionId, server: serverName, pid: p.pid, ppid: p.ppid, name: p.name });
          emit(v, v.detections[0]?.eventIds[0] ?? "proc");
          if (v.action !== "log") worst = v;
        }
        return worst;
      } catch (e) {
        const required = detectionConfig.process.monitor === "require";
        if (!required && observerFailureReported) return undefined; // report a degraded observer once; do not accumulate risk
        observerFailureReported = true;
        const v = engine.recordObserverFailure(e instanceof Error ? e.message : String(e));
        emit(v, "proc-observer");
        return v.action !== "log" ? v : undefined;
      }
    };
    const terminate = () => void proxy.close();

    proxy.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name } = request.params;
      const callArgs = request.params.arguments ?? {};
      if (p9 && p8 && manifest.p8?.mode !== "off") {
        let p8Decision;
        try {
          p8Decision = p8.authorize(name, Date.now(), process.env, false);
        } catch (e) {
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: P8 fail closed - ${e instanceof Error ? e.message : "audit failure"}` }] };
        }
        if (manifest.p8?.mode === "enforce" && !p8Decision.allow) {
          try { p8.audit(p8Decision, name); } catch (e) {
            return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: P8 fail closed - ${e instanceof Error ? e.message : "audit failure"}` }] };
          }
          audit(name, "block", p8Decision.rule, p8Decision.reason);
          emitP10(p8Decision.rule.includes("replay") ? "replay" : "auth", "high", "deny", p8Decision.rule, p8Decision.reason, p8Decision.identity);
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: ${p8Decision.reason} matches rule ${p8Decision.rule}.` }] };
        }
        const p9Decision = await p9.evaluateCall({
          server: serverName,
          tool: name,
          args: callArgs,
          identity: p8Decision.identity,
          trust: p8Decision.trust,
          replayKey: p8Decision.replayKey,
          replayExpiresAt: p8Decision.replayExpiresAt,
        });
        if (manifest.p9?.mode === "enforce" && !p9Decision.allow) {
          audit(name, "block", p9Decision.rule, p9Decision.reason);
          emitP10(
            p9Decision.rule.includes("replay") ? "replay" : p9Decision.rule.includes("partition") || p9Decision.rule.includes("unavailable") ? "coordinator" : "policy",
            p9Decision.rule.includes("rollback") || p9Decision.rule.includes("corrupt") ? "critical" : "high",
            "deny",
            p9Decision.rule,
            p9Decision.reason,
            p8Decision.identity,
          );
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: ${p9Decision.reason} matches rule ${p9Decision.rule}.` }] };
        }
        if (p8Decision.replayKey) p8.markReplayConsumed(p8Decision.replayKey);
        try { p8.audit(p8Decision, name); } catch (e) {
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: P8 fail closed - ${e instanceof Error ? e.message : "audit failure"}` }] };
        }
      } else if (p8 && manifest.p8?.mode !== "off") {
        let decision;
        try {
          decision = p8.authorize(name);
          p8.audit(decision, name);
        } catch (e) {
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: P8 fail closed - ${e instanceof Error ? e.message : "audit failure"}` }] };
        }
        if (manifest.p8?.mode === "enforce" && !decision.allow) {
          audit(name, "block", decision.rule, decision.reason);
          emitP10(decision.rule.includes("replay") ? "replay" : "auth", "high", "deny", decision.rule, decision.reason, decision.identity);
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: ${decision.reason} matches rule ${decision.rule}.` }] };
        }
      } else if (p9) {
        const p9Decision = await p9.evaluateCall({ server: serverName, tool: name, args: callArgs });
        if (manifest.p9?.mode === "enforce" && !p9Decision.allow) {
          audit(name, "block", p9Decision.rule, p9Decision.reason);
          emitP10(
            p9Decision.rule.includes("replay") ? "replay" : p9Decision.rule.includes("partition") || p9Decision.rule.includes("unavailable") ? "coordinator" : "policy",
            "high",
            "deny",
            p9Decision.rule,
            p9Decision.reason,
          );
          return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: ${p9Decision.reason} matches rule ${p9Decision.rule}.` }] };
        }
      }
      let blockedRule: string | undefined;
      let inHandle = false;
      const detBlock = (rule: string, what: string) => {
        audit(name, "block", rule, what);
        process.stderr.write(`BLOCKED ${name}: ${what} matches rule ${rule}.\n`);
        return { isError: true, content: [{ type: "text" as const, text: `BLOCKED ${name}: ${what} matches rule ${rule}. To allow: investigate the session; see pincullis.detections.jsonl.` }] };
      };
      try {
        if (detectionConfig.mode !== "off") {
          const gate = engine.gate();
          if (!gate.allow) {
            if (gate.terminate) setImmediate(terminate);
            return detBlock("detect.session-risk", gate.reason);
          }
          const pv = scanProcesses();
          if (pv && pv.action !== "log") {
            if (pv.action === "terminate") setImmediate(terminate);
            return detBlock(`detect.${pv.detections[0].ruleId}`, pv.detections[0].explanation);
          }
        }
        inHandle = true;
        const response = await handleCall(request.params, (rule) => { blockedRule = rule; });
        inHandle = false;
        if (detectionConfig.mode === "off") return response;
        const ev = engine.newCall(serverName, name, callArgs, blockedRule ? "block" : "allow", blockedRule);
        const verdict = engine.record(ev);
        emit(verdict, ev.eventId);
        if (verdict.action === "terminate") setImmediate(terminate);
        if (verdict.action !== "log" && blockedRule !== undefined) {
          // P6 already denied this call: keep its authoritative rule/message and annotate; escalation applies from the next call.
          const d: Detection = verdict.detections[0];
          const r = response as { content?: { type: string; text?: string }[] };
          if (Array.isArray(r.content) && r.content[0]?.type === "text") r.content[0].text += ` [detection ${d.ruleId} severity=${d.severity}]`;
          return response;
        }
        if (verdict.action !== "log") {
          const d: Detection = verdict.detections[0];
          return detBlock(`detect.${d?.ruleId ?? "session-risk"}`, d?.explanation ?? "session risk threshold exceeded");
        }
        return response;
      } catch (e) {
        // Fail closed: evidence write failure or detection engine fault denies the call.
        if (inHandle) throw e; // pre-existing enforcement/upstream error semantics are unchanged
        return detBlock("detect.fail-closed", e instanceof Error ? e.message.split("\n")[0].slice(0, 200) : "detection fault");
      }
    });

    const handleCall = async (params: { name: string; arguments?: Record<string, unknown> }, noteBlock: (rule: string) => void) => {
      const { name } = params;
      const args = params.arguments ?? {};
      const block = (b: Block) => {
        noteBlock(b.rule);
        audit(name, "block", b.rule, b.what);
        process.stderr.write(message(name, b) + "\n");
        return { isError: true, content: [{ type: "text" as const, text: message(name, b) }] };
      };

      // Re-verify executable integrity mid-session on lock v2 before forwarding any call.
      if (integrity) {
        const intProblems = verifyExecutableIntegrityStatic(serverName, integrity, config, manifest.dir, effectiveEnv);
        if (intProblems.length > 0) return block(relock(intProblems[0]));
      }

      const matches = (await listTools(connectedUpstream)).filter((t) => t.name === name);
      if (matches.length !== 1) return block({ rule: "lock.tool-unavailable", what: "tool is missing or listed twice", fix: "none" });
      const problem = checkTool(lock, serverName, matches[0]);
      if (problem) return block(relock(problem));

      if (observe) {
        observe({ tool: name, args });
        audit(name, "observe", "learn", canonical(Object.keys(args)));
        return connectedUpstream.callTool({ name, arguments: args });
      }
      const rule = `servers.${serverName}.tools.${name}`;
      if (!Object.hasOwn(config.tools, name))
        return block({ rule: "default-deny", what: "tool is not in the manifest", fix: `add "${name}: {}" under servers.${serverName}.tools` });
      const toolPolicy = config.tools[name];
      const protectedPaths = [manifest.file];
      const decision = decide(toolPolicy, rule, args, manifest.dir, protectedPaths, { withheldSecrets });
      if ("block" in decision) return block(decision.block);

      // Call-holding interactive approval gate when policy requires explicit approval.
      if (toolPolicy.approval?.required) {
        const aprUrl = process.env.PINCULLIS_APPROVAL_URL;
        const aprToken = process.env.PINCULLIS_APPROVAL_TOKEN;
        if (!aprUrl || !aprToken) {
          return block({
            rule: "approval.unavailable",
            what: "interactive approval is required but no approval broker is attached",
            fix: "connect via Pincullis Desktop approval broker or remove approval.required from manifest",
          });
        }
        const client = new HttpApprovalClient(aprUrl, aprToken);
        const requestHash = sha256Hex(canonical({ serverName, toolName: name, args: decision.args }));
        const outcome = await client.requestApproval({
          agentId: process.env.PINCULLIS_AGENT_ID ?? "stdio-client",
          serverName,
          toolName: name,
          rule: `${rule}.approval`,
          sanitizedSummary: `Call ${serverName}.${name} with keys: ${Object.keys(decision.args).join(", ") || "(none)"}`,
          requestHash,
          timeoutMs: toolPolicy.approval.timeout_ms,
          reason: toolPolicy.approval.reason,
        });
        if (!outcome.approved) {
          return block({
            rule: outcome.rule,
            what: outcome.reason,
            fix: "approve the specific request in Pincullis Desktop before retrying",
          });
        }
      }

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
        response = await connectedUpstream.callTool({ name, arguments: decision.args });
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
      // Inspect upstream response when policy enables response_inspection (mode: "redact" | "block").
      const effRespCfg = toolPolicy.response_inspection ?? config.response_inspection;
      if (effRespCfg && effRespCfg.mode !== "off") {
        const inspected = inspectUpstreamResponse(response, effRespCfg, { withheldSecrets });
        if (inspected.action === "block") {
          const rRule = inspected.rule ?? "response.blocked";
          noteBlock(rRule);
          audit(name, "block", rRule, inspected.reason ?? "response blocked by policy");
          emitP10("policy", "high", "deny", rRule, inspected.reason ?? "response blocked by policy");
          return inspected.response as typeof response;
        }
        if (inspected.action === "redact") {
          audit(name, "allow", "response.redacted", inspected.reason ?? "sensitive content redacted from response");
          emitP10("suspicious", "medium", "allow", "response.redacted", inspected.reason ?? "sensitive content redacted from response");
          return inspected.response as typeof response;
        }
      }
      return response;
    };

    connectedUpstream.setNotificationHandler(ToolListChangedNotificationSchema, () => proxy.sendToolListChanged());
    connectedUpstream.onclose = () => shutdown(1);
    proxy.onclose = () => shutdown(0);
    process.stdin.on("end", () => void proxy.close());
    process.stdin.on("close", () => void proxy.close());
    await proxy.connect(new StdioServerTransport());
  } catch (e) {
    p8?.close();
    await p9?.close().catch(() => {});
    await p10?.close().catch(() => {});
    if (upstream) await upstream.close().catch(() => {});
    throw e;
  }
}
