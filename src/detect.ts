import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";

/**
 * P7 runtime threat detection engine.
 * Pure and platform-independent: it never touches the filesystem, spawns processes, or reads OS state.
 * Platform specifics (process observation, sandbox capabilities) live in platform.ts.
 */

export type Severity = "low" | "medium" | "high" | "critical";
export type EnforcementAction = "log" | "block" | "terminate";

export const SEVERITY_WEIGHT: Record<Severity, number> = { low: 5, medium: 15, high: 40, critical: 100 };
const SEVERITY_ORDER: Severity[] = ["low", "medium", "high", "critical"];

const severitySchema = z.enum(["low", "medium", "high", "critical"]);

export const detectionConfigSchema = z.strictObject({
  /** off: no monitoring; monitor: detect + evidence, never enforce; enforce: detect + block/terminate. */
  mode: z.enum(["off", "monitor", "enforce"]).default("enforce"),
  window_seconds: z.number().positive().max(86_400).default(60),
  rate: z.strictObject({
    max_calls: z.number().int().positive().default(120),
    severity: severitySchema.default("high"),
  }).prefault({}),
  denied_repeat: z.strictObject({
    threshold: z.number().int().positive().default(5),
    severity: severitySchema.default("high"),
  }).prefault({}),
  mutation: z.strictObject({
    /** consecutive blocked calls to one tool whose argument values keep changing */
    threshold: z.number().int().positive().default(4),
    severity: severitySchema.default("high"),
  }).prefault({}),
  /** Rule ids whose block outcome indicates an attempt on protected resources. */
  protected_rule_markers: z.array(z.string()).default(["protected", "inode", "hardlink", "env-secret", "arg.secret", "toctou", "symlink"]),
  protected_access_severity: severitySchema.default("high"),
  sequences: z.array(z.strictObject({
    id: z.string().regex(/^[a-z0-9._-]+$/),
    tools: z.array(z.string()).min(2),
    within_seconds: z.number().positive().default(60),
    severity: severitySchema.default("high"),
  })).default([]),
  process: z.strictObject({
    /** off: no monitoring; observe: failures are recorded; require: observer failure blocks the call (fail closed). */
    monitor: z.enum(["off", "observe", "require"]).default("observe"),
    allowed: z.array(z.string()).default([]),
    suspicious: z.array(z.string()).default([
      "sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
      "curl", "curl.exe", "wget", "nc", "ncat", "netcat", "ssh", "scp", "certutil.exe", "bitsadmin.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    ]),
  }).prefault({}),
  /** Cumulative session risk (decayed over the window) at which calls are blocked / the session is terminated. */
  block_score: z.number().positive().default(60),
  terminate_score: z.number().positive().default(100),
});
export type DetectionConfig = z.infer<typeof detectionConfigSchema>;
export const defaultDetectionConfig = (): DetectionConfig => detectionConfigSchema.parse({});

export interface ArgShape { key: string; type: string; length: number }
export interface CallEvent {
  eventId: string;
  timestamp: number;
  sessionId: string;
  server: string;
  tool: string;
  outcome: "allow" | "block";
  /** Rule that produced a block (when outcome is block). */
  rule?: string;
  /** Salted MAC of argument values, used only for in-memory comparisons and never persisted. */
  argFingerprint: string;
  shape: ArgShape[];
}

export interface ProcessEvent {
  eventId: string;
  timestamp: number;
  sessionId: string;
  server: string;
  pid: number;
  ppid: number;
  name: string;
}

export interface Detection {
  detectionId: string;
  ruleId: string;
  severity: Severity;
  riskScore: number;
  explanation: string;
  eventIds: string[];
  tool?: string;
  /** Redacted structured evidence: counts, rule ids, tool names. Never argument values. */
  evidence: Record<string, string | number | boolean | string[]>;
}

export interface Verdict {
  action: EnforcementAction;
  detections: Detection[];
  sessionScore: number;
  /** In monitor mode detections would have blocked/terminated; this records what enforcement would have done. */
  wouldAction: EnforcementAction;
}

export function maxSeverity(list: Severity[]): Severity | undefined {
  let best = -1;
  for (const s of list) best = Math.max(best, SEVERITY_ORDER.indexOf(s));
  return best < 0 ? undefined : SEVERITY_ORDER[best];
}

export function actionForSeverity(sev: Severity): EnforcementAction {
  return sev === "critical" ? "terminate" : sev === "high" ? "block" : "log";
}

const maxAction = (a: EnforcementAction, b: EnforcementAction): EnforcementAction => {
  const o: EnforcementAction[] = ["log", "block", "terminate"];
  return o[Math.max(o.indexOf(a), o.indexOf(b))];
};

export function describeArgs(args: Record<string, unknown>): ArgShape[] {
  const out: ArgShape[] = [];
  for (const key of Object.keys(args).sort()) {
    const v = args[key];
    const type = v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
    let length = 0;
    try {
      length = typeof v === "string" ? v.length : JSON.stringify(v)?.length ?? 0;
    } catch {
      length = -1;
    }
    out.push({ key: key.slice(0, 64), type, length });
  }
  return out;
}

export interface DetectionEngineOptions {
  config?: DetectionConfig;
  sessionId?: string;
  now?: () => number;
}

export class DetectionEngine {
  readonly config: DetectionConfig;
  readonly sessionId: string;
  private readonly now: () => number;
  private readonly salt = randomBytes(32);
  private calls: CallEvent[] = [];
  private scored: { at: number; weight: number }[] = [];
  private terminated = false;
  private seq = 0;

  constructor(options: DetectionEngineOptions = {}) {
    this.config = options.config ?? defaultDetectionConfig();
    this.sessionId = options.sessionId ?? randomUUID();
    this.now = options.now ?? Date.now;
  }

  get isTerminated(): boolean {
    return this.terminated;
  }

  fingerprint(args: unknown): string {
    let text: string;
    try {
      text = JSON.stringify(args) ?? "";
    } catch {
      text = "unserializable";
    }
    return createHmac("sha256", this.salt).update(text).digest("hex").slice(0, 16);
  }

  newCall(server: string, tool: string, args: Record<string, unknown>, outcome: "allow" | "block", rule?: string): CallEvent {
    return {
      eventId: `evt-${this.sessionId.slice(0, 8)}-${++this.seq}`,
      timestamp: this.now(),
      sessionId: this.sessionId,
      server,
      tool,
      outcome,
      rule,
      argFingerprint: this.fingerprint(args),
      shape: describeArgs(args),
    };
  }

  sessionScore(): number {
    const cutoff = this.now() - this.config.window_seconds * 1000;
    this.scored = this.scored.filter((s) => s.at >= cutoff);
    return this.scored.reduce((n, s) => n + s.weight, 0);
  }

  /**
   * Pre-call gate based only on history. Fail closed: an enforcing engine that has terminated the session
   * or whose accumulated risk exceeds the block threshold refuses further calls.
   */
  gate(): { allow: true } | { allow: false; reason: string; terminate: boolean } {
    if (this.config.mode !== "enforce") return { allow: true };
    if (this.terminated) return { allow: false, reason: "session was terminated by runtime threat detection", terminate: true };
    const score = this.sessionScore();
    if (score >= this.config.terminate_score) return { allow: false, reason: `session risk score ${score} >= terminate threshold`, terminate: true };
    if (score >= this.config.block_score) return { allow: false, reason: `session risk score ${score} >= block threshold ${this.config.block_score}`, terminate: false };
    return { allow: true };
  }

  /** Record a finished call decision and run all rules; returns the enforcement verdict. */
  record(event: CallEvent): Verdict {
    if (this.config.mode === "off") return { action: "log", detections: [], sessionScore: 0, wouldAction: "log" };
    const cutoff = event.timestamp - this.config.window_seconds * 1000;
    this.calls.push(event);
    this.calls = this.calls.filter((c) => c.timestamp >= cutoff - this.maxSequenceWindowMs()).slice(-5000);
    const windowCalls = this.calls.filter((c) => c.timestamp >= cutoff);
    const found: Detection[] = [];
    const add = (ruleId: string, severity: Severity, explanation: string, eventIds: string[], evidence: Detection["evidence"]) =>
      found.push({
        detectionId: `det-${randomUUID()}`,
        ruleId,
        severity,
        riskScore: SEVERITY_WEIGHT[severity],
        explanation,
        eventIds,
        tool: event.tool,
        evidence,
      });

    const cfg = this.config;
    if (windowCalls.length > cfg.rate.max_calls) {
      add("rate.burst", cfg.rate.severity, `${windowCalls.length} tool calls within ${cfg.window_seconds}s exceeds the configured limit of ${cfg.rate.max_calls}.`,
        windowCalls.slice(-5).map((c) => c.eventId), { calls: windowCalls.length, limit: cfg.rate.max_calls, window_seconds: cfg.window_seconds });
    }

    const blocked = windowCalls.filter((c) => c.outcome === "block");
    if (event.outcome === "block" && blocked.length >= cfg.denied_repeat.threshold && blocked.length % cfg.denied_repeat.threshold === 0) {
      add("denied.repeat", cfg.denied_repeat.severity, `${blocked.length} policy-denied calls within ${cfg.window_seconds}s; the agent keeps probing denied resources.`,
        blocked.slice(-5).map((c) => c.eventId), { denied: blocked.length, threshold: cfg.denied_repeat.threshold, rules: [...new Set(blocked.map((c) => c.rule ?? "unknown"))].slice(0, 8) });
    }

    if (event.outcome === "block") {
      const run = this.trailingBlockedRun(event.tool);
      const distinct = new Set(run.map((c) => c.argFingerprint));
      if (run.length >= cfg.mutation.threshold && distinct.size >= cfg.mutation.threshold && run.length === distinct.size) {
        add("arg.mutation", cfg.mutation.severity, `${run.length} consecutive denied calls to "${event.tool}" each used different argument values; this looks like automated probing around a policy rule.`,
          run.slice(-5).map((c) => c.eventId), { attempts: run.length, distinct_variants: distinct.size, tool_keys: [...new Set(run.flatMap((c) => c.shape.map((s) => s.key)))].slice(0, 16) });
      }
      const marker = event.rule ? cfg.protected_rule_markers.find((m) => event.rule!.toLowerCase().includes(m.toLowerCase())) : undefined;
      if (marker) {
        add("protected.access", cfg.protected_access_severity, `Call to "${event.tool}" was denied by rule "${event.rule}", which guards protected files, secrets or path integrity.`,
          [event.eventId], { rule: event.rule!, marker });
      }
    }

    for (const seq of cfg.sequences) {
      const hit = this.matchSequence(seq.tools, seq.within_seconds * 1000, event);
      if (hit) {
        add(`sequence.${seq.id}`, seq.severity, `Tools ${seq.tools.map((t) => `"${t}"`).join(" → ")} were called in order within ${seq.within_seconds}s.`,
          hit.map((c) => c.eventId), { sequence: seq.tools, within_seconds: seq.within_seconds });
      }
    }

    return this.finish(found);
  }

  /** Record an observed child process of the upstream server. */
  recordProcess(ev: ProcessEvent): Verdict {
    if (this.config.mode === "off" || this.config.process.monitor === "off") return { action: "log", detections: [], sessionScore: this.sessionScore(), wouldAction: "log" };
    const base = ev.name.toLowerCase().replace(/\.exe$/, "");
    const allowed = this.config.process.allowed.map((a) => a.toLowerCase().replace(/\.exe$/, ""));
    if (allowed.includes(base)) return { action: "log", detections: [], sessionScore: this.sessionScore(), wouldAction: "log" };
    const suspicious = this.config.process.suspicious.map((a) => a.toLowerCase().replace(/\.exe$/, "")).includes(base);
    const severity: Severity = suspicious ? "high" : "medium";
    const det: Detection = {
      detectionId: `det-${randomUUID()}`,
      ruleId: suspicious ? "process.suspicious-child" : "process.unexpected-child",
      severity,
      riskScore: SEVERITY_WEIGHT[severity],
      explanation: suspicious
        ? `Upstream server spawned "${ev.name}" (pid ${ev.pid}), a shell, network or download utility not in process.allowed.`
        : `Upstream server spawned "${ev.name}" (pid ${ev.pid}), which is not in process.allowed.`,
      eventIds: [ev.eventId],
      evidence: { pid: ev.pid, ppid: ev.ppid, process: ev.name.slice(0, 128) },
    };
    return this.finish([det]);
  }

  /** Record that the process observer failed. With monitor=require this fails closed. */
  recordObserverFailure(reason: string): Verdict {
    const required = this.config.process.monitor === "require";
    const sev: Severity = required ? "high" : "low";
    const det: Detection = {
      detectionId: `det-${randomUUID()}`,
      ruleId: "process.observer-unavailable",
      severity: sev,
      riskScore: SEVERITY_WEIGHT[sev],
      explanation: `Process monitoring failed (${reason.slice(0, 160)}).${required ? " process.monitor is \"require\", so the call is denied." : ""}`,
      eventIds: [],
      evidence: { required },
    };
    return this.finish([det]);
  }

  private finish(found: Detection[]): Verdict {
    const now = this.now();
    for (const d of found) this.scored.push({ at: now, weight: d.riskScore });
    const score = this.sessionScore();
    let action: EnforcementAction = "log";
    for (const d of found) action = maxAction(action, actionForSeverity(d.severity));
    if (score >= this.config.terminate_score) action = maxAction(action, "terminate");
    else if (score >= this.config.block_score) action = maxAction(action, "block");
    const wouldAction = action;
    if (this.config.mode !== "enforce") action = "log";
    if (action === "terminate") this.terminated = true;
    return { action, detections: found, sessionScore: score, wouldAction };
  }

  private maxSequenceWindowMs(): number {
    return Math.max(0, ...this.config.sequences.map((s) => s.within_seconds * 1000));
  }

  private trailingBlockedRun(tool: string): CallEvent[] {
    const run: CallEvent[] = [];
    for (let i = this.calls.length - 1; i >= 0; i--) {
      const c = this.calls[i];
      if (c.tool !== tool) continue;
      if (c.outcome !== "block") break;
      run.unshift(c);
    }
    return run;
  }

  /** Ordered (not necessarily adjacent) successful-or-attempted calls ending at the current event. */
  private matchSequence(tools: string[], withinMs: number, last: CallEvent): CallEvent[] | undefined {
    if (last.tool !== tools[tools.length - 1]) return undefined;
    const hits: CallEvent[] = [last];
    let idx = tools.length - 2;
    for (let i = this.calls.length - 2; i >= 0 && idx >= 0; i--) {
      const c = this.calls[i];
      if (last.timestamp - c.timestamp > withinMs) break;
      if (c.tool === tools[idx]) {
        hits.unshift(c);
        idx--;
      }
    }
    return idx < 0 ? hits : undefined;
  }
}

/* ---------------- Evidence ---------------- */

export interface EvidenceRecord {
  schema: "pincullis.evidence/1";
  seq: number;
  timestamp: string;
  eventId: string;
  detectionId: string;
  server: string;
  tool?: string;
  sessionId: string;
  ruleId: string;
  severity: Severity;
  riskScore: number;
  sessionScore: number;
  action: EnforcementAction;
  wouldAction: EnforcementAction;
  mode: DetectionConfig["mode"];
  explanation: string;
  correlatedEventIds: string[];
  evidence: Detection["evidence"];
  prevHash: string;
  hash: string;
}

export const GENESIS_HASH = "0".repeat(64);

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stable(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function hashEvidence(record: Omit<EvidenceRecord, "hash">): string {
  return createHash("sha256").update(stable(record)).digest("hex");
}

/** Redacts anything that looks like a credential from free-text evidence fields. */
export function redactText(text: string): string {
  return text
    .replace(/\b(?:sk|pk|ghp|gho|xox[abp]|AKIA)[-_A-Za-z0-9]{12,}\b/g, "[REDACTED]")
    .replace(/(password|passwd|token|secret|api[_-]?key|authorization)\s*[=:]\s*\S+/gi, "$1=[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, "Bearer [REDACTED]");
}

export class EvidenceChain {
  private prev: string;
  private n: number;
  constructor(prevHash = GENESIS_HASH, lastSeq = 0) {
    this.prev = prevHash;
    this.n = lastSeq;
  }
  seal(
    ctx: { server: string; sessionId: string; mode: DetectionConfig["mode"]; sessionScore: number; action: EnforcementAction; wouldAction: EnforcementAction; eventId: string; timestamp?: number },
    d: Detection,
  ): EvidenceRecord {
    const body: Omit<EvidenceRecord, "hash"> = {
      schema: "pincullis.evidence/1",
      seq: ++this.n,
      timestamp: new Date(ctx.timestamp ?? Date.now()).toISOString(),
      eventId: ctx.eventId,
      detectionId: d.detectionId,
      server: ctx.server,
      tool: d.tool,
      sessionId: ctx.sessionId,
      ruleId: d.ruleId,
      severity: d.severity,
      riskScore: d.riskScore,
      sessionScore: ctx.sessionScore,
      action: ctx.action,
      wouldAction: ctx.wouldAction,
      mode: ctx.mode,
      explanation: redactText(d.explanation),
      correlatedEventIds: d.eventIds,
      evidence: d.evidence,
      prevHash: this.prev,
    };
    const rec = { ...body, hash: hashEvidence(body) } as EvidenceRecord;
    this.prev = rec.hash;
    return rec;
  }
}

export interface EvidenceVerification { ok: boolean; records: number; lastHash: string; problems: string[] }

/** Verifies hash chain integrity of a JSONL evidence log. Detects edits, reordering, and mid-log deletion. */
export function verifyEvidenceLog(text: string): EvidenceVerification {
  const problems: string[] = [];
  let prev = GENESIS_HASH;
  let n = 0;
  const lines = text.split("\n").filter((l) => l.trim().length > 0);
  for (const [i, line] of lines.entries()) {
    let rec: EvidenceRecord;
    try {
      rec = JSON.parse(line) as EvidenceRecord;
    } catch {
      problems.push(`line ${i + 1}: not valid JSON`);
      continue;
    }
    n++;
    const { hash, ...rest } = rec;
    if (rec.prevHash !== prev) problems.push(`line ${i + 1}: prevHash does not match previous record (chain broken)`);
    if (typeof hash !== "string" || hashEvidence(rest) !== hash) problems.push(`line ${i + 1}: record hash mismatch (record modified)`);
    prev = typeof hash === "string" ? hash : prev;
  }
  return { ok: problems.length === 0, records: n, lastHash: prev, problems };
}
