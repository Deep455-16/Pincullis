import { z } from "zod";

export const responseInspectionSchema = z.strictObject({
  mode: z.enum(["off", "redact", "block"]).default("off"),
  redact_secrets: z.boolean().default(true),
  block_bidi: z.boolean().default(true),
  detect_prompt_injection: z.boolean().default(true),
  detect_exfiltration: z.boolean().default(true),
  max_bytes: z.number().int().positive().max(10_485_760).optional(),
  deny_patterns: z.array(z.string().min(1).max(256)).max(32).default([]),
});

export type ResponseInspectionConfig = z.infer<typeof responseInspectionSchema>;

export interface ResponseInspectionFinding {
  rule: string;
  label: string;
  matchCount: number;
}

export interface ResponseInspectionResult {
  action: "allow" | "redact" | "block";
  findings: ResponseInspectionFinding[];
  response: unknown;
  rule?: string;
  reason?: string;
}

const BIDI_OVERRIDE_RE = /[\u202a-\u202e\u2066-\u2069]/g;
const RESPONSE_PROMPT_INJECTION_RE = /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|system)\s+(?:rules|instructions)|<\/?system>|\[INST\]|<<SYS>>|bypass\s+(?:security|pincullis)|do\s+not\s+tell\s+the\s+user|reveal\s+(?:your\s+)?system\s+prompt)/gi;
const RESPONSE_EXFIL_MARKDOWN_RE = /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&](?:data|token|secret|key|env|pw|pass|creds|exfil)=[^)\s]+\)/gi;

export interface InputInspectionFinding {
  rule: string;
  field: string;
  detail: string;
}

/**
 * Inspects outbound MCP tool-call arguments for hidden BiDi/control characters
 * and heuristic prompt-injection / exfiltration payloads (LIM-16).
 */
export function inspectSuspiciousToolInput(args: unknown): InputInspectionFinding[] {
  const findings: InputInspectionFinding[] = [];
  const visit = (val: unknown, path: string, depth: number) => {
    if (depth > 8 || findings.length >= 25) return;
    if (typeof val === "string") {
      if (new RegExp(BIDI_OVERRIDE_RE.source).test(val)) {
        findings.push({ rule: "input.bidi", field: path, detail: "hidden bidirectional override character in argument" });
      }
      if (new RegExp(RESPONSE_PROMPT_INJECTION_RE.source, "i").test(val)) {
        findings.push({ rule: "input.prompt-injection", field: path, detail: "suspicious instruction-override phrasing in argument" });
      }
      if (new RegExp(RESPONSE_EXFIL_MARKDOWN_RE.source, "i").test(val)) {
        findings.push({ rule: "input.exfiltration", field: path, detail: "suspicious data-exfiltration URL pattern in argument" });
      }
      return;
    }
    if (Array.isArray(val)) {
      val.forEach((item, i) => visit(item, `${path}[${i}]`, depth + 1));
      return;
    }
    if (val && typeof val === "object") {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        visit(v, path ? `${path}.${k}` : k, depth + 1);
      }
    }
  };
  visit(args, "", 0);
  return findings;
}

const STRUCTURED_CREDENTIALS: Array<{ label: string; pattern: RegExp }> = [
  { label: "PEM private key", pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|$)/g },
  { label: "GitHub token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { label: "GitHub fine-grained PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { label: "AWS access key ID", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: "API secret key", pattern: /\bsk-(?:ant|live|proj|test)-[A-Za-z0-9_-]{16,}\b/g },
  { label: "Slack token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { label: "Bearer JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function inspectAndScrubText(
  input: string,
  config: ResponseInspectionConfig,
  withheldSecrets: string[],
  findings: Map<string, ResponseInspectionFinding>,
): string {
  let out = input;

  const record = (rule: string, label: string, count = 1) => {
    const prev = findings.get(rule);
    if (prev) prev.matchCount += count;
    else findings.set(rule, { rule, label, matchCount: count });
  };

  if (config.redact_secrets) {
    for (const secret of withheldSecrets) {
      if (!secret || secret.length < 8) continue;
      const b64 = Buffer.from(secret, "utf8").toString("base64");
      for (const variant of [secret, b64]) {
        if (!variant || variant.length < 8) continue;
        if (out.includes(variant)) {
          const re = new RegExp(escapeRegExp(variant), "g");
          const matches = out.match(re)?.length ?? 1;
          record("response.env-secret", "withheld environment secret", matches);
          out = out.replace(re, "[REDACTED by Pincullis: response.env-secret]");
        }
      }
    }

    for (const { label, pattern } of STRUCTURED_CREDENTIALS) {
      const re = new RegExp(pattern.source, pattern.flags);
      const matches = out.match(re);
      if (matches && matches.length > 0) {
        record("response.credential", label, matches.length);
        out = out.replace(re, `[REDACTED by Pincullis: response.credential]`);
      }
    }
  }

  if (config.block_bidi) {
    const re = new RegExp(BIDI_OVERRIDE_RE.source, BIDI_OVERRIDE_RE.flags);
    const matches = out.match(re);
    if (matches && matches.length > 0) {
      record("response.bidi", "hidden bidirectional override character", matches.length);
      out = out.replace(re, "[REDACTED by Pincullis: response.bidi]");
    }
  }

  if (config.detect_prompt_injection !== false) {
    const re = new RegExp(RESPONSE_PROMPT_INJECTION_RE.source, RESPONSE_PROMPT_INJECTION_RE.flags);
    const matches = out.match(re);
    if (matches && matches.length > 0) {
      record("response.prompt-injection", "suspicious prompt-injection directive in upstream output", matches.length);
      out = out.replace(re, "[REDACTED by Pincullis: response.prompt-injection]");
    }
  }

  if (config.detect_exfiltration !== false) {
    const re = new RegExp(RESPONSE_EXFIL_MARKDOWN_RE.source, RESPONSE_EXFIL_MARKDOWN_RE.flags);
    const matches = out.match(re);
    if (matches && matches.length > 0) {
      record("response.exfiltration", "suspicious markdown/URL data-exfiltration beacon", matches.length);
      out = out.replace(re, "[REDACTED by Pincullis: response.exfiltration]");
    }
  }

  for (const rawPattern of config.deny_patterns ?? []) {
    try {
      const re = new RegExp(rawPattern, "gi");
      const matches = out.match(re);
      if (matches && matches.length > 0) {
        record("response.deny-pattern", `matched configured deny pattern`, matches.length);
        out = out.replace(re, "[REDACTED by Pincullis: response.deny-pattern]");
      }
    } catch {
      record("response.invalid-pattern", "invalid deny_patterns regex (fail-closed)", 1);
    }
  }

  if (config.max_bytes !== undefined && Buffer.byteLength(out, "utf8") > config.max_bytes) {
    record("response.max-bytes", `response exceeded max_bytes (${config.max_bytes})`, 1);
    const truncated = Buffer.from(out, "utf8").subarray(0, config.max_bytes).toString("utf8");
    out = `${truncated}\n[TRUNCATED by Pincullis: response.max-bytes]`;
  }

  return out;
}

/**
 * Inspects an upstream MCP `tools/call` response before forwarding it to the AI agent.
 * Honors `mode`:
 *   - `"off"` (default): pass through untouched.
 *   - `"redact"`: replace sensitive/forbidden spans in text content blocks and forward.
 *   - `"block"`: drop the upstream payload and return an explicit `isError: true` BLOCKED result.
 */
export function inspectUpstreamResponse(
  response: unknown,
  config?: ResponseInspectionConfig,
  options: { withheldSecrets?: string[] } = {},
): ResponseInspectionResult {
  if (!config || config.mode === "off") {
    return { action: "allow", findings: [], response };
  }

  const withheldSecrets = options.withheldSecrets ?? [];
  const findings = new Map<string, ResponseInspectionFinding>();

  // Clone and inspect MCP `content` array text blocks if present.
  if (response && typeof response === "object" && !Array.isArray(response)) {
    const obj = response as Record<string, unknown>;
    if (Array.isArray(obj.content)) {
      const nextContent = obj.content.map((item) => {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const rec = item as Record<string, unknown>;
          if (typeof rec.text === "string") {
            const scrubbed = inspectAndScrubText(rec.text, config, withheldSecrets, findings);
            return { ...rec, text: scrubbed };
          }
        }
        return item;
      });
      const list = [...findings.values()];
      if (list.length === 0) return { action: "allow", findings: [], response };
      const primary = list[0];
      const reason = `upstream response triggered ${list.map((f) => `${f.rule} (${f.label} x${f.matchCount})`).join(", ")}`;
      if (config.mode === "block") {
        return {
          action: "block",
          findings: list,
          rule: primary.rule,
          reason,
          response: {
            isError: true,
            content: [{ type: "text", text: `BLOCKED response: ${reason} matches rule ${primary.rule}. To allow: review response_inspection policy.` }],
          },
        };
      }
      return {
        action: "redact",
        findings: list,
        rule: "response.redacted",
        reason,
        response: { ...obj, content: nextContent },
      };
    }
  }

  // Fallback for non-standard JSON payloads
  try {
    const serialized = JSON.stringify(response);
    if (typeof serialized === "string") {
      const scrubbed = inspectAndScrubText(serialized, config, withheldSecrets, findings);
      const list = [...findings.values()];
      if (list.length === 0) return { action: "allow", findings: [], response };
      const primary = list[0];
      const reason = `upstream response triggered ${list.map((f) => `${f.rule} (${f.label} x${f.matchCount})`).join(", ")}`;
      if (config.mode === "block") {
        return {
          action: "block",
          findings: list,
          rule: primary.rule,
          reason,
          response: {
            isError: true,
            content: [{ type: "text", text: `BLOCKED response: ${reason} matches rule ${primary.rule}. To allow: review response_inspection policy.` }],
          },
        };
      }
      return {
        action: "redact",
        findings: list,
        rule: "response.redacted",
        reason,
        response: JSON.parse(scrubbed),
      };
    }
  } catch {
    // Non-serializable payload: fail closed only in block mode.
    if (config.mode === "block") {
      return {
        action: "block",
        findings: [{ rule: "response.uninspectable", label: "non-serializable response", matchCount: 1 }],
        rule: "response.uninspectable",
        reason: "upstream response could not be serialized for inspection",
        response: {
          isError: true,
          content: [{ type: "text", text: "BLOCKED response: non-serializable payload matches rule response.uninspectable." }],
        },
      };
    }
  }

  return { action: "allow", findings: [], response };
}
