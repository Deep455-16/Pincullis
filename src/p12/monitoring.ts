import { existsSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { verifyEvidenceLog } from "../detect.js";
import { defaultP10AuditPath, verifyAllSecurityAudits } from "../p10.js";
import { redactSecrets, safeJsonParse, sha256Hex } from "../p9/types.js";
import { generateReport, renderReport, writeReportFile } from "../report.js";
import { safeReadFileNoFollow } from "../safefs.js";
import type {
  AuditSourceCheck,
  DesktopAuditStatus,
  DesktopSecurityEvent,
  EvidenceExportResult,
  SecurityEventPage,
  SecurityEventQuery,
} from "./types.js";

function mapAuditDecisionSeverity(decision: string, rule: string): DesktopSecurityEvent["severity"] {
  if (decision === "allow" || decision === "observe") return "info";
  if (/\.protected$|\.toctou$|\.hardlink$|\.symlink$|env-secret|secret/.test(rule)) return "high";
  if (/\.deny\.|\.traversal|\.unresolvable|lock\.|launch\./.test(rule)) return "medium";
  return "low";
}

function readJsonlEventsFromAudit(filePath: string, agentHint?: string): DesktopSecurityEvent[] {
  if (!existsSync(filePath)) return [];
  const raw = safeReadFileNoFollow(filePath, { allowDarwinSystemRoots: true });
  const events: DesktopSecurityEvent[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const obj = safeJsonParse(trimmed) as Record<string, unknown>;
      const ts = typeof obj.timestamp === "string" ? obj.timestamp : new Date().toISOString();
      const tsMs = Date.parse(ts) || 0;
      const decisionRaw = String(obj.decision ?? "info");
      const decision: DesktopSecurityEvent["decision"] =
        decisionRaw === "allow" || decisionRaw === "block" || decisionRaw === "observe" || decisionRaw === "error"
          ? decisionRaw
          : "info";
      const rule = redactSecrets(String(obj.rule ?? "unknown"));
      const reason = redactSecrets(String(obj.reason ?? ""));
      const server = redactSecrets(String(obj.server ?? "unknown"));
      const tool = typeof obj.tool === "string" ? redactSecrets(obj.tool) : undefined;
      events.push({
        eventId: `aud-${sha256Hex(`${filePath}:${trimmed}`).slice(0, 12)}`,
        timestamp: ts,
        timestampMs: tsMs,
        source: "p6-audit",
        agentId: agentHint,
        server,
        tool,
        action: tool ? `call:${tool}` : decision,
        decision,
        severity: mapAuditDecisionSeverity(decision, rule),
        rule,
        reason,
      });
    } catch {
      // skip malformed line; audit verification reports corruption separately
    }
  }
  return events;
}

function readJsonlEventsFromDetections(filePath: string, agentHint?: string): DesktopSecurityEvent[] {
  if (!existsSync(filePath)) return [];
  const raw = safeReadFileNoFollow(filePath, { allowDarwinSystemRoots: true });
  const events: DesktopSecurityEvent[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const obj = safeJsonParse(trimmed) as Record<string, unknown>;
      const ts = typeof obj.timestamp === "string" ? obj.timestamp : new Date().toISOString();
      const tsMs = Date.parse(ts) || 0;
      const sevRaw = String(obj.severity ?? "medium");
      const severity: DesktopSecurityEvent["severity"] =
        sevRaw === "info" || sevRaw === "low" || sevRaw === "medium" || sevRaw === "high" || sevRaw === "critical"
          ? sevRaw
          : "medium";
      const action = String(obj.action ?? "log");
      events.push({
        eventId: String(obj.detectionId ?? `det-${sha256Hex(trimmed).slice(0, 12)}`),
        timestamp: ts,
        timestampMs: tsMs,
        source: "p7-detection",
        agentId: agentHint,
        server: redactSecrets(String(obj.server ?? "unknown")),
        action,
        decision: action === "block" || action === "terminate" ? "block" : "observe",
        severity,
        rule: redactSecrets(String(obj.ruleId ?? "detect")),
        reason: redactSecrets(String(obj.explanation ?? "")),
      });
    } catch {
      // skip malformed line
    }
  }
  return events;
}

export function collectSecurityEvents(
  manifestDirs: string[],
  query: SecurityEventQuery = {},
  agentByDir: Map<string, string> = new Map(),
): SecurityEventPage {
  const sourcesChecked: string[] = [];
  const warnings: string[] = [];
  const all: DesktopSecurityEvent[] = [];
  const seenDirs = new Set<string>();

  for (const rawDir of manifestDirs) {
    const dir = resolve(rawDir);
    if (seenDirs.has(dir) || !existsSync(dir)) continue;
    seenDirs.add(dir);
    const agent = agentByDir.get(dir);

    const auditFile = join(dir, "pincullis.audit.jsonl");
    if (existsSync(auditFile)) {
      sourcesChecked.push(auditFile);
      try {
        all.push(...readJsonlEventsFromAudit(auditFile, agent));
      } catch (e) {
        warnings.push(`could not read ${auditFile}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }

    const detFile = join(dir, "pincullis.detections.jsonl");
    if (existsSync(detFile)) {
      sourcesChecked.push(detFile);
      try {
        all.push(...readJsonlEventsFromDetections(detFile, agent));
      } catch (e) {
        warnings.push(`could not read ${detFile}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }

  // Sort newest first.
  all.sort((a, b) => b.timestampMs - a.timestampMs);

  const searchLower = query.search?.trim().toLowerCase();
  const fromMs = query.from ? Date.parse(query.from) : undefined;
  const toMs = query.to ? Date.parse(query.to) : undefined;

  const filtered = all.filter((ev) => {
    if (query.severity && ev.severity !== query.severity) return false;
    if (query.agent && (ev.agentId ?? "").toLowerCase() !== query.agent.toLowerCase()) return false;
    if (query.server && !ev.server.toLowerCase().includes(query.server.toLowerCase())) return false;
    if (fromMs !== undefined && Number.isFinite(fromMs) && ev.timestampMs < fromMs) return false;
    if (toMs !== undefined && Number.isFinite(toMs) && ev.timestampMs > toMs) return false;
    if (searchLower) {
      const hay = `${ev.eventId} ${ev.server} ${ev.tool ?? ""} ${ev.rule} ${ev.reason} ${ev.decision}`.toLowerCase();
      if (!hay.includes(searchLower)) return false;
    }
    return true;
  });

  const limit = query.limit ?? 50;
  const offset = query.offset ?? 0;
  return {
    events: filtered.slice(offset, offset + limit),
    total: filtered.length,
    limit,
    offset,
    sourcesChecked,
    warnings,
  };
}

export function collectAuditStatus(
  manifestDirs: string[],
  stateDir: string,
  options: { p10AuditKey?: string; backupDirs?: string[]; policyHistoryCount?: number } = {},
): DesktopAuditStatus {
  const checks: AuditSourceCheck[] = [];
  const warnings: string[] = [];
  let healthy = true;
  const seenDirs = new Set<string>();

  for (const rawDir of manifestDirs) {
    const dir = resolve(rawDir);
    if (seenDirs.has(dir) || !existsSync(dir)) continue;
    seenDirs.add(dir);

    const detFile = join(dir, "pincullis.detections.jsonl");
    if (existsSync(detFile)) {
      try {
        const raw = safeReadFileNoFollow(detFile, { allowDarwinSystemRoots: true });
        const v = verifyEvidenceLog(raw);
        if (!v.ok) healthy = false;
        checks.push({
          source: "p7-detections",
          path: detFile,
          ok: v.ok,
          records: v.records,
          lastHash: v.lastHash,
          problem: v.ok ? undefined : v.problems[0],
        });
      } catch (e) {
        healthy = false;
        checks.push({
          source: "p7-detections",
          path: detFile,
          ok: false,
          problem: e instanceof Error ? e.message : String(e),
        });
      }
    }

    const p10AuditFile = defaultP10AuditPath(join(dir, ".pincullis-p10"));
    if (existsSync(p10AuditFile)) {
      if (options.p10AuditKey) {
        const unified = verifyAllSecurityAudits({ p10File: p10AuditFile, p10AuditKey: options.p10AuditKey });
        const c = unified.checks[0];
        if (!unified.ok) healthy = false;
        checks.push({
          source: "p10-audit",
          path: p10AuditFile,
          ok: unified.ok,
          records: c?.records,
          problem: c?.problem,
        });
      } else {
        warnings.push(`P10 audit log present at ${p10AuditFile}, but no audit verification key is configured.`);
        checks.push({
          source: "p10-audit",
          path: p10AuditFile,
          ok: false,
          problem: "audit verification key not provided",
        });
      }
    }
  }

  let backupCount = 0;
  for (const bdir of options.backupDirs ?? []) {
    if (!existsSync(bdir)) continue;
    try {
      backupCount += readdirSync(bdir).filter((f) => f.endsWith(".pincullis.bak.json")).length;
    } catch {
      warnings.push(`could not inspect backup directory: ${bdir}`);
    }
  }

  if (checks.length === 0) {
    warnings.push(`No audit logs found yet. Desktop state directory: ${resolve(stateDir)}`);
  }

  return {
    healthy,
    checkedAt: new Date().toISOString(),
    checks,
    policyHistoryCount: options.policyHistoryCount ?? 0,
    backupCount,
    warnings,
  };
}

export async function exportEvidenceBundle(input: {
  outputPath: string;
  format: "json" | "markdown";
  manifestPath?: string;
  auditPath?: string;
  runSuite?: boolean;
  cwd?: string;
}): Promise<EvidenceExportResult> {
  const report = await generateReport({
    manifestPath: input.manifestPath,
    auditPath: input.auditPath,
    runSuite: input.runSuite ?? false,
    paths: input.manifestPath ? [] : [input.cwd ?? process.cwd()],
  });
  const rendered = renderReport(report, input.format);
  const redacted = redactSecrets(rendered);
  const writtenPath = writeReportFile(input.outputPath, redacted, input.cwd ?? process.cwd());
  const bytesWritten = existsSync(writtenPath) ? statSync(writtenPath).size : Buffer.byteLength(redacted, "utf8");
  return {
    outputPath: writtenPath,
    format: input.format,
    reportId: report.reportId,
    bytesWritten,
    exportedAt: new Date().toISOString(),
  };
}
