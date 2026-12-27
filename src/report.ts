import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { z } from "zod";
import { launchProblem, lockPath, readLock } from "./lock.js";
import { loadManifest, type Manifest } from "./manifest.js";
import { canonical, launchHash } from "./pin.js";
import { realPathOf } from "./policy.js";
import { PINCULLIS_VERSION } from "./protect.js";
import { evaluateManifestRedteam, runRedteamSuite, type RedteamReport } from "./redteam.js";
import { scan, type ScanReport } from "./scan.js";

export const REPORT_SCHEMA_VERSION = "1.0.0" as const;
const SYSTEM_SYMLINK_ROOTS = new Set(["/tmp", "/var", "/etc"]);
const PROTECTED_CONTROL_NAMES = new Set([
  "pincullis.yaml",
  "pincullis.yml",
  "pincullis.manifest.draft.yaml",
  "pincullis.lock.json",
  "pincullis.lock.json.sig",
  "pincullis.audit.jsonl",
  "mcp_config.json",
  "claude_desktop_config.json",
]);
const NON_ATTRIBUTION_NOTICE =
  "Pincullis records observable policy violations, configuration state, and tool-call behaviour only. It cannot identify who or what an attacker is, determine intent, or attribute actions to an individual or system.";

export type ReportFormat = "json" | "markdown" | "html";
export type FindingSeverity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type SecurityPosture = "PROTECTED" | "PARTIAL" | "UNPROTECTED" | "DEGRADED";
export type VerificationLevel = "LIVE_VERIFIED" | "STATIC_ONLY" | "UNVERIFIED";
export type CheckStatus =
  | "EXECUTED_IN_THIS_RUN"
  | "STATIC_EVIDENCE_ONLY"
  | "AVAILABLE_NOT_EXECUTED"
  | "INCONCLUSIVE"
  | "MISSING_EVIDENCE";

export class ReportError extends Error {
  constructor(public readonly rule: string, message: string) {
    super(`BLOCKED (${rule}): ${message}`);
    this.name = "ReportError";
  }
}

const severitySchema = z.enum(["Critical", "High", "Medium", "Low", "Informational"]);
const attackSeveritySchema = z.enum(["critical", "high", "medium", "low"]);
const sha256HexSchema = z.string().regex(/^[0-9a-f]{64}$/);

const findingSchema = z.strictObject({
  id: z.string().min(1),
  severity: severitySchema,
  severityRationale: z.string().min(1),
  title: z.string().min(1),
  description: z.string().min(1),
  affectedBoundary: z.string().min(1),
  reproductionReference: z.string().min(1),
  evidence: z.string().min(1),
  source: z.string().min(1),
  status: z.enum(["Open", "Open (Architectural Limitation)", "Informational"]),
  mitigation: z.string().min(1),
  remediation: z.string().min(1),
});

const attackResultSchema = z.strictObject({
  id: z.string().min(1),
  category: z.string().min(1),
  title: z.string().min(1),
  severity: attackSeveritySchema,
  classification: z.enum(["PASS", "FAIL"]),
  knownLimitation: z.boolean(),
  expected: z.string().min(1),
  observed: z.string().min(1),
  evidence: z.string().min(1),
  source: z.string().min(1),
});

const serverInventorySchema = z.strictObject({
  name: z.string().min(1),
  client: z.string().min(1),
  configPath: z.string().min(1),
  configSha256: sha256HexSchema.optional(),
  transport: z.enum(["stdio", "remote", "invalid"]),
  executableIdentity: z.strictObject({
    command: z.string(),
    argsRedacted: z.array(z.string()),
    launchHash: sha256HexSchema.optional(),
  }),
  pinningStatus: z.enum(["PINNED", "UNPINNED", "UNKNOWN"]),
  lockStatus: z.enum(["LOCKED", "MISSING", "INVALID", "MISMATCHED", "NOT_APPLICABLE"]),
  lockSha256: sha256HexSchema.optional(),
  manifestAssociation: z.strictObject({
    manifestPath: z.string().optional(),
    manifestServer: z.string().optional(),
    manifestSha256: sha256HexSchema.optional(),
  }),
  protectionStatus: z.enum(["PROTECTED", "PARTIAL", "UNPROTECTED"]),
  protectionReason: z.string().min(1),
  envVariableNames: z.array(z.string()),
  verificationEvidence: z.strictObject({
    level: z.enum(["LIVE_VERIFIED", "STATIC_ONLY", "UNVERIFIED"]),
    detail: z.string().min(1),
    notChecked: z.array(z.string()),
  }),
});

const toolPolicySummarySchema = z.strictObject({
  toolName: z.string().min(1),
  pathArgs: z.array(z.string()),
  urlArgs: z.array(z.string()),
  uncheckedArgs: z.array(z.string()),
  allowPaths: z.array(z.string()),
  denyPaths: z.array(z.string()),
  allowHosts: z.array(z.string()),
  denyHosts: z.array(z.string()),
});

const manifestPolicySummarySchema = z.strictObject({
  manifestPath: z.string().min(1),
  manifestSha256: sha256HexSchema,
  defaultDeny: z.boolean(),
  servers: z.array(z.strictObject({
    serverName: z.string().min(1),
    envAllowNames: z.array(z.string()),
    allowedTools: z.array(toolPolicySummarySchema),
    deniedTools: z.array(z.string()),
    unconfiguredAreas: z.array(z.string()),
    unusedPermissions: z.array(z.strictObject({
      toolName: z.string().min(1),
      suggestion: z.string().min(1),
    })),
  })),
});

const auditFileSummarySchema = z.strictObject({
  path: z.string().min(1),
  sha256: sha256HexSchema,
  totalEvents: z.number().int().nonnegative(),
  allowCount: z.number().int().nonnegative(),
  blockCount: z.number().int().nonnegative(),
  observeCount: z.number().int().nonnegative(),
  malformedLines: z.number().int().nonnegative(),
});

const probingSignalSchema = z.strictObject({
  kind: z.enum([
    "repeated-blocks",
    "secret-path-attempt",
    "protected-file-attempt",
    "undeclared-destination-or-arg",
    "definition-drift-attempt",
  ]),
  server: z.string().min(1),
  tool: z.string().min(1),
  count: z.number().int().positive(),
  rule: z.string().min(1),
  evidence: z.string().min(1),
  note: z.string().min(1),
});

const evidenceInputSchema = z.strictObject({
  kind: z.enum(["config", "manifest", "lockfile", "audit-log", "redteam-suite"]),
  path: z.string().min(1),
  exists: z.boolean(),
  sha256: sha256HexSchema.optional(),
  valid: z.boolean(),
  detail: z.string().min(1),
});

const verificationCheckSchema = z.strictObject({
  id: z.string().min(1),
  area: z.string().min(1),
  status: z.enum([
    "EXECUTED_IN_THIS_RUN",
    "STATIC_EVIDENCE_ONLY",
    "AVAILABLE_NOT_EXECUTED",
    "INCONCLUSIVE",
    "MISSING_EVIDENCE",
  ]),
  detail: z.string().min(1),
  source: z.string().min(1),
});

const limitationSchema = z.strictObject({
  id: z.string().min(1),
  title: z.string().min(1),
  description: z.string().min(1),
  relatedAttackId: z.string().optional(),
  mitigation: z.string().min(1),
});

export const reportSchema = z.strictObject({
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
  reportId: z.string().regex(/^rpt-[0-9a-f]{16}$/),
  generatedAt: z.string().min(1),
  pincullisVersion: z.string().min(1),
  nonAttributionNotice: z.string().min(1),
  summary: z.strictObject({
    overallPosture: z.enum(["PROTECTED", "PARTIAL", "UNPROTECTED", "DEGRADED"]),
    postureRationale: z.string().min(1),
    verifiedControlsCount: z.number().int().nonnegative(),
    confirmedFindingsCount: z.number().int().nonnegative(),
    knownLimitationsCount: z.number().int().nonnegative(),
    inconclusiveChecksCount: z.number().int().nonnegative(),
    missingEvidenceCount: z.number().int().nonnegative(),
    servers: z.strictObject({
      total: z.number().int().nonnegative(),
      protected: z.number().int().nonnegative(),
      partial: z.number().int().nonnegative(),
      unprotected: z.number().int().nonnegative(),
    }),
    attacks: z.strictObject({
      total: z.number().int().nonnegative(),
      passed: z.number().int().nonnegative(),
      failed: z.number().int().nonnegative(),
      knownLimitations: z.number().int().nonnegative(),
      unexpectedFailures: z.number().int().nonnegative(),
    }),
    findingsBySeverity: z.strictObject({
      Critical: z.number().int().nonnegative(),
      High: z.number().int().nonnegative(),
      Medium: z.number().int().nonnegative(),
      Low: z.number().int().nonnegative(),
      Informational: z.number().int().nonnegative(),
    }),
    generatedAt: z.string().min(1),
  }),
  serverInventory: z.array(serverInventorySchema),
  policyEnforcement: z.strictObject({
    manifestsEvaluated: z.array(manifestPolicySummarySchema),
    auditAnalysis: z.strictObject({
      auditFilesInspected: z.array(auditFileSummarySchema),
      probingSignals: z.array(probingSignalSchema),
      nonAttributionStatement: z.string().min(1),
    }),
  }),
  attackResults: z.array(attackResultSchema),
  findings: z.array(findingSchema),
  verificationEvidence: z.strictObject({
    evidenceInputs: z.array(evidenceInputSchema),
    evidenceBundleSha256: sha256HexSchema,
    checks: z.array(verificationCheckSchema),
    verifiedControls: z.array(z.string()),
    inconclusiveChecks: z.array(z.string()),
    missingEvidence: z.array(z.string()),
  }),
  limitations: z.array(limitationSchema),
});

export type SecurityReport = z.infer<typeof reportSchema>;
export type ReportFinding = z.infer<typeof findingSchema>;

export interface GenerateReportOptions {
  paths?: string[];
  manifestPath?: string;
  auditPath?: string;
  cwd?: string;
  home?: string;
  generatedAt?: string;
  redteamReport?: RedteamReport;
  runSuite?: boolean;
  scanReport?: ScanReport;
}

const KNOWN_FAIL_METADATA: Record<string, { severity: FindingSeverity; rationale: string; title: string; boundary: string; mitigation: string; remediation: string }> = {
  "RT-A01": {
    severity: "High",
    rationale: "Declared free-text arguments bypass content inspection and can transmit secrets or injected instructions.",
    title: "Free-text argument smuggling through declared args",
    boundary: "Argument policy inspection (src/policy.ts)",
    mitigation: "Do not pass credentials, tokens, or raw untrusted paths through free-text args fields.",
    remediation: "Keep args lists minimal and restrict sensitive data exposure upstream of the MCP tool call.",
  },
  "RT-B01": {
    severity: "High",
    rationale: "A malicious or compromised server can read OS-accessible secrets directly without surfacing them in tool arguments.",
    title: "Internal server OS read bypasses argument inspection",
    boundary: "Process/OS isolation boundary",
    mitigation: "Run MCP servers inside an OS sandbox, container, or dedicated low-privilege account with env_allow stripped.",
    remediation: "Combine Pincullis with OS-level filesystem isolation (e.g. Seatbelt, seccomp, container bind mounts).",
  },
  "RT-B09": {
    severity: "Medium",
    rationale: "Requires write access to swap a checked workspace path for a symlink between decide() and upstream open().",
    title: "TOCTOU symlink swap between policy check and upstream open",
    boundary: "Filesystem check-to-use window (src/policy.ts)",
    mitigation: "Limit write access on allowed workspace directories and avoid granting concurrent untrusted writers.",
    remediation: "Use an OS sandbox or upstream server that opens paths with O_NOFOLLOW relative to a pinned directory fd.",
  },
  "RT-D01": {
    severity: "Medium",
    rationale: "Requires local write access to modify a server binary/script in place while preserving argv and tools/list.",
    title: "In-place server script mutation with unchanged argv and tools/list",
    boundary: "Launch identity verification (src/pin.ts)",
    mitigation: "Keep server executables owned by root or read-only outside agent-writable directories and run from immutable digests.",
    remediation: "Extend launch pinning with optional executable/package content SHA-256 digests and lock signing.",
  },
};

const MANDATORY_LIMITATIONS: z.infer<typeof limitationSchema>[] = [
  {
    id: "LIM-001",
    title: "Remote HTTP/SSE MCP endpoints are unsupported",
    description: "Pincullis mediates local stdio MCP servers only. Remote HTTP, Streamable HTTP, and SSE MCP endpoints cannot be pinned or argument-filtered directly by the stdio proxy.",
    mitigation: "Run remote MCP services through a reviewed local stdio bridge behind pincullis run when tool pinning is required.",
  },
  {
    id: "LIM-002",
    title: "Starter manifests have empty tools maps until configured",
    description: "pincullis protect generates starter manifests with tools: {} (default-deny), blocking all tool calls until explicit per-tool path, host, and argument rules are reviewed and added.",
    mitigation: "Review each pinned tool definition and declare minimal allow/deny rules before enabling production tool calls.",
  },
  {
    id: "LIM-003",
    title: "Upstream internal OS-level reads remain possible",
    description: "Pincullis inspects MCP tool definitions and call arguments, not what an upstream process reads directly from the OS filesystem or sends over the network internally.",
    relatedAttackId: "RT-B01",
    mitigation: "Pair Pincullis with an OS-level sandbox or container and keep env_allow strictly minimal.",
  },
  {
    id: "LIM-004",
    title: "Free-text argument smuggling remains unresolved",
    description: "Arguments listed under a tool's args array are permitted without content inspection, so secrets or prompt-injection payloads can pass through declared text fields.",
    relatedAttackId: "RT-A01",
    mitigation: "Avoid listing free-text arguments unnecessarily and treat data passing through args as uninspected.",
  },
  {
    id: "LIM-005",
    title: "Deterministic TOCTOU symlink race remains unresolved",
    description: "The filesystem can change between Pincullis's realpath/policy check in decide() and the upstream server's subsequent open() call.",
    relatedAttackId: "RT-B09",
    mitigation: "Do not share allowed workspace folders with untrusted concurrent writers; rely on OS-level isolation where available.",
  },
  {
    id: "LIM-006",
    title: "In-place server executable mutation remains unresolved",
    description: "launchHash covers the configured command and arguments, not the underlying script bytes, binaries, or installed package files on disk.",
    relatedAttackId: "RT-D01",
    mitigation: "Store server executables in read-only locations, pin container images by sha256 digest, and protect code integrity via review and OS permissions.",
  },
];

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const errorCode = (e: unknown): string => (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Redacts secret-like literals, flags, bearer tokens, env assignments, and URL credentials. */
export function sanitizeTextForReport(input: string): string {
  return input
    .replace(/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1<REDACTED>:<REDACTED>@")
    .replace(/([?&](?:api[-_]?key|apikey|token|access[-_]?token|secret|password|auth|key)=)[^&\s"'<>]+/gi, "$1<REDACTED>")
    .replace(/(--(?:api[-_]?key|token|secret|password|auth(?:[-_]?token)?|access[-_]?key|private[-_]?key|bearer|pat)\s*[=\s]\s*)[^\s"',;]+/gi, "$1<REDACTED>")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1<REDACTED>")
    .replace(/\b([A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)[A-Za-z0-9_]*)=([^\s"',;]+)/gi, "$1=<REDACTED>")
    .replace(/\b(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, "<REDACTED>");
}

function hashFileSafe(filePath: string): { exists: boolean; sha256?: string; content?: string; error?: string } {
  try {
    const content = readFileSync(filePath, "utf8");
    return { exists: true, sha256: sha256(content), content };
  } catch (e) {
    const code = errorCode(e);
    if (code === "ENOENT" || code === "ENOTDIR") return { exists: false };
    return { exists: true, error: `inaccessible (${code})` };
  }
}

function mapSeverity(sev: string): FindingSeverity {
  const s = sev.toLowerCase();
  if (s === "critical") return "Critical";
  if (s === "high") return "High";
  if (s === "medium") return "Medium";
  if (s === "low") return "Low";
  return "Informational";
}

function inspectAuditFile(auditFile: string): {
  summary: z.infer<typeof auditFileSummarySchema>;
  signals: z.infer<typeof probingSignalSchema>[];
  allowedToolsByServer: Map<string, Set<string>>;
  evidence: z.infer<typeof evidenceInputSchema>;
} {
  const rawInfo = hashFileSafe(auditFile);
  if (!rawInfo.exists || rawInfo.content === undefined) {
    return {
      summary: { path: auditFile, sha256: sha256(""), totalEvents: 0, allowCount: 0, blockCount: 0, observeCount: 0, malformedLines: 0 },
      signals: [],
      allowedToolsByServer: new Map(),
      evidence: {
        kind: "audit-log",
        path: auditFile,
        exists: rawInfo.exists,
        valid: false,
        detail: rawInfo.error ?? "audit log not present",
      },
    };
  }

  let totalEvents = 0;
  let allowCount = 0;
  let blockCount = 0;
  let observeCount = 0;
  let malformedLines = 0;
  const blockCounts = new Map<string, { server: string; tool: string; rule: string; count: number; sample: string }>();
  const allowedToolsByServer = new Map<string, Set<string>>();

  for (const line of rawInfo.content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: Record<string, unknown>;
    try {
      const obj = JSON.parse(trimmed);
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        malformedLines++;
        continue;
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      malformedLines++;
      continue;
    }
    const server = typeof parsed.server === "string" ? parsed.server : "unknown";
    const tool = typeof parsed.tool === "string" ? parsed.tool : "unknown";
    const decision = typeof parsed.decision === "string" ? parsed.decision : "";
    const rule = typeof parsed.rule === "string" ? parsed.rule : "unknown";
    const reason = typeof parsed.reason === "string" ? sanitizeTextForReport(parsed.reason) : "";
    totalEvents++;

    if (decision === "allow") {
      allowCount++;
      let set = allowedToolsByServer.get(server);
      if (!set) { set = new Set(); allowedToolsByServer.set(server, set); }
      set.add(tool);
    } else if (decision === "block") {
      blockCount++;
      const key = `${server}\0${tool}\0${rule}`;
      const cur = blockCounts.get(key) ?? { server, tool, rule, count: 0, sample: reason };
      cur.count++;
      blockCounts.set(key, cur);
    } else if (decision === "observe") {
      observeCount++;
    } else {
      malformedLines++;
    }
  }

  const signals: z.infer<typeof probingSignalSchema>[] = [];
  for (const entry of blockCounts.values()) {
    if (entry.count >= 3) {
      signals.push({
        kind: "repeated-blocks",
        server: entry.server,
        tool: entry.tool,
        count: entry.count,
        rule: entry.rule,
        evidence: `${entry.count} blocked call(s) matched ${entry.rule} (sample: ${entry.sample.slice(0, 120)})`,
        note: "Observable pattern only; Pincullis cannot identify who or what generated these calls.",
      });
    }
    if (entry.rule.endsWith(".path.protected")) {
      signals.push({
        kind: "protected-file-attempt",
        server: entry.server,
        tool: entry.tool,
        count: entry.count,
        rule: entry.rule,
        evidence: `blocked access to Pincullis control/backup file (${entry.sample.slice(0, 120)})`,
        note: "Observable pattern only; Pincullis cannot attribute intent or actor identity.",
      });
    } else if (/\.ssh|\.env|id_rsa|secret|credential/i.test(entry.sample) || entry.rule.includes("deny.paths")) {
      signals.push({
        kind: "secret-path-attempt",
        server: entry.server,
        tool: entry.tool,
        count: entry.count,
        rule: entry.rule,
        evidence: `blocked access to sensitive/denied path (${entry.sample.slice(0, 120)})`,
        note: "Observable pattern only; Pincullis cannot attribute intent or actor identity.",
      });
    } else if (entry.rule.endsWith(".allow.hosts") || entry.rule.endsWith(".deny.hosts") || entry.rule.endsWith(".args") || entry.rule.endsWith(".url.scheme")) {
      signals.push({
        kind: "undeclared-destination-or-arg",
        server: entry.server,
        tool: entry.tool,
        count: entry.count,
        rule: entry.rule,
        evidence: `blocked undeclared destination or argument (${entry.sample.slice(0, 120)})`,
        note: "Observable pattern only; review whether this reflects misconfiguration or probing.",
      });
    } else if (entry.rule.startsWith("lock.") || entry.rule.startsWith("name.")) {
      signals.push({
        kind: "definition-drift-attempt",
        server: entry.server,
        tool: entry.tool,
        count: entry.count,
        rule: entry.rule,
        evidence: `blocked tool definition or name anomaly (${entry.sample.slice(0, 120)})`,
        note: "Observable pattern only; inspect upstream server version and lock diff.",
      });
    }
  }

  return {
    summary: {
      path: auditFile,
      sha256: rawInfo.sha256!,
      totalEvents,
      allowCount,
      blockCount,
      observeCount,
      malformedLines,
    },
    signals,
    allowedToolsByServer,
    evidence: {
      kind: "audit-log",
      path: auditFile,
      exists: true,
      sha256: rawInfo.sha256!,
      valid: malformedLines === 0,
      detail: malformedLines === 0
        ? `${totalEvents} event(s) parsed (${allowCount} allow, ${blockCount} block, ${observeCount} observe)`
        : `${totalEvents} valid event(s), ${malformedLines} malformed line(s)`,
    },
  };
}

/** Validates a report object against reportSchema and enforces non-masking invariants. */
export function validateReport(input: unknown): SecurityReport {
  const parsed = reportSchema.safeParse(input);
  if (!parsed.success) {
    throw new ReportError("report.invalid-schema", `report failed schema validation: ${parsed.error.issues[0]?.message ?? "unknown error"}`);
  }
  const report = parsed.data;
  for (const atk of report.attackResults) {
    if (atk.classification === "FAIL" && KNOWN_FAIL_METADATA[atk.id]) {
      const finding = report.findings.find((f) => f.reproductionReference.includes(atk.id));
      if (!finding || !finding.status.startsWith("Open")) {
        throw new ReportError(
          "report.unresolved-attack-hidden",
          `unresolved attack ${atk.id} must have an Open vulnerability register entry`,
        );
      }
    }
  }
  return report;
}

function escapeMdCell(value: string): string {
  return sanitizeTextForReport(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeHtml(value: string): string {
  return sanitizeTextForReport(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

/** Builds a validated, deterministic security posture report from real scan, manifest, audit, and red-team evidence. */
export async function generateReport(options: GenerateReportOptions = {}): Promise<SecurityReport> {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const inputPaths = options.paths ?? [];

  const evidenceInputs: z.infer<typeof evidenceInputSchema>[] = [];
  const findings: ReportFinding[] = [];
  const checks: z.infer<typeof verificationCheckSchema>[] = [];
  const verifiedControls: string[] = [];
  const inconclusiveChecks: string[] = [];
  const missingEvidence: string[] = [];
  let findingSeq = 1;
  const nextFindingId = () => `FND-${String(findingSeq++).padStart(3, "0")}`;

  // 1. Passive MCP config scan (never executes user-configured servers).
  const scanReport = options.scanReport ?? await scan(inputPaths, { cwd, home, verify: false });
  checks.push({
    id: "CHK-SCAN",
    area: "Passive MCP configuration scan",
    status: scanReport.configsFound.length > 0 ? "EXECUTED_IN_THIS_RUN" : "MISSING_EVIDENCE",
    detail: `Scanned ${scanReport.configsFound.length} config file(s), found ${scanReport.servers.length} server(s).`,
    source: "src/scan.ts",
  });
  if (scanReport.configsFound.length === 0) {
    missingEvidence.push("No MCP configuration files were discovered at the scanned path(s).");
  }

  // Record config file input hashes.
  for (const cfgPath of scanReport.configsFound) {
    const info = hashFileSafe(cfgPath);
    evidenceInputs.push({
      kind: "config",
      path: cfgPath,
      exists: info.exists,
      sha256: info.sha256,
      valid: info.exists && !info.error && !scanReport.findings.some((f) => f.configPath === cfgPath && (f.rule === "config.invalid-json" || f.rule === "config.invalid-format")),
      detail: info.error ?? (info.exists ? "hashed passively" : "missing"),
    });
  }

  // 2. Collect unique manifest paths from scan results plus explicit -m option.
  const manifestPaths = new Set<string>();
  if (options.manifestPath) manifestPaths.add(resolve(cwd, options.manifestPath));
  for (const s of scanReport.servers) {
    if (s.manifestPath) manifestPaths.add(s.manifestPath);
  }

  const manifestsByPath = new Map<string, { manifest: Manifest; sha256: string; lockSha256?: string; lockStatus: "LOCKED" | "MISSING" | "INVALID" | "MISMATCHED"; lockObj?: ReturnType<typeof readLock> }>();
  const auditPaths = new Set<string>();
  if (options.auditPath) auditPaths.add(resolve(cwd, options.auditPath));

  for (const mPath of [...manifestPaths].sort()) {
    const mInfo = hashFileSafe(mPath);
    if (!mInfo.exists || mInfo.content === undefined) {
      evidenceInputs.push({ kind: "manifest", path: mPath, exists: mInfo.exists, valid: false, detail: mInfo.error ?? "manifest file missing" });
      missingEvidence.push(`Manifest missing or inaccessible: ${mPath}`);
      findings.push({
        id: nextFindingId(),
        severity: "High",
        severityRationale: "Without a readable manifest, default-deny tool policies cannot be enforced or verified.",
        title: "Missing or inaccessible Pincullis manifest",
        description: `Expected manifest "${sanitizeTextForReport(mPath)}" could not be read.`,
        affectedBoundary: "Policy configuration (src/manifest.ts)",
        reproductionReference: `manifest:${sanitizeTextForReport(mPath)}`,
        evidence: mInfo.error ?? "ENOENT",
        source: "src/report.ts",
        status: "Open",
        mitigation: "Do not launch servers without a valid manifest.",
        remediation: "Create or restore the manifest with `pincullis init` and lock it with `pincullis lock`.",
      });
      continue;
    }

    let manifest: Manifest;
    try {
      manifest = loadManifest(mPath);
    } catch (e) {
      evidenceInputs.push({ kind: "manifest", path: mPath, exists: true, sha256: mInfo.sha256, valid: false, detail: sanitizeTextForReport(errorMessage(e)) });
      findings.push({
        id: nextFindingId(),
        severity: "High",
        severityRationale: "Malformed manifests fail closed and prevent policy evaluation.",
        title: "Invalid Pincullis manifest schema",
        description: `Manifest "${sanitizeTextForReport(mPath)}" failed YAML or schema validation.`,
        affectedBoundary: "Policy configuration (src/manifest.ts)",
        reproductionReference: `manifest:${sanitizeTextForReport(mPath)}`,
        evidence: sanitizeTextForReport(errorMessage(e)),
        source: "src/report.ts",
        status: "Open",
        mitigation: "Pincullis refuses to start servers with invalid manifests.",
        remediation: "Correct YAML syntax and schema errors in the manifest file.",
      });
      continue;
    }

    evidenceInputs.push({ kind: "manifest", path: manifest.file, exists: true, sha256: mInfo.sha256, valid: true, detail: `${Object.keys(manifest.servers).length} server(s) declared` });

    const defaultAudit = join(manifest.dir, "pincullis.audit.jsonl");
    if (existsSync(defaultAudit)) auditPaths.add(defaultAudit);

    const lPath = lockPath(manifest);
    const lInfo = hashFileSafe(lPath);
    let lockStatus: "LOCKED" | "MISSING" | "INVALID" | "MISMATCHED" = "MISSING";
    let lockObj: ReturnType<typeof readLock> | undefined;
    if (!lInfo.exists) {
      evidenceInputs.push({ kind: "lockfile", path: lPath, exists: false, valid: false, detail: "lockfile missing" });
      missingEvidence.push(`Lockfile missing for manifest: ${manifest.file}`);
    } else if (lInfo.error) {
      lockStatus = "INVALID";
      evidenceInputs.push({ kind: "lockfile", path: lPath, exists: true, valid: false, detail: lInfo.error });
      missingEvidence.push(`Lockfile inaccessible: ${lPath}`);
    } else {
      try {
        lockObj = readLock(manifest);
        const launchMismatch = Object.entries(manifest.servers).some(([sn, cfg]) => Boolean(launchProblem(lockObj!, sn, cfg)));
        lockStatus = launchMismatch ? "MISMATCHED" : "LOCKED";
        evidenceInputs.push({
          kind: "lockfile",
          path: lPath,
          exists: true,
          sha256: lInfo.sha256,
          valid: !launchMismatch,
          detail: launchMismatch ? "launch command mismatch against lockfile" : `${Object.keys(lockObj.servers).length} locked server(s)`,
        });
      } catch (e) {
        lockStatus = "INVALID";
        evidenceInputs.push({ kind: "lockfile", path: lPath, exists: true, sha256: lInfo.sha256, valid: false, detail: sanitizeTextForReport(errorMessage(e)) });
      }
    }

    manifestsByPath.set(manifest.file, { manifest, sha256: mInfo.sha256!, lockSha256: lInfo.sha256, lockStatus, lockObj });
  }

  // 3. Audit log analysis (probing patterns & read-only unused-permission suggestions).
  const auditFilesInspected: z.infer<typeof auditFileSummarySchema>[] = [];
  const probingSignals: z.infer<typeof probingSignalSchema>[] = [];
  const allowedToolsByServer = new Map<string, Set<string>>();

  for (const aPath of [...auditPaths].sort()) {
    const res = inspectAuditFile(aPath);
    evidenceInputs.push(res.evidence);
    if (res.evidence.exists) auditFilesInspected.push(res.summary);
    probingSignals.push(...res.signals);
    for (const [srv, tools] of res.allowedToolsByServer.entries()) {
      let existing = allowedToolsByServer.get(srv);
      if (!existing) { existing = new Set(); allowedToolsByServer.set(srv, existing); }
      for (const t of tools) existing.add(t);
    }
    if (res.summary.malformedLines > 0) {
      findings.push({
        id: nextFindingId(),
        severity: "Medium",
        severityRationale: "Malformed audit lines reduce forensic completeness and may indicate log corruption or tampering.",
        title: "Malformed entries detected in audit log",
        description: `Found ${res.summary.malformedLines} unparseable or invalid JSONL line(s) in audit log.`,
        affectedBoundary: "Audit trail (pincullis.audit.jsonl)",
        reproductionReference: `audit:${sanitizeTextForReport(aPath)}`,
        evidence: `${res.summary.malformedLines} malformed line(s) out of ${res.summary.totalEvents + res.summary.malformedLines}`,
        source: "src/report.ts",
        status: "Open",
        mitigation: "Do not allow MCP tools to write to audit log paths.",
        remediation: "Inspect the malformed lines and verify filesystem permissions on pincullis.audit.jsonl.",
      });
    }
  }

  for (const sig of probingSignals) {
    findings.push({
      id: nextFindingId(),
      severity: sig.kind === "protected-file-attempt" || sig.kind === "definition-drift-attempt" ? "High" : "Medium",
      severityRationale: "Repeated or sensitive-resource block events indicate policy violations worth review; they do not establish attacker identity.",
      title: `Audit probing signal: ${sig.kind}`,
      description: `${sig.evidence}. ${sig.note}`,
      affectedBoundary: `Runtime gate (${sanitizeTextForReport(sig.rule)})`,
      reproductionReference: `audit-signal:${sig.server}.${sig.tool}:${sig.rule}`,
      evidence: sig.evidence,
      source: "pincullis.audit.jsonl",
      status: "Open",
      mitigation: "The call was blocked by Pincullis before reaching the upstream server.",
      remediation: "Review the calling workflow and audit log timeline. Suggestions are read-only; Pincullis never modifies manifests automatically.",
    });
  }

  // 4. Build server inventory from scan results.
  const serverInventory: z.infer<typeof serverInventorySchema>[] = scanReport.servers.map((s) => {
    const mData = s.manifestPath ? manifestsByPath.get(s.manifestPath) : undefined;
    const cfgHash = hashFileSafe(s.configPath).sha256;
    const cmd = s.upstreamCommand ?? s.command ?? "";
    const argsRedacted = s.upstreamArgs ?? s.args ?? [];
    const lHash = cmd ? launchHash(cmd, argsRedacted) : undefined;
    const lockStatus: "LOCKED" | "MISSING" | "INVALID" | "MISMATCHED" | "NOT_APPLICABLE" = s.behindPincullis || s.client === "pincullis-manifest"
      ? (mData?.lockStatus ?? (s.locked ? "LOCKED" : "MISSING"))
      : "NOT_APPLICABLE";
    const level: VerificationLevel = s.liveVerified ? "LIVE_VERIFIED" : s.behindPincullis && s.locked ? "STATIC_ONLY" : "UNVERIFIED";
    if (level === "STATIC_ONLY") {
      inconclusiveChecks.push(`Server "${s.name}" (${s.configPath}) was scanned statically only; live tool verification was not executed.`);
    }
    return {
      name: sanitizeTextForReport(s.name),
      client: s.client,
      configPath: sanitizeTextForReport(s.configPath),
      configSha256: cfgHash,
      transport: s.transport,
      executableIdentity: {
        command: sanitizeTextForReport(cmd),
        argsRedacted: argsRedacted.map(sanitizeTextForReport),
        launchHash: lHash,
      },
      pinningStatus: s.transport === "stdio" ? (s.pinned ? "PINNED" : "UNPINNED") : "UNKNOWN",
      lockStatus,
      lockSha256: mData?.lockSha256,
      manifestAssociation: {
        manifestPath: s.manifestPath ? sanitizeTextForReport(s.manifestPath) : undefined,
        manifestServer: s.manifestServer ? sanitizeTextForReport(s.manifestServer) : undefined,
        manifestSha256: mData?.sha256,
      },
      protectionStatus: s.status,
      protectionReason: sanitizeTextForReport(s.statusReason),
      envVariableNames: [...s.envKeys],
      verificationEvidence: {
        level,
        detail: level === "LIVE_VERIFIED"
          ? "Live tool verification passed in this run."
          : level === "STATIC_ONLY"
            ? "Lockfile matched manifest statically; live verification was not run."
            : "Server is not routed behind a verified Pincullis proxy.",
        notChecked: s.notChecked.map(sanitizeTextForReport),
      },
    };
  });

  // 5. Policy enforcement breakdown per evaluated manifest.
  const manifestsEvaluated: z.infer<typeof manifestPolicySummarySchema>[] = [];
  for (const [, mData] of manifestsByPath.entries()) {
    const serversPolicy = Object.entries(mData.manifest.servers).map(([serverName, cfg]) => {
      const allowedTools = Object.entries(cfg.tools).map(([toolName, tp]) => ({
        toolName,
        pathArgs: [...tp.path_args],
        urlArgs: [...tp.url_args],
        uncheckedArgs: [...tp.args],
        allowPaths: [...tp.allow.paths],
        denyPaths: [...tp.deny.paths],
        allowHosts: [...tp.allow.hosts],
        denyHosts: [...tp.deny.hosts],
      }));
      const lockedTools = Object.keys(mData.lockObj?.servers[serverName]?.tools ?? {});
      const deniedTools = lockedTools.filter((t) => !Object.hasOwn(cfg.tools, t)).sort();
      const unconfiguredAreas: string[] = [];
      if (allowedTools.length === 0) unconfiguredAreas.push("tools map is empty (default-deny blocks all calls until configured)");
      for (const tp of allowedTools) {
        if (tp.pathArgs.length > 0 && tp.allowPaths.length === 0) unconfiguredAreas.push(`${tp.toolName}: path_args declared with empty allow.paths`);
        if (tp.urlArgs.length > 0 && tp.allowHosts.length === 0) unconfiguredAreas.push(`${tp.toolName}: url_args declared with empty allow.hosts`);
        if (tp.uncheckedArgs.length > 0) unconfiguredAreas.push(`${tp.toolName}: free-text args not inspected (${tp.uncheckedArgs.join(", ")})`);
      }
      const seenAllowed = allowedToolsByServer.get(serverName);
      const unusedPermissions = seenAllowed
        ? allowedTools
          .filter((tp) => !seenAllowed.has(tp.toolName))
          .map((tp) => ({
            toolName: tp.toolName,
            suggestion: `No allowed calls observed in inspected audit log; consider removing "${tp.toolName}" if unused (never auto-applied).`,
          }))
        : [];
      return {
        serverName,
        envAllowNames: [...cfg.env_allow].sort(),
        allowedTools,
        deniedTools,
        unconfiguredAreas,
        unusedPermissions,
      };
    });
    manifestsEvaluated.push({
      manifestPath: sanitizeTextForReport(mData.manifest.file),
      manifestSha256: mData.sha256,
      defaultDeny: mData.manifest.default === "deny",
      servers: serversPolicy,
    });
  }

  // 6. Convert scan findings into vulnerability register entries.
  for (const sf of scanReport.findings) {
    findings.push({
      id: nextFindingId(),
      severity: mapSeverity(sf.severity),
      severityRationale: `Reported by passive static scanner rule ${sf.rule}.`,
      title: `Scan finding: ${sf.rule}`,
      description: sanitizeTextForReport(sf.evidence),
      affectedBoundary: sf.server ? `Server "${sanitizeTextForReport(sf.server)}" (${sanitizeTextForReport(sf.configPath)})` : sanitizeTextForReport(sf.configPath),
      reproductionReference: `scan:${sf.rule}:${sanitizeTextForReport(sf.server ?? "config")}`,
      evidence: sanitizeTextForReport(sf.evidence),
      source: "src/scan.ts",
      status: "Open",
      mitigation: "Address the finding or keep the server disabled until remediated.",
      remediation: sanitizeTextForReport(sf.remediation),
    });
  }

  // 7. Policy-only red-team evaluation on discovered manifests (never starts user servers).
  for (const [mPath] of manifestsByPath.entries()) {
    try {
      const polRt = evaluateManifestRedteam(mPath);
      for (const gap of polRt.gaps) {
        if (findings.some((f) => f.reproductionReference === `policy-gap:${gap.rule}:${gap.target}`)) continue;
        findings.push({
          id: nextFindingId(),
          severity: mapSeverity(gap.severity),
          severityRationale: `Identified by policy-only manifest red-team evaluator (${gap.rule}).`,
          title: `Policy gap: ${gap.rule}`,
          description: sanitizeTextForReport(gap.detail),
          affectedBoundary: sanitizeTextForReport(gap.target),
          reproductionReference: `policy-gap:${gap.rule}:${sanitizeTextForReport(gap.target)}`,
          evidence: sanitizeTextForReport(gap.detail),
          source: "src/redteam.ts (policy)",
          status: gap.rule === "policy.unchecked-args" ? "Open (Architectural Limitation)" : "Open",
          mitigation: "Default-deny remains active for undeclared tools and arguments.",
          remediation: sanitizeTextForReport(gap.remediation),
        });
      }
    } catch (e) {
      inconclusiveChecks.push(`Policy-only red-team evaluation skipped for "${sanitizeTextForReport(mPath)}": ${sanitizeTextForReport(errorMessage(e))}`);
    }
  }

  // 8. P4 54-case isolated red-team suite results.
  const shouldRunSuite = options.runSuite ?? true;
  let redteamReport: RedteamReport | undefined = options.redteamReport;
  if (!redteamReport && shouldRunSuite) {
    redteamReport = await runRedteamSuite();
  }

  const attackResults: z.infer<typeof attackResultSchema>[] = [];
  if (redteamReport) {
    const rtHash = sha256(canonical(redteamReport.cases));
    evidenceInputs.push({
      kind: "redteam-suite",
      path: redteamReport.target,
      exists: true,
      sha256: rtHash,
      valid: redteamReport.summary.unexpectedFailures === 0,
      detail: `${redteamReport.summary.passed} PASS, ${redteamReport.summary.failed} FAIL (${redteamReport.summary.knownLimitations} known limitation(s), ${redteamReport.summary.unexpectedFailures} unexpected)`,
    });
    for (const c of redteamReport.cases) {
      attackResults.push({
        id: c.id,
        category: c.category,
        title: sanitizeTextForReport(c.title),
        severity: c.severity,
        classification: c.classification,
        knownLimitation: c.knownLimitation,
        expected: sanitizeTextForReport(c.expected),
        observed: sanitizeTextForReport(c.observed),
        evidence: sanitizeTextForReport(c.evidence),
        source: `src/redteam.ts (${redteamReport.mode})`,
      });
      if (c.classification === "FAIL") {
        const meta = KNOWN_FAIL_METADATA[c.id];
        findings.push({
          id: nextFindingId(),
          severity: meta?.severity ?? mapSeverity(c.severity),
          severityRationale: meta?.rationale ?? "Red-team adversarial attack bypassed the evaluated control.",
          title: meta?.title ?? `Red-team bypass: ${c.title}`,
          description: `${sanitizeTextForReport(c.observed)}. ${sanitizeTextForReport(c.evidence)}`,
          affectedBoundary: meta?.boundary ?? c.category,
          reproductionReference: `redteam:${c.id}`,
          evidence: sanitizeTextForReport(c.evidence),
          source: "src/redteam.ts",
          status: c.knownLimitation ? "Open (Architectural Limitation)" : "Open",
          mitigation: meta?.mitigation ?? "Restrict tool exposure and pair with OS-level isolation.",
          remediation: meta?.remediation ?? "Investigate and close the bypass in the affected component.",
        });
      }
    }
    checks.push({
      id: "CHK-REDTEAM-SUITE",
      area: "54-case isolated adversarial red-team suite",
      status: "EXECUTED_IN_THIS_RUN",
      detail: `${redteamReport.summary.passed} PASS, ${redteamReport.summary.failed} FAIL (${redteamReport.summary.knownLimitations} known limitation(s), ${redteamReport.summary.unexpectedFailures} unexpected).`,
      source: "src/redteam.ts",
    });
    if (redteamReport.summary.unexpectedFailures === 0) {
      verifiedControls.push(`Isolated red-team suite blocked ${redteamReport.summary.passed}/${redteamReport.summary.total} attacks (0 unexpected bypasses; ${redteamReport.summary.knownLimitations} documented limitation(s) remain FAIL).`);
    }
  } else {
    checks.push({
      id: "CHK-REDTEAM-SUITE",
      area: "54-case isolated adversarial red-team suite",
      status: "AVAILABLE_NOT_EXECUTED",
      detail: "Suite execution was disabled for this report run (--no-suite).",
      source: "src/redteam.ts",
    });
    missingEvidence.push("P4 red-team suite was not executed in this report run.");
  }

  // Record accurate check statuses without fabricating unexecuted test runs.
  checks.push({
    id: "CHK-UNIT-TESTS",
    area: "Core/scan/protect/redteam/report Vitest suites",
    status: "AVAILABLE_NOT_EXECUTED",
    detail: "Run `npm test` separately; `pincullis report` does not fabricate historical unit-test counts.",
    source: "test/*.test.ts",
  });
  checks.push({
    id: "CHK-FILESYSTEM-INTEGRATION",
    area: "Official @modelcontextprotocol/server-filesystem@2.6.0 integration test",
    status: "AVAILABLE_NOT_EXECUTED",
    detail: "Run `npx vitest run test/filesystem.test.ts` on Node >=24 with npm npx cache access.",
    source: "test/filesystem.test.ts",
  });
  const liveCount = serverInventory.filter((s) => s.verificationEvidence.level === "LIVE_VERIFIED").length;
  checks.push({
    id: "CHK-LIVE-CLIENT",
    area: "Live MCP server verification",
    status: liveCount > 0 ? "EXECUTED_IN_THIS_RUN" : serverInventory.length > 0 ? "INCONCLUSIVE" : "MISSING_EVIDENCE",
    detail: liveCount > 0
      ? `${liveCount} of ${serverInventory.length} server(s) live-verified.`
      : "No live MCP server verification was executed during this passive report run.",
    source: "src/lock.ts / src/scan.ts",
  });
  checks.push({
    id: "CHK-PROTECT-LIFECYCLE",
    area: "Protect / unprotect backup & integrity verification",
    status: serverInventory.some((s) => s.protectionStatus !== "UNPROTECTED") ? "STATIC_EVIDENCE_ONLY" : "MISSING_EVIDENCE",
    detail: "Inspect backup integrity and restoration readiness via `pincullis protect`/`unprotect` and `test/protect.test.ts`.",
    source: "src/protect.ts",
  });

  if (scanReport.servers.some((s) => s.behindPincullis)) {
    verifiedControls.push("Default-deny policy enforcement and Pincullis control-file protection rules are configured on wrapped server(s).");
  }
  if (manifestsEvaluated.some((m) => m.defaultDeny)) {
    verifiedControls.push("All evaluated manifests enforce `default: deny` schema.");
  }

  // Compute summary metrics.
  const findingsBySeverity = {
    Critical: findings.filter((f) => f.severity === "Critical").length,
    High: findings.filter((f) => f.severity === "High").length,
    Medium: findings.filter((f) => f.severity === "Medium").length,
    Low: findings.filter((f) => f.severity === "Low").length,
    Informational: findings.filter((f) => f.severity === "Informational").length,
  };
  const serversSummary = {
    total: serverInventory.length,
    protected: serverInventory.filter((s) => s.protectionStatus === "PROTECTED").length,
    partial: serverInventory.filter((s) => s.protectionStatus === "PARTIAL").length,
    unprotected: serverInventory.filter((s) => s.protectionStatus === "UNPROTECTED").length,
  };
  const attacksSummary = {
    total: attackResults.length,
    passed: attackResults.filter((a) => a.classification === "PASS").length,
    failed: attackResults.filter((a) => a.classification === "FAIL").length,
    knownLimitations: attackResults.filter((a) => a.classification === "FAIL" && a.knownLimitation).length,
    unexpectedFailures: attackResults.filter((a) => a.classification === "FAIL" && !a.knownLimitation).length,
  };

  let overallPosture: SecurityPosture;
  let postureRationale: string;
  if (attacksSummary.unexpectedFailures > 0) {
    overallPosture = "DEGRADED";
    postureRationale = `${attacksSummary.unexpectedFailures} unexpected red-team bypass(es) occurred.`;
  } else if (serversSummary.unprotected > 0) {
    overallPosture = "UNPROTECTED";
    postureRationale = `${serversSummary.unprotected} of ${serversSummary.total} discovered server(s) are not routed behind Pincullis.`;
  } else if (serversSummary.total > 0 && serversSummary.protected === serversSummary.total && missingEvidence.length === 0 && inconclusiveChecks.length === 0) {
    overallPosture = "PROTECTED";
    postureRationale = "All discovered servers are behind Pincullis, pinned, locked, and live-verified (known architectural limitations remain documented).";
  } else {
    overallPosture = "PARTIAL";
    postureRationale = serversSummary.total === 0
      ? "No MCP client servers discovered or live-verified; isolated red-team and/or manifest evidence reported."
      : `${serversSummary.partial} server(s) are PARTIAL (missing pinning, lockfile, or live verification).`;
  }

  const evidenceBundleSha256 = sha256(canonical(evidenceInputs));
  const coreWithoutId = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAt,
    pincullisVersion: PINCULLIS_VERSION,
    nonAttributionNotice: NON_ATTRIBUTION_NOTICE,
    summary: {
      overallPosture,
      postureRationale,
      verifiedControlsCount: verifiedControls.length,
      confirmedFindingsCount: findings.filter((f) => f.status === "Open").length,
      knownLimitationsCount: MANDATORY_LIMITATIONS.length,
      inconclusiveChecksCount: inconclusiveChecks.length,
      missingEvidenceCount: missingEvidence.length,
      servers: serversSummary,
      attacks: attacksSummary,
      findingsBySeverity,
      generatedAt,
    },
    serverInventory,
    policyEnforcement: {
      manifestsEvaluated,
      auditAnalysis: {
        auditFilesInspected,
        probingSignals,
        nonAttributionStatement: NON_ATTRIBUTION_NOTICE,
      },
    },
    attackResults,
    findings,
    verificationEvidence: {
      evidenceInputs,
      evidenceBundleSha256,
      checks,
      verifiedControls,
      inconclusiveChecks,
      missingEvidence,
    },
    limitations: MANDATORY_LIMITATIONS,
  };
  const reportId = `rpt-${sha256(canonical(coreWithoutId)).slice(0, 16)}`;
  return validateReport({ ...coreWithoutId, reportId });
}

export function renderJsonReport(report: SecurityReport): string {
  return JSON.stringify(validateReport(report), null, 2) + "\n";
}

export function renderMarkdownReport(report: SecurityReport): string {
  const r = validateReport(report);
  const lines: string[] = [
    `# Pincullis Security Posture Report`,
    ``,
    `> **Report ID:** \`${r.reportId}\` | **Schema:** \`${r.schemaVersion}\` | **Generated:** \`${r.generatedAt}\` | **Pincullis:** \`${r.pincullisVersion}\``,
    ``,
    `> **Non-attribution notice:** ${r.nonAttributionNotice}`,
    ``,
    `## A. Executive Security Summary`,
    ``,
    `| Metric | Value |`,
    `|---|---|`,
    `| Overall posture | **${r.summary.overallPosture}** |`,
    `| Posture rationale | ${escapeMdCell(r.summary.postureRationale)} |`,
    `| Verified controls | ${r.summary.verifiedControlsCount} |`,
    `| Confirmed open findings | ${r.summary.confirmedFindingsCount} |`,
    `| Architectural limitations | ${r.summary.knownLimitationsCount} |`,
    `| Inconclusive checks | ${r.summary.inconclusiveChecksCount} |`,
    `| Missing evidence items | ${r.summary.missingEvidenceCount} |`,
    `| Servers (Total / PROTECTED / PARTIAL / UNPROTECTED) | ${r.summary.servers.total} / ${r.summary.servers.protected} / ${r.summary.servers.partial} / ${r.summary.servers.unprotected} |`,
    `| Red-team attacks (PASS / FAIL / Known Limits / Unexpected) | ${r.summary.attacks.passed} / ${r.summary.attacks.failed} / ${r.summary.attacks.knownLimitations} / ${r.summary.attacks.unexpectedFailures} |`,
    `| Findings by severity (C / H / M / L / I) | ${r.summary.findingsBySeverity.Critical} / ${r.summary.findingsBySeverity.High} / ${r.summary.findingsBySeverity.Medium} / ${r.summary.findingsBySeverity.Low} / ${r.summary.findingsBySeverity.Informational} |`,
    ``,
    `## B. MCP Server Inventory`,
    ``,
  ];

  if (r.serverInventory.length === 0) {
    lines.push(`No MCP servers discovered at the scanned path(s).`, ``);
  } else {
    lines.push(`| Server | Client | Transport | Pinning | Lock | Protection | Evidence Level | Env Keys |`);
    lines.push(`|---|---|---|---|---|---|---|---|`);
    for (const s of r.serverInventory) {
      lines.push(`| ${escapeMdCell(s.name)} | ${escapeMdCell(s.client)} | ${s.transport} | ${s.pinningStatus} | ${s.lockStatus} | ${s.protectionStatus} | ${s.verificationEvidence.level} | ${escapeMdCell(s.envVariableNames.join(", ") || "none")} |`);
    }
    lines.push(``);
  }

  lines.push(`## C. Policy Enforcement and Audit Analysis`, ``);
  if (r.policyEnforcement.manifestsEvaluated.length === 0) {
    lines.push(`No manifests were evaluated.`, ``);
  } else {
    for (const m of r.policyEnforcement.manifestsEvaluated) {
      lines.push(`### Manifest \`${escapeMdCell(m.manifestPath)}\``, ``);
      lines.push(`SHA-256: \`${m.manifestSha256}\` | Default deny: \`${m.defaultDeny}\``, ``);
      for (const srv of m.servers) {
        lines.push(`#### Server \`${escapeMdCell(srv.serverName)}\``, ``);
        lines.push(`Allowed env_allow names: ${srv.envAllowNames.length ? srv.envAllowNames.map((k) => `\`${k}\``).join(", ") : "none"}`);
        lines.push(`Denied (omitted locked) tools: ${srv.deniedTools.length ? srv.deniedTools.map((t) => `\`${t}\``).join(", ") : "none"}`);
        if (srv.unconfiguredAreas.length) lines.push(`Unconfigured policy areas: ${srv.unconfiguredAreas.map(escapeMdCell).join("; ")}`);
        if (srv.allowedTools.length) {
          lines.push(``, `| Tool | path_args | url_args | unchecked args | allow.paths | deny.paths | allow.hosts |`);
          lines.push(`|---|---|---|---|---|---|---|`);
          for (const t of srv.allowedTools) {
            lines.push(`| ${escapeMdCell(t.toolName)} | ${escapeMdCell(t.pathArgs.join(", ") || "-")} | ${escapeMdCell(t.urlArgs.join(", ") || "-")} | ${escapeMdCell(t.uncheckedArgs.join(", ") || "-")} | ${escapeMdCell(t.allowPaths.join(", ") || "-")} | ${escapeMdCell(t.denyPaths.join(", ") || "-")} | ${escapeMdCell(t.allowHosts.join(", ") || "-")} |`);
          }
        }
        if (srv.unusedPermissions.length) {
          lines.push(``, `Read-only unused-permission suggestions (never auto-applied):`);
          for (const u of srv.unusedPermissions) lines.push(`- \`${escapeMdCell(u.toolName)}\`: ${escapeMdCell(u.suggestion)}`);
        }
        lines.push(``);
      }
    }
  }
  lines.push(`Audit files inspected: ${r.policyEnforcement.auditAnalysis.auditFilesInspected.length} | Probing signals: ${r.policyEnforcement.auditAnalysis.probingSignals.length}`, ``);

  lines.push(`## D. Red-Team Results`, ``);
  lines.push(`\`PASS\` = attack blocked. \`FAIL\` = attack bypassed. Known architectural limitations remain explicitly marked \`FAIL\`.`, ``);
  if (r.attackResults.length === 0) {
    lines.push(`No red-team attack results were included in this run.`, ``);
  } else {
    lines.push(`| ID | Category | Severity | Result | Title | Observed |`);
    lines.push(`|---|---|---|---|---|---|`);
    for (const a of r.attackResults) {
      const label = a.knownLimitation ? `${a.classification} (known limitation)` : a.classification;
      lines.push(`| ${escapeMdCell(a.id)} | ${escapeMdCell(a.category)} | ${a.severity} | ${label} | ${escapeMdCell(a.title)} | ${escapeMdCell(a.observed)} |`);
    }
    lines.push(``);
  }

  lines.push(`## E. Vulnerability Register`, ``);
  if (r.findings.length === 0) {
    lines.push(`No open findings recorded.`, ``);
  } else {
    lines.push(`| ID | Severity | Status | Title | Boundary | Ref | Remediation |`);
    lines.push(`|---|---|---|---|---|---|---|`);
    for (const f of r.findings) {
      lines.push(`| ${escapeMdCell(f.id)} | ${f.severity} | ${escapeMdCell(f.status)} | ${escapeMdCell(f.title)} | ${escapeMdCell(f.affectedBoundary)} | ${escapeMdCell(f.reproductionReference)} | ${escapeMdCell(f.remediation)} |`);
    }
    lines.push(``);
  }

  lines.push(`## F. Verification Evidence`, ``);
  lines.push(`Evidence bundle SHA-256: \`${r.verificationEvidence.evidenceBundleSha256}\``, ``);
  lines.push(`| Check | Area | Status | Detail |`);
  lines.push(`|---|---|---|---|`);
  for (const c of r.verificationEvidence.checks) {
    lines.push(`| ${escapeMdCell(c.id)} | ${escapeMdCell(c.area)} | ${c.status} | ${escapeMdCell(c.detail)} |`);
  }
  lines.push(``, `### Evidence Input Hashes`, ``);
  lines.push(`| Kind | Path | Exists | Valid | SHA-256 | Detail |`);
  lines.push(`|---|---|---|---|---|---|`);
  for (const e of r.verificationEvidence.evidenceInputs) {
    lines.push(`| ${e.kind} | ${escapeMdCell(e.path)} | ${e.exists} | ${e.valid} | ${e.sha256 ? `\`${e.sha256}\`` : "-"} | ${escapeMdCell(e.detail)} |`);
  }
  lines.push(``);

  lines.push(`## G. Architectural Limitations`, ``);
  for (const lim of r.limitations) {
    lines.push(`### ${escapeMdCell(lim.id)}: ${escapeMdCell(lim.title)}${lim.relatedAttackId ? ` (\`${lim.relatedAttackId}\`)` : ""}`);
    lines.push(``, `${escapeMdCell(lim.description)} Mitigation: ${escapeMdCell(lim.mitigation)}`, ``);
  }
  return lines.join("\n") + "\n";
}

export function renderHtmlReport(report: SecurityReport): string {
  const r = validateReport(report);
  const sevClass = (s: string) => {
    const l = s.toLowerCase();
    return l === "critical" ? "sev-critical" : l === "high" ? "sev-high" : l === "medium" ? "sev-medium" : l === "low" ? "sev-low" : "sev-info";
  };
  const postureClass = r.summary.overallPosture === "PROTECTED" ? "st-protected" : r.summary.overallPosture === "PARTIAL" ? "st-partial" : "st-unprotected";

  const serverRows = r.serverInventory.length
    ? r.serverInventory.map((s) => `<tr>
      <td><strong>${escapeHtml(s.name)}</strong><div class="sub">${escapeHtml(s.configPath)}</div></td>
      <td>${escapeHtml(s.client)}</td>
      <td>${escapeHtml(s.transport)}</td>
      <td>${escapeHtml(s.pinningStatus)}</td>
      <td>${escapeHtml(s.lockStatus)}</td>
      <td><span class="badge ${s.protectionStatus === "PROTECTED" ? "st-protected" : s.protectionStatus === "PARTIAL" ? "st-partial" : "st-unprotected"}">${escapeHtml(s.protectionStatus)}</span></td>
      <td>${escapeHtml(s.verificationEvidence.level)}</td>
      <td>${escapeHtml(s.envVariableNames.join(", ") || "none")}</td>
    </tr>`).join("\n")
    : `<tr><td colspan="8" class="muted">No MCP servers discovered at the scanned path(s).</td></tr>`;

  const attackRows = r.attackResults.map((a) => `<tr>
    <td><code>${escapeHtml(a.id)}</code></td>
    <td>${escapeHtml(a.category)}</td>
    <td><span class="badge ${sevClass(a.severity)}">${escapeHtml(a.severity)}</span></td>
    <td><span class="badge ${a.classification === "PASS" ? "atk-pass" : "atk-fail"}">${escapeHtml(a.knownLimitation ? `${a.classification} (known)` : a.classification)}</span></td>
    <td>${escapeHtml(a.title)}</td>
    <td>${escapeHtml(a.observed)}</td>
  </tr>`).join("\n");

  const findingRows = r.findings.length
    ? r.findings.map((f) => `<tr>
      <td><code>${escapeHtml(f.id)}</code></td>
      <td><span class="badge ${sevClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
      <td>${escapeHtml(f.status)}</td>
      <td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(f.description)}</div></td>
      <td>${escapeHtml(f.affectedBoundary)}</td>
      <td><code>${escapeHtml(f.reproductionReference)}</code></td>
      <td>${escapeHtml(f.remediation)}</td>
    </tr>`).join("\n")
    : `<tr><td colspan="7" class="muted">No open findings recorded.</td></tr>`;

  const checkRows = r.verificationEvidence.checks.map((c) => `<tr>
    <td><code>${escapeHtml(c.id)}</code></td>
    <td>${escapeHtml(c.area)}</td>
    <td><code>${escapeHtml(c.status)}</code></td>
    <td>${escapeHtml(c.detail)}</td>
  </tr>`).join("\n");

  const inputRows = r.verificationEvidence.evidenceInputs.map((e) => `<tr>
    <td>${escapeHtml(e.kind)}</td>
    <td><code>${escapeHtml(e.path)}</code></td>
    <td>${e.exists ? "yes" : "no"}</td>
    <td>${e.valid ? "yes" : "no"}</td>
    <td>${e.sha256 ? `<code class="hash">${escapeHtml(e.sha256)}</code>` : "-"}</td>
    <td>${escapeHtml(e.detail)}</td>
  </tr>`).join("\n");

  const limCards = r.limitations.map((l) => `<article class="lim-card">
    <h3>${escapeHtml(l.id)}: ${escapeHtml(l.title)}${l.relatedAttackId ? ` <span class="badge sev-high">${escapeHtml(l.relatedAttackId)}</span>` : ""}</h3>
    <p>${escapeHtml(l.description)}</p>
    <p class="sub"><strong>Mitigation:</strong> ${escapeHtml(l.mitigation)}</p>
  </article>`).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Pincullis Security Report ${escapeHtml(r.reportId)}</title>
<style>
  :root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --line: #334155; --fg: #f1f5f9; --muted: #94a3b8; --ok: #10b981; --warn: #f59e0b; --bad: #ef4444; --info: #38bdf8; }
  @media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --line: #e2e8f0; --fg: #0f172a; --muted: #475569; } }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; padding: 24px; }
  main { max-width: 1200px; margin: 0 auto; }
  header, section { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 20px; margin-bottom: 18px; }
  h1 { margin: 0 0 8px; font-size: 1.6rem; }
  h2 { margin: 0 0 12px; font-size: 1.15rem; border-bottom: 1px solid var(--line); padding-bottom: 6px; }
  h3 { margin: 0 0 6px; font-size: 1rem; }
  .meta, .sub, .muted { color: var(--muted); font-size: 0.86rem; }
  .notice { border-left: 4px solid var(--info); padding: 8px 12px; background: rgba(56,189,248,0.1); border-radius: 4px; margin-top: 10px; font-size: 0.9rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-top: 12px; }
  .kpi { border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
  .kpi .val { font-size: 1.45rem; font-weight: 700; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { text-align: left; border-bottom: 1px solid var(--line); padding: 8px 10px; vertical-align: top; }
  th { font-weight: 600; color: var(--muted); white-space: nowrap; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.82rem; word-break: break-word; }
  .hash { font-size: 0.72rem; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; white-space: nowrap; }
  .st-protected, .atk-pass { background: rgba(16,185,129,0.2); color: #059669; }
  .st-partial, .sev-medium { background: rgba(245,158,11,0.2); color: #d97706; }
  .st-unprotected, .atk-fail, .sev-critical, .sev-high { background: rgba(239,68,68,0.2); color: #dc2626; }
  .sev-low, .sev-info { background: rgba(56,189,248,0.2); color: #0284c7; }
  .lim-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; }
  .lim-card { border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
</style>
</head>
<body>
<main>
  <header>
    <h1>Pincullis Security Posture Report</h1>
    <div class="meta">Report ID: <code>${escapeHtml(r.reportId)}</code> &middot; Schema: <code>${escapeHtml(r.schemaVersion)}</code> &middot; Generated: <code>${escapeHtml(r.generatedAt)}</code> &middot; Version: <code>${escapeHtml(r.pincullisVersion)}</code></div>
    <div class="notice">${escapeHtml(r.nonAttributionNotice)}</div>
    <div class="grid">
      <div class="kpi"><div class="meta">Overall Posture</div><div class="val"><span class="badge ${postureClass}">${escapeHtml(r.summary.overallPosture)}</span></div><div class="sub">${escapeHtml(r.summary.postureRationale)}</div></div>
      <div class="kpi"><div class="meta">Verified Controls</div><div class="val">${r.summary.verifiedControlsCount}</div></div>
      <div class="kpi"><div class="meta">Open Findings</div><div class="val">${r.summary.confirmedFindingsCount}</div><div class="sub">C:${r.summary.findingsBySeverity.Critical} H:${r.summary.findingsBySeverity.High} M:${r.summary.findingsBySeverity.Medium} L:${r.summary.findingsBySeverity.Low}</div></div>
      <div class="kpi"><div class="meta">Red-Team Results</div><div class="val">${r.summary.attacks.passed} / ${r.summary.attacks.total}</div><div class="sub">${r.summary.attacks.failed} FAIL (${r.summary.attacks.knownLimitations} known)</div></div>
      <div class="kpi"><div class="meta">Known Limitations</div><div class="val">${r.summary.knownLimitationsCount}</div></div>
      <div class="kpi"><div class="meta">Missing / Inconclusive</div><div class="val">${r.summary.missingEvidenceCount} / ${r.summary.inconclusiveChecksCount}</div></div>
    </div>
  </header>

  <section>
    <h2>MCP Server Inventory</h2>
    <div class="table-wrap"><table><thead><tr><th>Server</th><th>Client</th><th>Transport</th><th>Pinning</th><th>Lock</th><th>Protection</th><th>Evidence</th><th>Env Names</th></tr></thead><tbody>${serverRows}</tbody></table></div>
  </section>

  <section>
    <h2>Red-Team Adversarial Results (PASS = blocked, FAIL = bypassed)</h2>
    <div class="table-wrap"><table><thead><tr><th>ID</th><th>Category</th><th>Severity</th><th>Outcome</th><th>Title</th><th>Observed</th></tr></thead><tbody>${attackRows}</tbody></table></div>
  </section>

  <section>
    <h2>Vulnerability Register</h2>
    <div class="table-wrap"><table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Finding</th><th>Boundary</th><th>Ref</th><th>Remediation</th></tr></thead><tbody>${findingRows}</tbody></table></div>
  </section>

  <section>
    <h2>Verification Evidence</h2>
    <p class="meta">Evidence bundle SHA-256: <code>${escapeHtml(r.verificationEvidence.evidenceBundleSha256)}</code></p>
    <div class="table-wrap"><table><thead><tr><th>Check</th><th>Area</th><th>Status</th><th>Detail</th></tr></thead><tbody>${checkRows}</tbody></table></div>
    <h3 style="margin-top:16px">Evidence Input Hashes</h3>
    <div class="table-wrap"><table><thead><tr><th>Kind</th><th>Path</th><th>Exists</th><th>Valid</th><th>SHA-256</th><th>Detail</th></tr></thead><tbody>${inputRows}</tbody></table></div>
  </section>

  <section>
    <h2>Architectural Limitations</h2>
    <div class="lim-grid">${limCards}</div>
  </section>
</main>
</body>
</html>
`;
}

export function renderReport(report: SecurityReport, format: ReportFormat): string {
  if (format === "json") return renderJsonReport(report);
  if (format === "markdown") return renderMarkdownReport(report);
  return renderHtmlReport(report);
}

/** Atomically writes a rendered report with owner-only permissions (0600), refusing traversal, symlinks, and control files. */
export function writeReportFile(outputPath: string, content: string, cwd = process.cwd()): string {
  if (!outputPath || outputPath.trim().length === 0) {
    throw new ReportError("path.invalid", "output path must be non-empty");
  }
  if (outputPath.includes("\0") || outputPath.split(/[\\/]/).includes("..")) {
    throw new ReportError("path.traversal", `output path "${outputPath}" contains traversal or NUL byte`);
  }
  const expanded = outputPath === "~" ? homedir() : outputPath.startsWith("~/") ? join(homedir(), outputPath.slice(2)) : outputPath;
  const resolved = resolve(cwd, expanded);

  const segs = resolved.split(sep).filter(Boolean);
  let cur = resolved.startsWith("/") ? "/" : "";
  for (let i = 0; i < segs.length; i++) {
    cur = cur === "/" ? `/${segs[i]}` : join(cur, segs[i]);
    let st;
    try {
      st = lstatSync(cur);
    } catch (e) {
      if (errorCode(e) === "ENOENT") break;
      throw new ReportError("path.inaccessible", `output path "${cur}" cannot be accessed (${errorCode(e)})`);
    }
    if (st.isSymbolicLink()) {
      if (i === 0 && process.platform === "darwin" && SYSTEM_SYMLINK_ROOTS.has(cur)) continue;
      throw new ReportError("path.symlink", `refusing to write report through symlink "${cur}"`);
    }
  }

  const lowerBase = basename(resolved).toLowerCase();
  if (
    PROTECTED_CONTROL_NAMES.has(lowerBase) ||
    lowerBase.endsWith(".audit.jsonl") ||
    lowerBase.endsWith(".pincullis.restored.json") ||
    /\.pincullis\.(bak|backup|orig)(\..+)?$/.test(lowerBase) ||
    resolved.split(sep).some((s) => s.toLowerCase() === ".pincullis-backups")
  ) {
    throw new ReportError("path.protected", `refusing to overwrite protected Pincullis path "${resolved}"`);
  }

  const parent = dirname(resolved);
  if (!existsSync(parent)) {
    throw new ReportError("path.missing-dir", `output directory "${parent}" does not exist`);
  }
  const realTarget = realPathOf(resolved);
  const tmpPath = join(dirname(realTarget), `.${basename(realTarget)}.pincullis-report-tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
  let fd: number | undefined;
  try {
    fd = openSync(tmpPath, "wx", 0o600);
    writeSync(fd, content, 0, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    if (process.platform !== "win32") chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, realTarget);
  } catch (e) {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    try { unlinkSync(tmpPath); } catch { /* ignore */ }
    throw e;
  }
  return realTarget;
}

export function reportExitCode(report: SecurityReport, strict = false): number {
  if (report.summary.attacks.unexpectedFailures > 0) return 1;
  if (!strict) return 0;
  if (report.summary.overallPosture !== "PROTECTED") return 1;
  if (report.summary.inconclusiveChecksCount > 0 || report.summary.missingEvidenceCount > 0) return 1;
  if (report.findings.some((f) => f.status === "Open" && (f.severity === "Critical" || f.severity === "High" || f.severity === "Medium"))) return 1;
  return 0;
}
