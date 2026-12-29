import { basename, resolve } from "node:path";
import { z } from "zod";
import type { Block } from "../policy.js";

export const sqlSemanticSchema = z.strictObject({
  arg: z.string().min(1).default("sql"),
  mode: z.enum(["read-only", "read-write"]).default("read-only"),
  allow_tables: z.array(z.string().min(1)).default([]),
  deny_tables: z.array(z.string().min(1)).default([]),
  allow_multi_statement: z.boolean().default(false),
  allow_ddl: z.boolean().default(false),
  allow_transactions: z.boolean().default(false),
});

export const terminalSemanticSchema = z.strictObject({
  command_arg: z.string().min(1).default("command"),
  args_arg: z.string().min(1).optional(),
  cwd_arg: z.string().min(1).optional(),
  allow_executables: z.array(z.string().min(1)).default([]),
  deny_executables: z.array(z.string().min(1)).default([]),
  allowed_cwd: z.array(z.string().min(1)).default([]),
  block_shell_wrappers: z.boolean().default(true),
  block_chaining: z.boolean().default(true),
  block_redirection: z.boolean().default(true),
});

export const gitSemanticSchema = z.strictObject({
  repo_arg: z.string().min(1).optional(),
  branch_arg: z.string().min(1).optional(),
  allow_repos: z.array(z.string().min(1)).default([]),
  deny_repos: z.array(z.string().min(1)).default([]),
  allow_branches: z.array(z.string().min(1)).default([]),
  deny_branches: z.array(z.string().min(1)).default([]),
  allow_push: z.boolean().default(false),
  block_force: z.boolean().default(true),
  block_destructive: z.boolean().default(true),
});

export const httpSemanticSchema = z.strictObject({
  url_arg: z.string().min(1).default("url"),
  method_arg: z.string().min(1).optional(),
  allow_methods: z.array(z.string().min(1)).default([]),
  deny_methods: z.array(z.string().min(1)).default([]),
  block_private_ips: z.boolean().default(true),
  block_redirects: z.boolean().default(false),
});

export const semanticPolicySchema = z.strictObject({
  sql: sqlSemanticSchema.optional(),
  terminal: terminalSemanticSchema.optional(),
  git: gitSemanticSchema.optional(),
  http: httpSemanticSchema.optional(),
});

export type SemanticPolicy = z.infer<typeof semanticPolicySchema>;
export type SqlStatementClass = "read" | "write" | "ddl" | "destructive" | "transaction" | "unknown";

interface SqlToken {
  type: "word" | "string" | "ident" | "symbol";
  value: string;
}

/** Lexical SQL tokenizer (handles comments, MySQL conditional comments, quotes, semicolons). */
function tokenizeSql(input: string): { ok: true; tokens: SqlToken[] } | { ok: false; reason: string } {
  const tokens: SqlToken[] = [];
  let i = 0;
  const n = input.length;

  while (i < n) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    // Line comment -- or #
    if ((ch === "-" && input[i + 1] === "-") || ch === "#") {
      while (i < n && input[i] !== "\n") i++;
      continue;
    }
    // Block comment /* ... */ (fail closed on MySQL executable comments /*! ... */)
    if (ch === "/" && input[i + 1] === "*") {
      if (input[i + 2] === "!") {
        return { ok: false, reason: "MySQL conditional executable comments (/*!...*/) are blocked" };
      }
      const end = input.indexOf("*/", i + 2);
      if (end < 0) return { ok: false, reason: "unterminated SQL block comment" };
      i = end + 2;
      continue;
    }
    // Single-quoted string literal
    if (ch === "'") {
      let j = i + 1;
      while (j < n) {
        if (input[j] === "\\" && j + 1 < n) {
          j += 2;
          continue;
        }
        if (input[j] === "'") {
          if (input[j + 1] === "'") {
            j += 2;
            continue;
          }
          break;
        }
        j++;
      }
      if (j >= n) return { ok: false, reason: "unterminated SQL string literal" };
      tokens.push({ type: "string", value: input.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    // Double-quoted or backtick identifier
    if (ch === '"' || ch === "`") {
      const q = ch;
      let j = i + 1;
      while (j < n && input[j] !== q) j++;
      if (j >= n) return { ok: false, reason: "unterminated SQL quoted identifier" };
      tokens.push({ type: "ident", value: input.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    if (ch === ";" || ch === "(" || ch === ")" || ch === "," || ch === ".") {
      tokens.push({ type: "symbol", value: ch });
      i++;
      continue;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(input[j])) j++;
      tokens.push({ type: "word", value: input.slice(i, j) });
      i = j;
      continue;
    }
    i++;
  }
  return { ok: true, tokens };
}

function splitStatements(tokens: SqlToken[]): SqlToken[][] {
  const stmts: SqlToken[][] = [];
  let cur: SqlToken[] = [];
  for (const t of tokens) {
    if (t.type === "symbol" && t.value === ";") {
      if (cur.length > 0) stmts.push(cur);
      cur = [];
    } else {
      cur.push(t);
    }
  }
  if (cur.length > 0) stmts.push(cur);
  return stmts;
}

const READ_KW = new Set(["SELECT", "SHOW", "DESCRIBE", "DESC", "VALUES"]);
const WRITE_KW = new Set(["INSERT", "UPDATE", "REPLACE", "MERGE", "UPSERT", "COPY", "LOAD", "CALL", "DO", "EXEC", "EXECUTE"]);
const DDL_KW = new Set(["CREATE", "ALTER", "RENAME", "COMMENT"]);
const DESTRUCTIVE_KW = new Set(["DROP", "TRUNCATE", "DELETE", "GRANT", "REVOKE", "ATTACH", "DETACH", "VACUUM"]);
const TX_KW = new Set(["BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "SET", "PRAGMA"]);

function classifySingleStatement(tokens: SqlToken[]): SqlStatementClass {
  if (tokens.length === 0) return "unknown";
  let idx = 0;
  // Strip EXPLAIN [ANALYZE]
  while (idx < tokens.length && tokens[idx].type === "word") {
    const w = tokens[idx].value.toUpperCase();
    if (w === "EXPLAIN" || w === "ANALYZE" || w === "VERBOSE") {
      idx++;
      continue;
    }
    break;
  }
  if (idx >= tokens.length) return "unknown";
  const first = tokens[idx].type === "word" ? tokens[idx].value.toUpperCase() : "";

  // Handle CTEs: WITH [RECURSIVE] ... <main statement>
  if (first === "WITH") {
    let worst: SqlStatementClass = "read";
    let depth = 0;
    for (let k = idx + 1; k < tokens.length; k++) {
      const t = tokens[k];
      if (t.type === "symbol" && t.value === "(") depth++;
      else if (t.type === "symbol" && t.value === ")") depth = Math.max(0, depth - 1);
      else if (t.type === "word") {
        const w = t.value.toUpperCase();
        if (DESTRUCTIVE_KW.has(w)) return "destructive";
        if (DDL_KW.has(w)) return "ddl";
        if (WRITE_KW.has(w)) worst = "write";
        else if (depth === 0 && (w === "SELECT" || w === "VALUES")) {
          // check if writable CTE already detected
          return worst;
        }
      }
    }
    return worst;
  }

  if (DESTRUCTIVE_KW.has(first)) return "destructive";
  if (DDL_KW.has(first)) return "ddl";
  if (WRITE_KW.has(first)) return "write";
  if (TX_KW.has(first)) return "transaction";
  if (READ_KW.has(first)) {
    // Reject SELECT ... INTO OUTFILE / DUMPFILE / INTO <table>
    for (let k = idx + 1; k < tokens.length; k++) {
      if (tokens[k].type === "word" && tokens[k].value.toUpperCase() === "INTO") return "write";
    }
    return "read";
  }
  return "unknown";
}

function extractSqlTables(tokens: SqlToken[]): string[] {
  const tables = new Set<string>();
  for (let i = 0; i < tokens.length - 1; i++) {
    const t = tokens[i];
    if (t.type !== "word") continue;
    const w = t.value.toUpperCase();
    if (w === "FROM" || w === "JOIN" || w === "INTO" || w === "UPDATE" || w === "TABLE") {
      const next = tokens[i + 1];
      if (next && (next.type === "word" || next.type === "ident")) {
        let name = next.value;
        // Support schema.table
        if (tokens[i + 2]?.type === "symbol" && tokens[i + 2].value === "." && tokens[i + 3] && (tokens[i + 3].type === "word" || tokens[i + 3].type === "ident")) {
          name = `${name}.${tokens[i + 3].value}`;
        }
        const upper = name.toUpperCase();
        if (upper !== "SELECT" && upper !== "IF" && upper !== "ONLY" && upper !== "EXISTS") {
          tables.add(name.toLowerCase());
        }
      }
    }
  }
  return [...tables];
}

export interface SqlAnalysis {
  ok: boolean;
  reason?: string;
  statementCount: number;
  classes: SqlStatementClass[];
  tables: string[];
}

export function analyzeSql(sql: string): SqlAnalysis {
  const lex = tokenizeSql(sql);
  if (!lex.ok) {
    return { ok: false, reason: lex.reason, statementCount: 0, classes: ["unknown"], tables: [] };
  }
  const stmts = splitStatements(lex.tokens);
  if (stmts.length === 0) {
    return { ok: false, reason: "empty SQL query", statementCount: 0, classes: ["unknown"], tables: [] };
  }
  const classes = stmts.map(classifySingleStatement);
  const tables = [...new Set(stmts.flatMap(extractSqlTables))];
  return { ok: true, statementCount: stmts.length, classes, tables };
}

const SHELL_WRAPPERS = new Set(["sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"]);
const SHELL_EXEC_FLAGS = new Set(["-c", "-lc", "/c", "-command", "-encodedcommand", "-enc"]);
const CHAIN_RE = /(?:&&|\|\||;|\||\r|\n)/;
const SUBST_RE = /(?:`|\$\()/;
const REDIR_RE = /(?:>>|>|<|2>&1|1>&2)/;

export function analyzeTerminalCommand(
  command: string,
  extraArgs: string[] = [],
  cwd: string | undefined,
  cfg: z.infer<typeof terminalSemanticSchema>,
  baseDir: string,
): { ok: true } | { ok: false; rule: string; reason: string } {
  const combined = [command, ...extraArgs].join(" ");
  const execBase = basename(command.trim().split(/\s+/)[0] ?? "").toLowerCase();

  if (cfg.block_shell_wrappers && SHELL_WRAPPERS.has(execBase)) {
    const lowerArgs = combined.toLowerCase().split(/\s+/);
    if (lowerArgs.some((a) => SHELL_EXEC_FLAGS.has(a))) {
      return { ok: false, rule: "semantic.terminal.shell-wrapper", reason: `shell wrapper "${execBase}" is blocked` };
    }
  }
  if (cfg.block_chaining && (CHAIN_RE.test(combined) || SUBST_RE.test(combined))) {
    return { ok: false, rule: "semantic.terminal.chaining", reason: "command chaining or substitution syntax is blocked" };
  }
  if (cfg.block_redirection && REDIR_RE.test(combined)) {
    return { ok: false, rule: "semantic.terminal.redirection", reason: "stream redirection syntax is blocked" };
  }
  if (cfg.deny_executables.some((d) => basename(d).toLowerCase() === execBase)) {
    return { ok: false, rule: "semantic.terminal.deny-exec", reason: `executable "${execBase}" is denied` };
  }
  if (cfg.allow_executables.length > 0 && !cfg.allow_executables.some((a) => basename(a).toLowerCase() === execBase)) {
    return { ok: false, rule: "semantic.terminal.allow-exec", reason: `executable "${execBase}" is not in allow_executables` };
  }
  if (cwd && cfg.allowed_cwd.length > 0) {
    const resolvedCwd = resolve(baseDir, cwd);
    const ok = cfg.allowed_cwd.some((allowed) => {
      const r = resolve(baseDir, allowed);
      return resolvedCwd === r || resolvedCwd.startsWith(`${r}/`) || resolvedCwd.startsWith(`${r}\\`);
    });
    if (!ok) {
      return { ok: false, rule: "semantic.terminal.cwd", reason: `working directory "${cwd}" is outside allowed_cwd` };
    }
  }
  return { ok: true };
}

function isPrivateOrMetadataIp(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h === "::1" || h === "0.0.0.0") return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) return true;
  const m172 = /^172\.(\d+)\./.exec(h);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (/^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h)) return true;
  if (h === "metadata.google.internal") return true;
  return false;
}

export function evaluateSemanticPolicy(
  semantic: SemanticPolicy,
  toolName: string,
  args: Record<string, unknown>,
  rulePrefix: string,
  baseDir: string,
): Block | undefined {
  // 1. SQL semantic enforcement
  if (semantic.sql && typeof args[semantic.sql.arg] === "string") {
    const cfg = semantic.sql;
    const analysis = analyzeSql(String(args[cfg.arg]));
    if (!analysis.ok) {
      return { rule: `${rulePrefix}.semantic.sql.parse`, what: analysis.reason ?? "unparseable SQL", fix: "send valid, supported SQL" };
    }
    if (!cfg.allow_multi_statement && analysis.statementCount > 1) {
      return { rule: `${rulePrefix}.semantic.sql.multi-statement`, what: `stacked SQL (${analysis.statementCount} statements) is blocked`, fix: "send a single SQL statement" };
    }
    for (const cls of analysis.classes) {
      if (cls === "unknown") {
        return { rule: `${rulePrefix}.semantic.sql.unknown`, what: "unrecognized SQL statement class (fail-closed)", fix: "use an explicitly permitted SQL statement" };
      }
      if (cls === "destructive" && cfg.mode === "read-only") {
        return { rule: `${rulePrefix}.semantic.sql.destructive`, what: `destructive SQL blocked in read-only mode`, fix: "none; destructive operations are denied" };
      }
      if (cls === "write" && cfg.mode === "read-only") {
        return { rule: `${rulePrefix}.semantic.sql.write`, what: `write SQL blocked in read-only mode`, fix: "switch semantic.sql.mode to read-write if intended" };
      }
      if (cls === "ddl" && !cfg.allow_ddl) {
        return { rule: `${rulePrefix}.semantic.sql.ddl`, what: "DDL statement (CREATE/ALTER/RENAME) is blocked", fix: "set semantic.sql.allow_ddl: true if intended" };
      }
      if (cls === "transaction" && !cfg.allow_transactions) {
        return { rule: `${rulePrefix}.semantic.sql.transaction`, what: "transaction/session statement is blocked", fix: "set semantic.sql.allow_transactions: true if intended" };
      }
    }
    const denySet = new Set(cfg.deny_tables.map((t) => t.toLowerCase()));
    const allowSet = new Set(cfg.allow_tables.map((t) => t.toLowerCase()));
    for (const table of analysis.tables) {
      const bare = table.includes(".") ? table.split(".").pop()! : table;
      if (denySet.has(table) || denySet.has(bare)) {
        return { rule: `${rulePrefix}.semantic.sql.deny-table`, what: `access to table "${table}" is denied`, fix: `remove "${table}" from deny_tables` };
      }
      if (allowSet.size > 0 && !allowSet.has(table) && !allowSet.has(bare)) {
        return { rule: `${rulePrefix}.semantic.sql.allow-table`, what: `table "${table}" is not in allow_tables`, fix: `add "${table}" to allow_tables` };
      }
    }
  }

  // 2. Terminal semantic enforcement
  if (semantic.terminal && typeof args[semantic.terminal.command_arg] === "string") {
    const cfg = semantic.terminal;
    const rawArgs = cfg.args_arg && Array.isArray(args[cfg.args_arg]) ? (args[cfg.args_arg] as unknown[]).map(String) : [];
    const cwd = cfg.cwd_arg && typeof args[cfg.cwd_arg] === "string" ? String(args[cfg.cwd_arg]) : undefined;
    const check = analyzeTerminalCommand(String(args[cfg.command_arg]), rawArgs, cwd, cfg, baseDir);
    if (!check.ok) {
      return { rule: `${rulePrefix}.${check.rule}`, what: check.reason, fix: "use an allowed executable without chaining or redirection" };
    }
  }

  // 3. Git / GitHub semantic enforcement
  if (semantic.git) {
    const cfg = semantic.git;
    const lowerTool = toolName.toLowerCase();
    if (cfg.block_destructive && /(delete_repo|delete_repository|delete_branch|force_push|reset_hard)/.test(lowerTool)) {
      return { rule: `${rulePrefix}.semantic.git.destructive`, what: `destructive Git/GitHub tool "${toolName}" is blocked`, fix: "none; destructive operations are disabled by policy" };
    }
    if (!cfg.allow_push && /\bpush\b|_push$|push_/.test(lowerTool)) {
      return { rule: `${rulePrefix}.semantic.git.push`, what: `push operation "${toolName}" is blocked`, fix: "set semantic.git.allow_push: true if intended" };
    }
    if (cfg.block_force && (args.force === true || String(args.flags ?? "").includes("--force") || String(args.args ?? "").includes("--force"))) {
      return { rule: `${rulePrefix}.semantic.git.force`, what: "force flag is blocked by policy", fix: "remove --force / force: true" };
    }
    if (cfg.repo_arg && typeof args[cfg.repo_arg] === "string") {
      const repo = String(args[cfg.repo_arg]).toLowerCase();
      if (cfg.deny_repos.some((r) => r.toLowerCase() === repo)) {
        return { rule: `${rulePrefix}.semantic.git.deny-repo`, what: `repository "${repo}" is denied`, fix: "remove repo from deny_repos" };
      }
      if (cfg.allow_repos.length > 0 && !cfg.allow_repos.some((r) => r.toLowerCase() === repo)) {
        return { rule: `${rulePrefix}.semantic.git.allow-repo`, what: `repository "${repo}" is not in allow_repos`, fix: `add "${repo}" to allow_repos` };
      }
    }
    if (cfg.branch_arg && typeof args[cfg.branch_arg] === "string") {
      const branch = String(args[cfg.branch_arg]).toLowerCase();
      if (cfg.deny_branches.some((b) => b.toLowerCase() === branch)) {
        return { rule: `${rulePrefix}.semantic.git.deny-branch`, what: `branch "${branch}" is protected`, fix: "target a non-protected branch" };
      }
      if (cfg.allow_branches.length > 0 && !cfg.allow_branches.some((b) => b.toLowerCase() === branch)) {
        return { rule: `${rulePrefix}.semantic.git.allow-branch`, what: `branch "${branch}" is not in allow_branches`, fix: `add "${branch}" to allow_branches` };
      }
    }
  }

  // 4. Browser / API HTTP semantic enforcement (SSRF + method rules + redirect flag)
  if (semantic.http) {
    const cfg = semantic.http;
    const rawUrl = typeof args[cfg.url_arg] === "string" ? String(args[cfg.url_arg]) : undefined;
    if (rawUrl && cfg.block_private_ips) {
      try {
        const u = new URL(rawUrl);
        if (isPrivateOrMetadataIp(u.hostname)) {
          return { rule: `${rulePrefix}.semantic.http.ssrf`, what: `access to private/loopback/metadata host "${u.hostname}" is blocked`, fix: "use an external permitted hostname" };
        }
      } catch {
        return { rule: `${rulePrefix}.semantic.http.invalid-url`, what: `invalid URL "${rawUrl}"`, fix: "send a valid URL" };
      }
    }
    if (cfg.method_arg && typeof args[cfg.method_arg] === "string") {
      const method = String(args[cfg.method_arg]).toUpperCase();
      if (cfg.deny_methods.some((m) => m.toUpperCase() === method)) {
        return { rule: `${rulePrefix}.semantic.http.deny-method`, what: `HTTP method "${method}" is denied`, fix: "use an allowed HTTP method" };
      }
      if (cfg.allow_methods.length > 0 && !cfg.allow_methods.some((m) => m.toUpperCase() === method)) {
        return { rule: `${rulePrefix}.semantic.http.allow-method`, what: `HTTP method "${method}" is not in allow_methods`, fix: `add "${method}" to allow_methods` };
      }
    }
    if (cfg.block_redirects && args.follow_redirects === true) {
      return { rule: `${rulePrefix}.semantic.http.redirect`, what: "following HTTP redirects is blocked by policy", fix: "set follow_redirects: false" };
    }
  }

  return undefined;
}
