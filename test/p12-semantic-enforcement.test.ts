import { describe, expect, it } from "vitest";
import { decide } from "../src/policy.js";
import { analyzeSql } from "../src/p12/semantic.js";
import type { ToolPolicy } from "../src/manifest.js";

const baseTool = (semantic: ToolPolicy["semantic"], args: string[] = []): ToolPolicy => ({
  path_args: [],
  url_args: [],
  args,
  semantic,
  allow: { paths: [], hosts: [] },
  deny: { paths: [], hosts: [] },
});

describe("Milestone D: Semantic Security Enforcement", () => {
  it("tokenizes SQL and blocks stacked queries, comments bypass, writable CTEs, DDL, destructive ops, and denied tables", () => {
    expect(analyzeSql("SELECT id FROM users").classes).toEqual(["read"]);
    expect(analyzeSql("SELECT id FROM users; DROP TABLE users").statementCount).toBe(2);
    expect(analyzeSql("WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x").classes).toEqual(["destructive"]);
    expect(analyzeSql("SELECT /* comment */ 1 /*!50000 DROP TABLE x */").ok).toBe(false);
    expect(analyzeSql("SELECT 'unterminated").ok).toBe(false);

    const pol = baseTool(
      { sql: { arg: "sql", mode: "read-only", allow_tables: ["public.orders", "products"], deny_tables: ["users"], allow_multi_statement: false, allow_ddl: false, allow_transactions: false } },
      ["sql"],
    );

    expect("args" in decide(pol, "s.t.query", { sql: "SELECT id FROM public.orders" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "SELECT * FROM users" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "SELECT * FROM secrets" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "SELECT 1; SELECT 2" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "/* ok */ UPDATE products SET price = 0" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "WITH d AS (DELETE FROM products) SELECT * FROM d" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "CREATE TABLE evil (a int)" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.query", { sql: "BEGIN" }, process.cwd())).toBe(true);
  });

  it("blocks terminal shell wrappers, chaining, substitution, redirection, and unauthorized executables", () => {
    const pol = baseTool(
      { terminal: { command_arg: "cmd", args_arg: "args", cwd_arg: "cwd", allow_executables: ["ls", "echo"], deny_executables: ["rm"], allowed_cwd: ["/workspace"], block_shell_wrappers: true, block_chaining: true, block_redirection: true } },
      ["cmd", "args", "cwd"],
    );
    expect("args" in decide(pol, "s.t.exec", { cmd: "ls", args: ["-la"], cwd: "/workspace/sub" }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "sh", args: ["-c", "id"] }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "echo", args: ["ok && rm -rf /"] }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "echo", args: ["hi > /etc/hosts"] }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "rm", args: ["foo"] }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "curl", args: ["https://evil.invalid"] }, "/")).toBe(true);
    expect("block" in decide(pol, "s.t.exec", { cmd: "ls", args: [], cwd: "/etc" }, "/")).toBe(true);
  });

  it("enforces Git/GitHub repo, protected branch, push, force, and destructive rules", () => {
    const pol = baseTool(
      { git: { repo_arg: "repo", branch_arg: "branch", allow_repos: ["org/app"], deny_repos: ["org/secrets"], allow_branches: [], deny_branches: ["main"], allow_push: false, block_force: true, block_destructive: true } },
      ["repo", "branch", "force"],
    );
    expect("args" in decide(pol, "s.t.git_diff", { repo: "org/app", branch: "feature" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.git_push", { repo: "org/app", branch: "feature" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.delete_repository", { repo: "org/app" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.git_commit", { repo: "org/app", branch: "main" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.git_commit", { repo: "org/secrets", branch: "dev" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.git_commit", { repo: "org/app", branch: "dev", force: true }, process.cwd())).toBe(true);
  });

  it("enforces HTTP SSRF protection, method allowlists, and redirect blocking", () => {
    const pol = baseTool(
      { http: { url_arg: "url", method_arg: "method", allow_methods: ["GET"], deny_methods: ["DELETE"], block_private_ips: true, block_redirects: true } },
      ["url", "method", "follow_redirects"],
    );
    expect("args" in decide(pol, "s.t.fetch", { url: "https://api.example.com/v1", method: "GET" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.fetch", { url: "http://169.254.169.254/latest/meta-data", method: "GET" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.fetch", { url: "http://127.0.0.1:8080/admin", method: "GET" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.fetch", { url: "https://api.example.com/v1", method: "DELETE" }, process.cwd())).toBe(true);
    expect("block" in decide(pol, "s.t.fetch", { url: "https://api.example.com/v1", method: "GET", follow_redirects: true }, process.cwd())).toBe(true);
  });
});
