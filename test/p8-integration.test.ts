import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { afterEach, describe, expect, it } from "vitest";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";
import { removeTempDirSync } from "../src/platform.js";
import { connectManagedStdioClient, type ManagedStdioSession } from "../src/upstream.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(HERE, "../dist/cli.js");
const RT_SERVER = resolve(HERE, "../dist/redteam-server.js");
const dirs: string[] = [];
const sessions: ManagedStdioSession[] = [];
const key = "0123456789abcdef0123456789abcdef";
const secret = "identity-secret";

function token(identity: string, timestamp: number, nonce: string): string {
  const sig = createHmac("sha256", secret).update(`${identity}.${timestamp}.${nonce}`).digest("base64url");
  return `${Buffer.from(String(timestamp)).toString("base64url")}.${Buffer.from(nonce).toString("base64url")}.${sig}`;
}

function gateway(mode: "off" | "monitor" | "enforce", nonce = "gateway-n1") {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-p8-gw-")));
  dirs.push(dir);
  mkdirSync(join(dir, "ws"));
  writeFileSync(join(dir, "ws", "ok.txt"), "ok");
  writeFileSync(join(dir, "rt-server.json"), JSON.stringify({
    tools: [
      { name: "read_file", description: "Read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
      { name: "read_secret", description: "Secret", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
      { name: "get_env", description: "Environment", inputSchema: { type: "object", properties: {} } },
    ],
  }));
  const mf = join(dir, "pincullis.yaml");
  writeFileSync(mf, stringify({
    version: 1,
    default: "deny",
    servers: {
      rt: {
        command: process.execPath,
        args: [RT_SERVER, join(dir, "rt-server.json")],
        env_allow: ["PATH", "SAFE"],
        sandbox: { mode: "off" },
        tools: {
          read_file: { path_args: ["path"], args: [], allow: { paths: ["./ws/**"] }, deny: { paths: [] } },
          read_secret: { path_args: ["path"], args: [], allow: { paths: ["./ws/**"] }, deny: { paths: [] } },
          get_env: { path_args: [], args: [], allow: { paths: [], hosts: [] }, deny: { paths: [], hosts: [] } },
        },
      },
    },
    p8: {
      mode,
      identity_env: "PINCULLIS_IDENTITY",
      token_env: "PINCULLIS_AUTH_TOKEN",
      audit_key_env: "PINCULLIS_P8_AUDIT_KEY",
      identities: [{ id: "analyst", secret_env: "PINCULLIS_ANALYST_SECRET", trust: "verified" }],
      permissions: [{ identity: "analyst", tools: ["read_*", "get_env"], allow: ["read_file", "get_env"], deny: ["read_secret"], trust_min: "verified" }],
    },
  }));
  return { dir, mf, manifest: loadManifest(mf), nonce };
}

async function connectGateway(f: ReturnType<typeof gateway>, env: Record<string, string | undefined>) {
  await createLock(f.manifest);
  const transportEnv: Record<string, string> = { PATH: process.env.PATH ?? "" };
  for (const [k, v] of Object.entries(env)) if (v !== undefined) transportEnv[k] = v;
  const session = await connectManagedStdioClient(
    {
      command: process.execPath,
      args: [CLI, "run", "-m", f.mf, "--", process.execPath, RT_SERVER, join(f.dir, "rt-server.json")],
      cwd: f.dir,
      env: transportEnv,
      stderr: "pipe",
    },
    { name: "p8-integration", version: "1" },
  );
  sessions.push(session);
  session.client.close = () => session.close();
  return session.client;
}

const goodEnv = (nonce: string) => ({
  PINCULLIS_IDENTITY: "analyst",
  PINCULLIS_AUTH_TOKEN: token("analyst", Math.floor(Date.now() / 1000), nonce),
  PINCULLIS_ANALYST_SECRET: secret,
  PINCULLIS_P8_AUDIT_KEY: key,
});
const text = (r: unknown) => ((r as { content?: { text?: string }[] }).content?.[0]?.text ?? "");

afterEach(async () => {
  while (sessions.length > 0) {
    await sessions.pop()!.close().catch(() => {});
  }
  while (dirs.length > 0) {
    removeTempDirSync(dirs.pop()!);
  }
});

describe("P8 real gateway integration", () => {
  it("allows authenticated tool invocation and tool-list followed by call", async () => {
    const f = gateway("enforce", "live-auth");
    const client = await connectGateway(f, { ...goodEnv("live-auth"), SAFE: "safe" });
    try {
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(expect.arrayContaining(["read_file", "get_env"]));
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }))).not.toContain("BLOCKED");
    } finally { await client.close(); }
    expect(existsSync(join(f.dir, "pincullis.p8.audit.jsonl.instance.lock"))).toBe(false);
  });

  it("rejects missing identity, invalid credentials, and replay", async () => {
    const missing = gateway("enforce", "live-missing");
    const missingClient = await connectGateway(missing, { PINCULLIS_P8_AUDIT_KEY: key, PINCULLIS_ANALYST_SECRET: secret, SAFE: "safe" });
    try { expect((await missingClient.listTools()).tools).toEqual([]); } finally { await missingClient.close(); }

    const invalid = gateway("enforce", "live-invalid");
    const invalidClient = await connectGateway(invalid, { ...goodEnv("live-invalid"), PINCULLIS_AUTH_TOKEN: "invalid", SAFE: "safe" });
    try { expect((await invalidClient.listTools()).tools).toEqual([]); } finally { await invalidClient.close(); }

    const replay = gateway("enforce", "live-replay");
    const replayClient = await connectGateway(replay, { ...goodEnv("live-replay"), SAFE: "safe" });
    try {
      await replayClient.listTools();
      expect(text(await replayClient.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }))).not.toContain("BLOCKED");
      expect(text(await replayClient.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }))).toContain("p8.auth.replay");
    } finally { await replayClient.close(); }
  });

  it("filters tool lists and deny overrides allow", async () => {
    const f = gateway("enforce", "live-deny");
    const client = await connectGateway(f, { ...goodEnv("live-deny"), SAFE: "safe" });
    try {
      expect((await client.listTools()).tools.map((t) => t.name)).not.toContain("read_secret");
      expect(text(await client.callTool({ name: "read_secret", arguments: { path: "ws/ok.txt" } }))).toContain("p8.authorization.deny");
    } finally { await client.close(); }
  });

  it("isolates P8 credentials from upstream environment", async () => {
    const f = gateway("enforce", "live-env");
    const client = await connectGateway(f, { ...goodEnv("live-env"), SAFE: "safe" });
    try {
      const result = JSON.parse(text(await client.callTool({ name: "get_env", arguments: {} })));
      expect(result.PINCULLIS_IDENTITY).toBeUndefined();
      expect(result.PINCULLIS_AUTH_TOKEN).toBeUndefined();
      expect(result.PINCULLIS_P8_AUDIT_KEY).toBeUndefined();
      expect(result.PINCULLIS_ANALYST_SECRET).toBeUndefined();
      expect(result.SAFE).toBe("safe");
    } finally { await client.close(); }
  });

  it("monitor mode does not replace P1-P7 enforcement", async () => {
    const f = gateway("monitor", "live-monitor");
    const client = await connectGateway(f, { PINCULLIS_P8_AUDIT_KEY: key, PINCULLIS_ANALYST_SECRET: secret, SAFE: "safe" });
    try {
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }))).not.toContain("BLOCKED");
      expect(text(await client.callTool({ name: "read_file", arguments: { path: "/etc/passwd" } }))).toContain("allow.paths");
    } finally { await client.close(); }
  });

  it("fails closed on audit initialization and append failures", async () => {
    const init = gateway("enforce", "live-init");
    writeFileSync(join(init.dir, "pincullis.p8.audit.jsonl"), "");
    rmSync(join(init.dir, "pincullis.p8.audit.jsonl"));
    mkdirSync(join(init.dir, "pincullis.p8.audit.jsonl"));
    await createLock(init.manifest);
    const initEnv: Record<string, string> = { PATH: process.env.PATH ?? "", ...goodEnv("live-init"), SAFE: "safe" };
    await expect(connectManagedStdioClient(
      {
        command: process.execPath,
        args: [CLI, "run", "-m", init.mf, "--", process.execPath, RT_SERVER, join(init.dir, "rt-server.json")],
        cwd: init.dir, env: initEnv, stderr: "pipe",
      },
      { name: "p8-init", version: "1" },
    )).rejects.toBeTruthy();
    expect(existsSync(join(init.dir, "pincullis.p8.audit.jsonl.instance.lock"))).toBe(false);

    const append = gateway("enforce", "live-append");
    const appendClient = await connectGateway(append, { ...goodEnv("live-append"), SAFE: "safe" });
    try {
      unlinkSync(join(append.dir, "pincullis.p8.audit.jsonl"));
      mkdirSync(join(append.dir, "pincullis.p8.audit.jsonl"));
      expect(text(await appendClient.callTool({ name: "read_file", arguments: { path: "ws/ok.txt" } }))).toContain("P8 fail closed");
    } finally { await appendClient.close(); }
    expect(existsSync(join(append.dir, "pincullis.p8.audit.jsonl.instance.lock"))).toBe(false);
  });
});
