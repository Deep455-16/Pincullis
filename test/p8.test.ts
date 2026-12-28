import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { P8Authorizer, p8ConfigSchema, verifyP8AuditLog } from "../src/p8.js";
import { buildEffectiveEnv } from "../src/integrity.js";
import { removeTempDirSync } from "../src/platform.js";

const dirs: string[] = [];
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "pc-p8-"));
  dirs.push(dir);
  return { dir, audit: join(dir, "pincullis.p8.audit.jsonl") };
}

function token(identity: string, secret: string, timestamp: number, nonce: string): string {
  const sig = createHmac("sha256", secret).update(`${identity}.${timestamp}.${nonce}`).digest("base64url");
  return `${Buffer.from(String(timestamp)).toString("base64url")}.${Buffer.from(nonce).toString("base64url")}.${sig}`;
}

const config = {
  mode: "enforce" as const,
  identity_env: "PINCULLIS_IDENTITY",
  token_env: "PINCULLIS_AUTH_TOKEN",
  audit_key_env: "PINCULLIS_P8_AUDIT_KEY",
  identities: [{ id: "analyst", secret_env: "PINCULLIS_ANALYST_SECRET", trust: "verified" as const }],
  permissions: [{ identity: "analyst", tools: [], allow: ["read_*"], deny: ["read_secret"], trust_min: "verified" as const }],
};

afterEach(() => dirs.splice(0).forEach((d) => removeTempDirSync(d)));

describe("P8 identity authorization", () => {
  it("authenticates and authorizes an explicit allow", () => {
    const f = fixture();
    const now = Date.now();
    const env = { PINCULLIS_IDENTITY: "analyst", PINCULLIS_AUTH_TOKEN: token("analyst", "secret", Math.floor(now / 1000), "n1"), PINCULLIS_ANALYST_SECRET: "secret", PINCULLIS_P8_AUDIT_KEY: "0123456789abcdef0123456789abcdef" };
    const p8 = new P8Authorizer(config, f.audit, env);
    p8.start();
    try {
      const d = p8.authorize("read_file", now, env);
      expect(d.allow).toBe(true);
      p8.audit(d, "read_file");
      expect(verifyP8AuditLog(readFileSync(f.audit, "utf8"), "0123456789abcdef0123456789abcdef").ok).toBe(true);
    } finally {
      p8.close();
    }
  });

  it("rejects spoofed identity, invalid auth, replay, and deny precedence", () => {
    const f = fixture();
    const now = Date.now();
    const good = { PINCULLIS_IDENTITY: "analyst", PINCULLIS_AUTH_TOKEN: token("analyst", "secret", Math.floor(now / 1000), "n2"), PINCULLIS_ANALYST_SECRET: "secret", PINCULLIS_P8_AUDIT_KEY: "0123456789abcdef0123456789abcdef" };
    const p8 = new P8Authorizer(config, f.audit, good);
    expect(p8.authorize("read_file", now, { ...good, PINCULLIS_IDENTITY: "other" }).rule).toBe("p8.identity.unknown");
    expect(p8.authorize("read_file", now, { ...good, PINCULLIS_AUTH_TOKEN: "bad" }).rule).toBe("p8.auth.format");
    expect(p8.authorize("read_file", now, good).allow).toBe(true);
    expect(p8.authorize("read_file", now, good).rule).toBe("p8.auth.replay");
    expect(p8.authorize("read_secret", now, { ...good, PINCULLIS_AUTH_TOKEN: token("analyst", "secret", Math.floor(now / 1000), "n3") }).rule).toBe("p8.authorization.deny");
  });

  it("fails closed on missing secret and tampered audit chains", () => {
    const f = fixture();
    const now = Date.now();
    const env = { PINCULLIS_IDENTITY: "analyst", PINCULLIS_AUTH_TOKEN: token("analyst", "secret", Math.floor(now / 1000), "n4"), PINCULLIS_P8_AUDIT_KEY: "0123456789abcdef0123456789abcdef" };
    const p8 = new P8Authorizer(config, f.audit, env);
    expect(p8.authorize("read_file", now, env).rule).toBe("p8.auth.secret-missing");
    writeFileSync(f.audit, "{\"hash\":\"tampered\"}\n");
    expect(() => p8.start()).toThrow(/P8 audit log verification failed/);
  });
});

describe("P8 remediated adversarial behavior", () => {
  const key = "0123456789abcdef0123456789abcdef";
  const envFor = (nonce: string, timestamp = Math.floor(Date.now() / 1000)) => ({
    PINCULLIS_IDENTITY: "analyst",
    PINCULLIS_AUTH_TOKEN: token("analyst", "secret", timestamp, nonce),
    PINCULLIS_ANALYST_SECRET: "secret",
    PINCULLIS_P8_AUDIT_KEY: key,
  });

  it("tool-list authentication does not consume the legitimate call nonce", () => {
    const f = fixture();
    const env = envFor("list-call-n1");
    const p8 = new P8Authorizer(config, f.audit, env);
    expect(p8.authorize("read_file", Date.now(), env, false).allow).toBe(true);
    expect(p8.authorize("read_file", Date.now(), env, true).allow).toBe(true);
    expect(p8.authorize("read_file", Date.now(), env, true).rule).toBe("p8.auth.replay");
  });

  it("expired and invalid tokens fail closed", () => {
    const f = fixture();
    const p8 = new P8Authorizer(config, f.audit, envFor("n-expired"));
    expect(p8.authorize("read_file", Date.now() + 600_000, envFor("n-expired", Math.floor(Date.now() / 1000))).rule).toBe("p8.auth.expired");
    expect(p8.authorize("read_file", Date.now(), { ...envFor("n-invalid"), PINCULLIS_AUTH_TOKEN: "bad" }).rule).toBe("p8.auth.format");
  });

  it("applies global deny precedence and trust checks across overlapping rules", () => {
    const f = fixture();
    const base = { mode: "enforce" as const, identity_env: "PINCULLIS_IDENTITY", token_env: "PINCULLIS_AUTH_TOKEN", audit_key_env: "PINCULLIS_P8_AUDIT_KEY", identities: [{ id: "analyst", secret_env: "PINCULLIS_ANALYST_SECRET", trust: "verified" as const }], permissions: [
      { identity: "analyst", tools: ["read_*"], allow: ["read_*"], deny: ["read_secret"], trust_min: "verified" as const },
      { identity: "analyst", tools: [], allow: ["read_file"], deny: [], trust_min: "verified" as const },
    ]};
    const p8 = new P8Authorizer(base, f.audit, envFor("overlap-n1"));
    expect(p8.authorize("read_secret", Date.now(), envFor("overlap-n2")).rule).toBe("p8.authorization.deny");

    const denyFirst = { ...base, permissions: [
      { identity: "analyst", tools: [], allow: [], deny: ["read_*"], trust_min: "untrusted" as const },
      { identity: "analyst", tools: [], allow: ["read_file"], deny: [], trust_min: "verified" as const },
    ]};
    expect(new P8Authorizer(denyFirst, f.audit, envFor("d1")).authorize("read_file", Date.now(), envFor("d1")).rule).toBe("p8.authorization.deny");

    const insufficient = { ...base, permissions: [{ identity: "analyst", tools: [], allow: ["read_file"], deny: [], trust_min: "privileged" as const }] };
    expect(new P8Authorizer(insufficient, f.audit, envFor("trust-n1")).authorize("read_file", Date.now(), envFor("trust-n1")).rule).toBe("p8.trust.minimum");
  });

  it("fails closed when audit key or chain is missing or tampered", () => {
    const f = fixture();
    expect(() => new P8Authorizer(config, f.audit, {}).start()).toThrow(/audit authentication key/);
    writeFileSync(f.audit, "{\"hash\":\"tampered\"}\n");
    expect(() => new P8Authorizer(config, f.audit, envFor("audit-n1")).start()).toThrow(/P8 audit log verification failed/);
  });
});

describe("P8 strict configuration and credential isolation", () => {
  it("rejects duplicate identities and unknown permission identities", () => {
    const duplicate = { mode: "enforce", identities: [
      { id: "a", secret_env: "A_SECRET", trust: "verified" },
      { id: "a", secret_env: "B_SECRET", trust: "verified" },
    ], permissions: [] };
    expect(p8ConfigSchema.safeParse(duplicate).success).toBe(false);
    const unknown = { mode: "enforce", identities: [{ id: "a", secret_env: "A_SECRET", trust: "verified" }], permissions: [{ identity: "b", allow: ["read_*"], deny: [], tools: [] }] };
    expect(p8ConfigSchema.safeParse(unknown).success).toBe(false);
  });

  it("filters P8 credentials from upstream effective environments", () => {
    const server = { command: "node", args: [], env_allow: ["PINCULLIS_IDENTITY", "PINCULLIS_AUTH_TOKEN", "PINCULLIS_P8_AUDIT_KEY", "PINCULLIS_ANALYST_SECRET", "SAFE"], tools: {}, sandbox: undefined } as any;
    const old = { ...process.env };
    process.env.PINCULLIS_IDENTITY = "analyst";
    process.env.PINCULLIS_AUTH_TOKEN = "token-secret";
    process.env.PINCULLIS_P8_AUDIT_KEY = "audit-secret";
    process.env.PINCULLIS_ANALYST_SECRET = "identity-secret";
    process.env.SAFE = "safe";
    const env = buildEffectiveEnv(server, process.cwd(), new Set(["PINCULLIS_IDENTITY", "PINCULLIS_AUTH_TOKEN", "PINCULLIS_P8_AUDIT_KEY", "PINCULLIS_ANALYST_SECRET"]));
    expect(env.PINCULLIS_IDENTITY).toBeUndefined();
    expect(env.PINCULLIS_AUTH_TOKEN).toBeUndefined();
    expect(env.PINCULLIS_P8_AUDIT_KEY).toBeUndefined();
    expect(env.PINCULLIS_ANALYST_SECRET).toBeUndefined();
    expect(env.SAFE).toBe("safe");
    for (const key of Object.keys(process.env)) if (!(key in old)) delete process.env[key];
  });
});

describe("P8 audit concurrency and truncation", () => {
  it("blocks overlapping gateway replicas under the single-process deployment guard", async () => {
    const f = fixture();
    const key = "0123456789abcdef0123456789abcdef";
    const p8Url = pathToFileURL(join(process.cwd(), "dist/p8.js")).href;
    const script = `import(${JSON.stringify(p8Url)}).then(({P8Authorizer}) => {
      const c={mode:"enforce",identity_env:"PINCULLIS_IDENTITY",token_env:"PINCULLIS_AUTH_TOKEN",audit_key_env:"PINCULLIS_P8_AUDIT_KEY",identities:[{id:"analyst",secret_env:"PINCULLIS_ANALYST_SECRET",trust:"verified"}],permissions:[{identity:"analyst",tools:["read_file"],allow:["read_file"],deny:[],trust_min:"verified"}]};
      const p=new P8Authorizer(c,process.argv[1],process.env); p.start(); p.audit({allow:true,identity:"analyst",trust:"verified",rule:"p8.authorization.allow",reason:"test",wouldDeny:false},"read_file"); setTimeout(()=>p.close(),700);
    }).catch((e)=>{console.error(e);process.exit(1)})`;
    const codes = await Promise.all(Array.from({ length: 2 }, () => new Promise<number>((resolve) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", script, f.audit], { env: { ...process.env, PINCULLIS_P8_AUDIT_KEY: key }, stdio: "ignore" });
      child.once("close", (code) => resolve(code ?? -1));
      child.once("error", () => resolve(-1));
    })));
    expect(codes.filter((c) => c === 0)).toHaveLength(1);
    expect(codes.filter((c) => c !== 0)).toHaveLength(1);
  });

  it("detects deletion of checkpointed records", () => {
    const f = fixture();
    const key = "0123456789abcdef0123456789abcdef";
    const env = { PINCULLIS_P8_AUDIT_KEY: key };
    const p8 = new P8Authorizer(config, f.audit, env);
    p8.start();
    try {
      for (let i = 0; i < 2; i++) p8.audit({ allow: true, identity: "analyst", trust: "verified", rule: "p8.authorization.allow", reason: "test", wouldDeny: false }, "read_file");
    } finally {
      p8.close();
    }
    const lines = readFileSync(f.audit, "utf8").trim().split(/\r?\n/);
    writeFileSync(f.audit, lines[0] + "\n");
    expect(() => p8.start()).toThrow(/truncated|checkpoint/);
    p8.close();
  });
});
