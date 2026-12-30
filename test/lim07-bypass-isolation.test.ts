import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SecretVaultStore } from "../src/p12/bypass-mitigation.js";
import {
  RestrictedExecutionSupervisor,
  detectActiveBypassAttempts,
  generateIsolationSetupGuide,
  generateLinuxSystemdUnit,
  generateMacOsLaunchdProfile,
  generateWindowsServiceIsolationPlan,
  inspectOsIdentitySeparation,
} from "../src/p12/execution-supervisor.js";
import type { RegistrySnapshot } from "../src/p12/registry.js";
import type { McpServerRecord } from "../src/p12/types.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-lim07-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("LIM-07: OS-enforced upstream execution isolation & supervisor", () => {
  it("reports honest identity separation across isolated-service, shared-user, and elevated-admin", () => {
    const rootRep = inspectOsIdentitySeparation({ platform: "linux", uid: 0, username: "root" });
    expect(rootRep.level).toBe("elevated-admin");
    expect(rootRep.isElevated).toBe(true);
    expect(rootRep.warnings.length).toBeGreaterThan(0);

    const sharedRep = inspectOsIdentitySeparation({ platform: "darwin", uid: 501, username: "alice" });
    expect(sharedRep.level).toBe("shared-user");
    expect(sharedRep.dedicatedServiceIdentity).toBe(false);

    const svcRep = inspectOsIdentitySeparation({ platform: "darwin", uid: 499, username: "_pincullis" });
    expect(svcRep.level).toBe("isolated-service");
    expect(svcRep.dedicatedServiceIdentity).toBe(true);

    const winAdmin = inspectOsIdentitySeparation({ platform: "win32", username: "Administrator" });
    expect(winAdmin.level).toBe("elevated-admin");
  });

  it("generates transparent, admin-consent isolation profiles for macOS, Linux, and Windows", () => {
    const mac = generateMacOsLaunchdProfile();
    expect(mac.requiresAdminConsent).toBe(true);
    expect(mac.profileContent).toContain("_pincullis");
    expect(mac.profileContent).toContain("<key>Umask</key><integer>63</integer>");

    const linux = generateLinuxSystemdUnit();
    expect(linux.profileContent).toContain("User=pincullis");
    expect(linux.profileContent).toContain("ProtectSystem=strict");
    expect(linux.profileContent).toContain("NoNewPrivileges=yes");
    expect(linux.profileContent).toContain("CapabilityBoundingSet=");

    const win = generateWindowsServiceIsolationPlan();
    expect(win.serviceAccount).toBe("NT SERVICE\\PincullisGateway");
    expect(win.profileContent).toContain("D:P(");

    expect(generateIsolationSetupGuide("darwin").platform).toBe("darwin");
    expect(generateIsolationSetupGuide("linux").platform).toBe("linux");
    expect(generateIsolationSetupGuide("win32").platform).toBe("win32");
  });

  it("enforces vault-only credential resolution and rejects raw inline secrets", () => {
    const dir = makeTmp();
    const vault = new SecretVaultStore(dir);
    vault.put("gh-prod", { GITHUB_TOKEN: "ghp_supersecret1234567890" });
    const sup = new RestrictedExecutionSupervisor({ vault, stateDir: dir });

    // Vault placeholder resolves cleanly
    const env = sup.resolveSupervisedEnv({
      id: "s1",
      serverName: "github",
      command: process.execPath,
      args: ["-e", "process.exit(0)"],
      env: { GITHUB_TOKEN: "<vault:gh-prod:GITHUB_TOKEN>" },
    });
    expect(env.GITHUB_TOKEN).toBe("ghp_supersecret1234567890");

    // Raw inline secret env is blocked
    expect(() =>
      sup.resolveSupervisedEnv({
        id: "s2",
        serverName: "github",
        command: process.execPath,
        args: [],
        env: { GITHUB_TOKEN: "ghp_leaked_inline_value" },
      }),
    ).toThrow(/INLINE_SECRET_FORBIDDEN|raw secret env/);

    // Inline credential-like arg is blocked
    expect(() =>
      sup.resolveSupervisedEnv({
        id: "s3",
        serverName: "github",
        command: process.execPath,
        args: ["--token=ghp_1234567890abcdef1234567890"],
      }),
    ).toThrow(/inline credential/);
  });

  it("blocks tampered executables before spawn and supervises legitimate child lifecycle", async () => {
    const dir = makeTmp();
    const vault = new SecretVaultStore(dir);
    const sup = new RestrictedExecutionSupervisor({ vault, stateDir: dir, maxRestarts: 1, backoffMs: 50 });

    const script = join(dir, "srv.js");
    writeFileSync(script, "setTimeout(() => process.exit(0), 200);\n", "utf8");
    chmodSync(script, 0o700);
    const expectedHash = createHash("sha256").update(Buffer.from("setTimeout(() => process.exit(0), 200);\n")).digest("hex");

    // Tampered hash fails closed
    expect(() =>
      sup.startSupervised({
        id: "bad-exec",
        serverName: "tampered",
        command: script,
        args: [],
        expectedSha256: "0".repeat(64),
      }),
    ).toThrow(/SHA-256 mismatch/);
    expect(sup.listSupervised().find((s) => s.id === "bad-exec")?.status).toBe("blocked");

    // Valid hash succeeds when invoking node binary directly
    const nodeSha = createHash("sha256")
      .update(await import("node:fs").then((m) => m.readFileSync(process.execPath)))
      .digest("hex");
    expect(expectedHash).toMatch(/^[0-9a-f]{64}$/);
    const st = sup.startSupervised({
      id: "good-exec",
      serverName: "ok-srv",
      command: process.execPath,
      args: [script],
      expectedSha256: nodeSha,
    });
    expect(st.status).toBe("running");
    expect(typeof st.pid).toBe("number");
    sup.shutdownAll();
    expect(sup.getSupervisedPids().size).toBe(0);
  });

  it("detects wrapper removal, config tampering, and executable hash tampering", () => {
    const dir = makeTmp();
    const fakeBin = join(dir, "fake-mcp");
    writeFileSync(fakeBin, "tampered-bytes", "utf8");

    const servers: McpServerRecord[] = [
      {
        id: "srv-1",
        name: "fs",
        category: "filesystem",
        agentId: "antigravity",
        agentDisplayName: "Antigravity",
        configPath: join(dir, "mcp_config.json"),
        transport: "stdio",
        transportSupportedForProtection: true,
        command: fakeBin,
        args: [],
        envKeys: [],
        tools: [],
        behindPincullis: true,
        protectionStatus: "PARTIALLY_PROTECTED",
        statusReason: "test",
        policyStatus: "valid",
        knownLimitations: [],
      },
    ];
    const registry: RegistrySnapshot = {
      schemaVersion: 1,
      configVersion: 1,
      updatedAt: new Date().toISOString(),
      servers: [],
      integrations: [
        {
          integrationId: "i1",
          agentId: "antigravity",
          serverId: "srv-1",
          serverName: "fs",
          configPath: join(dir, "mcp_config.json"),
          syncStatus: "drifted",
          externalChangeDetected: true,
          driftDetails: ["wrapper-removed", "command-modified"],
        },
      ],
    };

    const detection = detectActiveBypassAttempts({
      servers,
      registry,
      expectedExecutableHashes: { fs: "f".repeat(64) },
      checkRunningProcesses: false,
      identityOptions: { platform: "darwin", uid: 501, username: "alice" },
    });
    expect(detection.bypassDetected).toBe(true);
    expect(detection.wrapperRemoved).toEqual(["fs"]);
    expect(detection.configTampered[0].details).toContain("command-modified");
    expect(detection.tamperedExecutables).toHaveLength(1);
    expect(detection.identitySeparation.level).toBe("shared-user");
  });
});
