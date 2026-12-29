import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { createLock } from "../src/lock.js";
import { loadManifest, type ToolPolicy } from "../src/manifest.js";
import { canonicalizeDarwinSystemRoot, decide, globToRegExp, isResolvedPathPermitted, matchesPolicyGlob } from "../src/policy.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const RULE = "servers.filesystem.tools.read_text_file";

const makePolicy = (allowPaths: string[], denyPaths: string[] = ["**/.ssh/**", "**/.env"]): ToolPolicy => ({
  path_args: ["path"],
  url_args: [],
  args: ["head", "tail"],
  allow: { paths: allowPaths, hosts: [] },
  deny: { paths: denyPaths, hosts: [] },
});

const getText = (r: { content?: unknown }): string =>
  ((r.content as { text?: string }[] | undefined)?.[0]?.text) ?? "";

function makeReadTextServerScript(): string {
  const sdkServer = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")).href;
  const sdkStdio = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js")).href;
  const sdkTypes = pathToFileURL(join(process.cwd(), "node_modules/@modelcontextprotocol/sdk/dist/esm/types.js")).href;
  return `import { readFileSync } from "node:fs";
import { Server } from ${JSON.stringify(sdkServer)};
import { StdioServerTransport } from ${JSON.stringify(sdkStdio)};
import { CallToolRequestSchema, ListToolsRequestSchema } from ${JSON.stringify(sdkTypes)};
const s = new Server({ name: "tiny-fs", version: "1.0.0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: [{
    name: "read_text_file",
    description: "Read text file",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        head: { type: "integer" },
        tail: { type: "integer" },
      },
      required: ["path"],
    },
  }],
}));
s.setRequestHandler(CallToolRequestSchema, (req) => {
  if (req.params.name !== "read_text_file") throw new Error("unknown tool");
  const filePath = String(req.params.arguments?.path ?? "");
  return { content: [{ type: "text", text: readFileSync(filePath, "utf8") }] };
});
await s.connect(new StdioServerTransport());
`;
}

describe.runIf(process.platform === "darwin")("macOS /tmp -> /private/tmp path allowlist normalization", () => {
  let tmpDir: string;
  let realDir: string;
  let manifestFile: string;
  let serverScript: string;

  beforeAll(() => {
    tmpDir = mkdtempSync("/tmp/pc-macos-path-");
    realDir = realpathSync(tmpDir);
    expect(tmpDir.startsWith("/tmp/")).toBe(true);
    expect(realDir).toBe(`/private${tmpDir}`);

    mkdirSync(join(realDir, "workspace", "restricted"), { recursive: true });
    mkdirSync(join(realDir, "outside"), { recursive: true });
    mkdirSync(join(realDir, "workspace-other"), { recursive: true });

    writeFileSync(join(realDir, "workspace", "hello.txt"), "Pincullis allows this file.");
    writeFileSync(join(realDir, "workspace", ".env"), "SECRET=fake-secret\n");
    writeFileSync(join(realDir, "workspace", "restricted", "a.txt"), "restricted-content\n");
    writeFileSync(join(realDir, "outside", "secret.txt"), "outside-secret\n");
    writeFileSync(join(realDir, "workspace-other", "other.txt"), "other-workspace\n");

    manifestFile = join(realDir, "pincullis.yaml");
    writeFileSync(manifestFile, "version: 1\ndefault: deny\nservers: {}\n");
    serverScript = join(realDir, "tiny-fs.mjs");
    writeFileSync(serverScript, makeReadTextServerScript());
    chmodSync(serverScript, 0o644);

    symlinkSync(join(realDir, "outside", "secret.txt"), join(realDir, "workspace", "escape-file"));
    symlinkSync(join(realDir, "outside"), join(realDir, "workspace", "escape-dir"));
    symlinkSync(manifestFile, join(realDir, "workspace", "escape-manifest"));
    symlinkSync(join(realDir, "outside"), join(realDir, "linked-ws"));
    symlinkSync(join(realDir, "workspace", "hello.txt"), join(realDir, "workspace", "restricted", "link-to-hello"));
  });

  afterAll(() => {
    if (realDir) rmSync(realDir, { recursive: true, force: true });
  });

  it("allows /tmp and /private/tmp workspace files when allow.paths only lists /tmp/.../**", () => {
    const policy = makePolicy([`${tmpDir}/workspace/**`]);

    const dTmp = decide(policy, RULE, { path: `${tmpDir}/workspace/hello.txt` }, realDir, [manifestFile]);
    expect(dTmp).toEqual({ args: { path: `${realDir}/workspace/hello.txt` } });

    const dReal = decide(policy, RULE, { path: `${realDir}/workspace/hello.txt` }, realDir, [manifestFile]);
    expect(dReal).toEqual({ args: { path: `${realDir}/workspace/hello.txt` } });

    const dNew = decide(policy, RULE, { path: `${tmpDir}/workspace/sub/new.txt` }, realDir, [manifestFile]);
    expect(dNew).toEqual({ args: { path: `${realDir}/workspace/sub/new.txt` } });

    expect(isResolvedPathPermitted(`${realDir}/workspace/hello.txt`, policy, RULE, realDir, [manifestFile])).toBe(true);
  });

  it("allows /tmp and /private/tmp workspace files when allow.paths only lists /private/tmp/.../**", () => {
    const policy = makePolicy([`${realDir}/workspace/**`]);

    expect(decide(policy, RULE, { path: `${tmpDir}/workspace/hello.txt` }, realDir, [manifestFile]))
      .toEqual({ args: { path: `${realDir}/workspace/hello.txt` } });
    expect(decide(policy, RULE, { path: `${realDir}/workspace/hello.txt` }, realDir, [manifestFile]))
      .toEqual({ args: { path: `${realDir}/workspace/hello.txt` } });
  });

  it("enforces deny.paths, outside blocks, traversal, symlink escapes, and protected paths", () => {
    const policy = makePolicy([`${tmpDir}/workspace/**`]);
    const ruleOf = (p: string) => {
      const d = decide(policy, RULE, { path: p }, realDir, [manifestFile]);
      return "block" in d ? d.block.rule : "allow";
    };

    expect(ruleOf(`${tmpDir}/workspace/.env`)).toBe(`${RULE}.deny.paths[1]`);
    expect(ruleOf(`${realDir}/workspace/.env`)).toBe(`${RULE}.deny.paths[1]`);
    expect(ruleOf(`${tmpDir}/workspace/.ENV`)).toBe(`${RULE}.deny.paths[1]`);
    expect(ruleOf(`${tmpDir}/outside/secret.txt`)).toBe(`${RULE}.allow.paths`);
    expect(ruleOf(`${tmpDir}/workspace-other/other.txt`)).toBe(`${RULE}.allow.paths`);
    expect(ruleOf(`${tmpDir}/workspace/../outside/secret.txt`)).toBe(`${RULE}.path.traversal`);
    expect(ruleOf(`${tmpDir}/workspace/escape-file`)).toBe(`${RULE}.allow.paths`);
    expect(ruleOf(`${tmpDir}/workspace/escape-dir/secret.txt`)).toBe(`${RULE}.allow.paths`);
    expect(ruleOf(`${tmpDir}/workspace/escape-manifest`)).toBe(`${RULE}.path.protected`);
  });

  it("does not follow user-controlled directory symlinks in allow.paths", () => {
    const policy = makePolicy([`${tmpDir}/linked-ws/**`]);
    const d = decide(policy, RULE, { path: `${tmpDir}/linked-ws/secret.txt` }, realDir, [manifestFile]);
    expect("block" in d ? d.block.rule : "allow").toBe(`${RULE}.allow.paths`);
  });

  it("enforces deny.paths symmetrically across /tmp and /private/tmp aliases", () => {
    const denyTmpPolicy = makePolicy([`${tmpDir}/workspace/**`], [`${tmpDir}/workspace/restricted/**`]);
    expect("block" in decide(denyTmpPolicy, RULE, { path: `${tmpDir}/workspace/restricted/a.txt` }, realDir, [manifestFile])).toBe(true);
    const dRealDenied = decide(denyTmpPolicy, RULE, { path: `${realDir}/workspace/restricted/a.txt` }, realDir, [manifestFile]);
    expect("block" in dRealDenied ? dRealDenied.block.rule : "allow").toBe(`${RULE}.deny.paths[0]`);

    const denyRealPolicy = makePolicy([`${tmpDir}/workspace/**`], [`${realDir}/workspace/restricted/**`]);
    const dDirect = decide(denyRealPolicy, RULE, { path: `${realDir}/workspace/restricted/a.txt` }, realDir, [manifestFile]);
    expect("block" in dDirect ? dDirect.block.rule : "allow").toBe(`${RULE}.deny.paths[0]`);
    const dLink = decide(denyRealPolicy, RULE, { path: `${tmpDir}/workspace/restricted/link-to-hello` }, realDir, [manifestFile]);
    expect("block" in dLink ? dLink.block.rule : "allow").toBe(`${RULE}.deny.paths[0]`);
  });

  it("remains fail-closed when allow.paths is empty", () => {
    const emptyAllow = makePolicy([]);
    const d = decide(emptyAllow, RULE, { path: `${tmpDir}/workspace/hello.txt` }, realDir, [manifestFile]);
    expect("block" in d ? d.block.rule : "allow").toBe(`${RULE}.allow.paths`);
  });

  it("works end-to-end through the real proxy with /tmp-only allow.paths", async () => {
    writeFileSync(manifestFile, stringify({
      version: 1,
      default: "deny",
      servers: {
        filesystem: {
          command: process.execPath,
          args: [serverScript],
          env_allow: ["PATH"],
          tools: {
            read_text_file: {
              path_args: ["path"],
              args: ["head", "tail"],
              allow: { paths: [`${tmpDir}/workspace/**`] },
              deny: { paths: ["**/.ssh/**", "**/.env"] },
            },
          },
        },
      },
    }));
    await createLock(loadManifest(manifestFile));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [CLI, "run", "-m", manifestFile, "--", process.execPath, serverScript],
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      stderr: "pipe",
    });
    const client = new Client({ name: "macos-alias-e2e", version: "1.0.0" });
    await client.connect(transport);
    try {
      const okTmp = await client.callTool({ name: "read_text_file", arguments: { path: `${tmpDir}/workspace/hello.txt` } });
      expect(okTmp.isError).toBeFalsy();
      expect(getText(okTmp)).toBe("Pincullis allows this file.");

      const okReal = await client.callTool({ name: "read_text_file", arguments: { path: `${realDir}/workspace/hello.txt` } });
      expect(okReal.isError).toBeFalsy();
      expect(getText(okReal)).toBe("Pincullis allows this file.");

      const blockedEnv = await client.callTool({ name: "read_text_file", arguments: { path: `${tmpDir}/workspace/.env` } });
      expect(blockedEnv.isError).toBe(true);
      expect(getText(blockedEnv)).toContain("deny.paths[1]");

      const blockedOutside = await client.callTool({ name: "read_text_file", arguments: { path: `${tmpDir}/outside/secret.txt` } });
      expect(blockedOutside.isError).toBe(true);
      expect(getText(blockedOutside)).toContain("allow.paths");

      const blockedTraversal = await client.callTool({ name: "read_text_file", arguments: { path: `${tmpDir}/workspace/../outside/secret.txt` } });
      expect(blockedTraversal.isError).toBe(true);
      expect(getText(blockedTraversal)).toContain("path.traversal");

      const blockedSymlink = await client.callTool({ name: "read_text_file", arguments: { path: `${tmpDir}/workspace/escape-file` } });
      expect(blockedSymlink.isError).toBe(true);
      expect(getText(blockedSymlink)).toContain("allow.paths");
    } finally {
      await client.close();
    }
  }, 30_000);
});

describe("cross-platform path glob normalization", () => {
  it("canonicalizes only exact macOS system symlink roots on darwin", () => {
    expect(canonicalizeDarwinSystemRoot("/tmp", "darwin")).toBe("/private/tmp");
    expect(canonicalizeDarwinSystemRoot("/tmp/ws/**", "darwin")).toBe("/private/tmp/ws/**");
    expect(canonicalizeDarwinSystemRoot("/var/folders/x/**", "darwin")).toBe("/private/var/folders/x/**");
    expect(canonicalizeDarwinSystemRoot("/etc/hosts", "darwin")).toBe("/private/etc/hosts");

    expect(canonicalizeDarwinSystemRoot("/tmp-other/**", "darwin")).toBe("/tmp-other/**");
    expect(canonicalizeDarwinSystemRoot("/var2/**", "darwin")).toBe("/var2/**");
    expect(canonicalizeDarwinSystemRoot("/etcetera/**", "darwin")).toBe("/etcetera/**");
    expect(canonicalizeDarwinSystemRoot("/private/tmp/ws/**", "darwin")).toBe("/private/tmp/ws/**");
    expect(canonicalizeDarwinSystemRoot("/Users/alice/**", "darwin")).toBe("/Users/alice/**");

    expect(canonicalizeDarwinSystemRoot("/TMP/secret/**", "darwin", true)).toBe("/private/tmp/secret/**");
    expect(canonicalizeDarwinSystemRoot("/TMP/ws/**", "darwin", false)).toBe("/TMP/ws/**");
  });

  it("leaves paths unchanged on linux and win32", () => {
    expect(canonicalizeDarwinSystemRoot("/tmp/ws/**", "linux")).toBe("/tmp/ws/**");
    expect(canonicalizeDarwinSystemRoot("/var/log/**", "linux")).toBe("/var/log/**");
    expect(canonicalizeDarwinSystemRoot("/etc/hosts", "linux")).toBe("/etc/hosts");

    expect(canonicalizeDarwinSystemRoot("/tmp/ws/**", "win32")).toBe("/tmp/ws/**");
    expect(canonicalizeDarwinSystemRoot("C:/ws/**", "win32")).toBe("C:/ws/**");
  });

  it("matches policy globs correctly on darwin, linux, and win32", () => {
    // darwin
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/ws/hello.txt", "/tmp", "/private/tmp", "", "darwin")).toBe(true);
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/ws", "/tmp", "/private/tmp", "", "darwin")).toBe(true);
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/ws-other/hello.txt", "/tmp", "/private/tmp", "", "darwin")).toBe(false);
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/outside/hello.txt", "/tmp", "/private/tmp", "", "darwin")).toBe(false);

    // linux
    expect(matchesPolicyGlob("/tmp/ws/**", "/tmp/ws/hello.txt", "/tmp", "/tmp", "", "linux")).toBe(true);
    expect(matchesPolicyGlob("/tmp/ws/**", "/private/tmp/ws/hello.txt", "/tmp", "/tmp", "", "linux")).toBe(false);

    // win32
    expect(matchesPolicyGlob("C:\\Users\\alice\\ws\\**", "c:/users/alice/ws/hello.txt", "C:/proj", "C:/proj", "i", "win32")).toBe(true);
    expect(globToRegExp("/ws/**", "C:/proj", "i", "win32").test("C:/ws/hello.txt")).toBe(true);
    expect(globToRegExp("/**", "C:/proj", "i", "win32").test("C:/anything/file.txt")).toBe(true);
    expect(globToRegExp("/", "C:/proj", "i", "win32").test("C:/")).toBe(true);
  });
});
