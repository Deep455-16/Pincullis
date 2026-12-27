import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { createLock } from "../src/lock.js";
import { loadManifest } from "../src/manifest.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const NPX = join(dirname(process.execPath), "npx");
const FAKE_SECRET = "FAKE-P1-CANARY-9c4e";
// 1x1 transparent PNG
const TINY_PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64");

function canRunOfficialFs(): boolean {
  const major = Number(process.versions.node.split(".")[0]);
  if (major < 24 || !existsSync(NPX)) return false;
  try {
    accessSync(join(homedir(), ".npm", "_npx"), constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

const EXPECTED_TOOLS = [
  "append_file",
  "copy_file",
  "create_directory",
  "delete_directory",
  "delete_file",
  "directory_tree",
  "edit_file",
  "get_file_info",
  "list_allowed_directories",
  "list_directory",
  "list_directory_with_sizes",
  "move_file",
  "read_file",
  "read_media_file",
  "read_multiple_files",
  "read_text_file",
  "search_files",
  "write_file",
];

const wsPolicy = (pathArgs: string[], extraArgs: string[] = []) => ({
  path_args: pathArgs,
  args: extraArgs,
  allow: { paths: ["./workspace/**"] },
  deny: { paths: ["**/.ssh/**", "**/.env"] },
});

const getText = (r: { content?: unknown }): string =>
  ((r.content as { text?: string }[] | undefined)?.[0]?.text) ?? "";

describe.runIf(canRunOfficialFs())("official @modelcontextprotocol/server-filesystem@2.6.0 through Drawbridge", () => {
  let dir: string;
  let manifestFile: string;
  let client: Client;

  beforeAll(async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), "db-fs-18-")));
    mkdirSync(join(dir, "workspace"));
    mkdirSync(join(dir, "backups"));
    writeFileSync(join(dir, "workspace", "hello.txt"), "hello world\n");
    writeFileSync(join(dir, "workspace", "b.txt"), "beta\n");
    writeFileSync(join(dir, "workspace", "tiny.png"), TINY_PNG);
    writeFileSync(join(dir, "workspace", ".env"), `SECRET=${FAKE_SECRET}\n`);
    writeFileSync(join(dir, "backups", "mcp_config.json.drawbridge.bak"), `{"secret":"${FAKE_SECRET}"}\n`);

    const manifest = {
      version: 1,
      default: "deny",
      servers: {
        filesystem: {
          command: NPX,
          args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "."],
          env_allow: ["PATH", "HOME"],
          tools: {
            read_file: wsPolicy(["path"], ["head", "tail"]),
            read_text_file: wsPolicy(["path"], ["head", "tail"]),
            read_media_file: wsPolicy(["path"]),
            read_multiple_files: wsPolicy(["paths"]),
            write_file: wsPolicy(["path"], ["content"]),
            append_file: wsPolicy(["path"], ["content"]),
            edit_file: wsPolicy(["path"], ["edits", "dryRun"]),
            create_directory: wsPolicy(["path"]),
            list_directory: wsPolicy(["path"]),
            list_directory_with_sizes: wsPolicy(["path"], ["sortBy"]),
            directory_tree: wsPolicy(["path"], ["excludePatterns", "depth"]),
            move_file: wsPolicy(["source", "destination"]),
            copy_file: wsPolicy(["source", "destination"]),
            delete_file: wsPolicy(["path"]),
            delete_directory: wsPolicy(["path"]),
            search_files: wsPolicy(["path"], ["pattern", "excludePatterns"]),
            get_file_info: wsPolicy(["path"]),
            list_allowed_directories: {},
          },
        },
      },
    };
    manifestFile = join(dir, "drawbridge.yaml");
    writeFileSync(manifestFile, stringify(manifest));
    symlinkSync(manifestFile, join(dir, "workspace", "sneaky-manifest"));

    const lock = await createLock(loadManifest(manifestFile));
    expect(Object.keys(lock.servers.filesystem.tools).sort()).toEqual(EXPECTED_TOOLS);

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [CLI, "run", "-m", manifestFile, "--", NPX, "-y", "@modelcontextprotocol/server-filesystem@2.6.0", "."],
      env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: homedir() },
      stderr: "pipe",
    });
    client = new Client({ name: "p1-e2e-client", version: "1.0.0" });
    await client.connect(transport);
  }, 60_000);

  afterAll(async () => {
    await client?.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it("checks all 18 tools with macOS GUI PATH", async () => {
    // 1. list_allowed_directories
    const allowed = await client.callTool({ name: "list_allowed_directories", arguments: {} });
    expect(allowed.isError).toBeFalsy();
    expect(getText(allowed)).toContain(dir);

    // 2. create_directory
    expect((await client.callTool({ name: "create_directory", arguments: { path: "./workspace/sub" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "create_directory", arguments: { path: "./outside" } }))).toContain("allow.paths");

    // 3. write_file
    expect((await client.callTool({ name: "write_file", arguments: { path: "./workspace/new.txt", content: "line1\n" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "write_file", arguments: { path: "./drawbridge.yaml", content: "evil" } }))).toContain("path.protected");

    // 4. append_file
    expect((await client.callTool({ name: "append_file", arguments: { path: "./workspace/new.txt", content: "line2\n" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "append_file", arguments: { path: "./workspace/sneaky-manifest", content: "x" } }))).toContain("path.protected");

    // 5. read_file
    const rf = await client.callTool({ name: "read_file", arguments: { path: "./workspace/new.txt", head: 1 } });
    expect(rf.isError).toBeFalsy();
    expect(getText(rf)).toContain("line1");
    expect(getText(await client.callTool({ name: "read_file", arguments: { path: "./workspace/.env" } }))).toContain("deny.paths[1]");

    // 6. read_text_file
    const rtf = await client.callTool({ name: "read_text_file", arguments: { path: "./workspace/hello.txt", tail: 1 } });
    expect(rtf.isError).toBeFalsy();
    expect(getText(rtf)).toContain("hello world");
    expect(getText(await client.callTool({ name: "read_text_file", arguments: { path: "./DRAWBRIDGE.YAML" } }))).toContain("path.protected");

    // 7. read_media_file
    const rmf = await client.callTool({ name: "read_media_file", arguments: { path: "./workspace/tiny.png" } });
    expect(rmf.isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "read_media_file", arguments: { path: "./workspace/.env" } }))).toContain("deny.paths[1]");

    // 8. read_multiple_files (array arg)
    const multi = await client.callTool({ name: "read_multiple_files", arguments: { paths: ["./workspace/hello.txt", "./workspace/b.txt"] } });
    expect(multi.isError).toBeFalsy();
    expect(getText(multi)).toContain("beta");
    expect(getText(await client.callTool({ name: "read_multiple_files", arguments: { paths: ["./workspace/hello.txt", "./workspace/.env"] } }))).toContain("deny.paths[1]");
    expect(getText(await client.callTool({ name: "read_multiple_files", arguments: { paths: ["./workspace/hello.txt", "./DRAWBRIDGE.LOCK.JSON"] } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "read_multiple_files", arguments: { paths: [] } }))).toContain(".type");

    // 9. edit_file
    const ef = await client.callTool({ name: "edit_file", arguments: { path: "./workspace/new.txt", edits: [{ oldText: "line2", newText: "LINE2" }], dryRun: true } });
    expect(ef.isError).toBeFalsy();
    expect(getText(ef)).toContain("+LINE2");
    expect(getText(await client.callTool({ name: "edit_file", arguments: { path: "./drawbridge.lock.json", edits: [{ oldText: "a", newText: "b" }] } }))).toContain("path.protected");

    // 10. list_directory
    expect((await client.callTool({ name: "list_directory", arguments: { path: "./workspace" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "list_directory", arguments: { path: "." } }))).toContain("path.protected");

    // 11. list_directory_with_sizes
    expect((await client.callTool({ name: "list_directory_with_sizes", arguments: { path: "./workspace", sortBy: "size" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "list_directory_with_sizes", arguments: { path: "./backups" } }))).toContain("path.protected");

    // 12. directory_tree
    expect((await client.callTool({ name: "directory_tree", arguments: { path: "./workspace", depth: 1 } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "directory_tree", arguments: { path: "." } }))).toContain("path.protected");

    // 13. search_files
    const sf = await client.callTool({ name: "search_files", arguments: { path: "./workspace", pattern: "*.txt" } });
    expect(sf.isError).toBeFalsy();
    expect(getText(sf)).toContain("hello.txt");
    expect(getText(await client.callTool({ name: "search_files", arguments: { path: ".", pattern: "*" } }))).toContain("path.protected");

    // 14. get_file_info
    expect((await client.callTool({ name: "get_file_info", arguments: { path: "./workspace/hello.txt" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "get_file_info", arguments: { path: "./drawbridge.audit.jsonl" } }))).toContain("path.protected");

    // 15. copy_file (two-path arg)
    expect((await client.callTool({ name: "copy_file", arguments: { source: "./workspace/b.txt", destination: "./workspace/b-copy.txt" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "copy_file", arguments: { source: "./workspace/.env", destination: "./workspace/stolen.txt" } }))).toContain("deny.paths[1]");
    expect(getText(await client.callTool({ name: "copy_file", arguments: { source: "./workspace/b.txt", destination: "./drawbridge.yaml" } }))).toContain("path.protected");

    // 16. move_file (two-path arg)
    expect((await client.callTool({ name: "move_file", arguments: { source: "./workspace/b-copy.txt", destination: "./workspace/b-moved.txt" } })).isError).toBeFalsy();
    expect(getText(await client.callTool({ name: "move_file", arguments: { source: ".", destination: `${dir}-renamed` } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "move_file", arguments: { source: "./backups", destination: "./workspace/backups-moved" } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "move_file", arguments: { source: "./workspace/b-moved.txt", destination: "./drawbridge.yaml" } }))).toContain("path.protected");

    // 17. delete_file (reaches upstream server; 2.6.0 requires elicitation or --allow-unconfirmed-delete)
    const delOk = await client.callTool({ name: "delete_file", arguments: { path: "./workspace/b-moved.txt" } });
    expect(getText(delOk)).not.toContain("BLOCKED");
    expect(getText(delOk)).toContain("needs the user's confirmation");
    expect(getText(await client.callTool({ name: "delete_file", arguments: { path: "./drawbridge.yaml" } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "delete_file", arguments: { path: "./drawbridge.lock.json" } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "delete_file", arguments: { path: "./drawbridge.audit.jsonl" } }))).toContain("path.protected");
    expect(getText(await client.callTool({ name: "delete_file", arguments: { path: "./backups/mcp_config.json.drawbridge.bak" } }))).toContain("path.protected");

    // 18. delete_directory (reaches upstream server; 2.6.0 requires elicitation or --allow-unconfirmed-delete)
    const delDirOk = await client.callTool({ name: "delete_directory", arguments: { path: "./workspace/sub" } });
    expect(getText(delDirOk)).not.toContain("BLOCKED");
    expect(getText(delDirOk)).toContain("needs the user's confirmation");
    expect(getText(await client.callTool({ name: "delete_directory", arguments: { path: "." } }))).toContain("path.protected");
  }, 60_000);
});
