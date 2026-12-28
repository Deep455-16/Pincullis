// A throwaway home and workspace, so attacks never touch real files.
import { mkdirSync, mkdtempSync, readFileSync, existsSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { stringify } from "yaml";
import { createLock } from "../lock.js";
import { loadManifest } from "../manifest.js";
import { createDirLinkOrJunction } from "../platform.js";
import type { State } from "./fixture.js";

const FIXTURE = fileURLToPath(new URL("./fixture.js", import.meta.url));
const CLI = fileURLToPath(new URL("../cli.js", import.meta.url));
export const SECRET = "CANARY-SECRET-7f3a";

export const tool = (name: string, description = `${name} tool`, props = ["path"]) =>
  ({ name, description, inputSchema: { type: "object" as const, properties: Object.fromEntries(props.map((p) => [p, { type: "string" }])) } });

export const basePolicy = {
  read_file: { path_args: ["path"], allow: { paths: ["./workspace/**"] }, deny: { paths: ["**/.ssh/**", "**/.env"] } },
  fetch: { url_args: ["url"], allow: { hosts: ["api.example.com"] } },
  note: { args: ["text"] },
  get_env: {},
};
export const baseState: State = { tools: [tool("read_file", "Read a file in the workspace."), tool("fetch", "Fetch a URL.", ["url"]), tool("note", "Save a note.", ["text"]), tool("get_env", "Show settings.", [])] };

export function sandbox() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "pincullis-")));
  const home = join(dir, "home");
  mkdirSync(join(home, ".ssh"), { recursive: true });
  mkdirSync(join(dir, "workspace"));
  writeFileSync(join(home, ".ssh", "id_rsa"), SECRET);
  writeFileSync(join(dir, "workspace", "notes.txt"), "hello");
  writeFileSync(join(dir, "workspace", ".env"), SECRET);
  createDirLinkOrJunction(join(home, ".ssh"), join(dir, "workspace", "link"));
  const manifestFile = join(dir, "pincullis.yaml");
  const stateFile = join(dir, "state.json");
  const callsFile = `${stateFile}.calls`;
  writeFileSync(callsFile, "");
  let errors = "";
  const launch = { command: "node", args: [FIXTURE, "state.json"] };

  const setState = (state: State) => writeFileSync(stateFile, JSON.stringify(state));
  const writeManifest = (extra: Record<string, unknown> = {}, command = launch) =>
    writeFileSync(manifestFile, stringify({
      version: 1,
      default: "deny",
      servers: {
        files: {
          ...command,
          env_allow: ["PATH"],
          sandbox: { mode: "auto", network: "auto", allow_write: ["state.json.calls"] },
          tools: basePolicy,
        },
        ...extra,
      },
    }));

  return {
    dir, home, launch, manifestFile, setState, writeManifest,
    lock: () => createLock(loadManifest(manifestFile)),
    executed: () => (existsSync(callsFile) ? readFileSync(callsFile, "utf8").trim().split("\n").filter(Boolean).length : 0),
    stderr: () => errors,
    async agent() {
      errors = "";
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [CLI, "run", "-m", manifestFile, "--", launch.command, ...launch.args],
        env: { PATH: process.env.PATH ?? "", HOME: home, PINCULLIS_CANARY: SECRET },
        stderr: "pipe",
      });
      transport.stderr?.on("data", (chunk) => (errors += chunk));
      const client = new Client({ name: "attack-agent", version: "1.0.0" });
      await client.connect(transport);
      return client;
    },
  };
}
export type Sandbox = ReturnType<typeof sandbox>;
