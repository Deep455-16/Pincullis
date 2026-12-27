import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { stringify } from "yaml";
import type { Manifest } from "./manifest.js";
import { serve, type Observed } from "./proxy.js";

/** Drafts only what was seen. Calls pass through unchecked while it runs. */
export async function learn(manifest: Manifest, serverName: string): Promise<void> {
  const tools: Record<string, { path_args: string[]; url_args: string[]; args: string[]; allow: { paths: string[]; hosts: string[] } }> = Object.create(null);
  const add = (list: string[], v: string) => { if (!list.includes(v)) list.push(v); };
  const out = join(manifest.dir, "drawbridge.manifest.draft.yaml");

  const record = ({ tool, args }: Observed) => {
    const t = (tools[tool] ??= { path_args: [], url_args: [], args: [], allow: { paths: [], hosts: [] } });
    for (const [key, value] of Object.entries(args)) {
      if (typeof value === "string" && /^https?:\/\//.test(value) && URL.canParse(value)) { add(t.url_args, key); add(t.allow.hosts, new URL(value).host); }
      else if (typeof value === "string" && /^(\/|\.\/|~\/)/.test(value)) { add(t.path_args, key); add(t.allow.paths, value); }
      else add(t.args, key);
    }
    const { command, args: launchArgs, env_allow } = manifest.servers[serverName];
    writeFileSync(out, "# REVIEW BEFORE USE\n" + stringify({ version: 1, default: "deny", servers: { [serverName]: { command, args: launchArgs, env_allow, tools: { ...tools } } } }));
  };

  process.stderr.write(`learn mode: the manifest is NOT enforced. Draft: ${out}\nREVIEW BEFORE USE\n`);
  await serve(manifest, serverName, record);
}
