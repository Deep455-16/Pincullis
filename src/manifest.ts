import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse } from "yaml";
import { z } from "zod";

const scope = z.strictObject({ paths: z.array(z.string()).default([]), hosts: z.array(z.string()).default([]) });
const tool = z.strictObject({
  path_args: z.array(z.string()).default([]),
  url_args: z.array(z.string()).default([]),
  args: z.array(z.string()).default([]), // other arguments that may be sent; contents are not checked
  allow: scope.prefault({}),
  deny: scope.prefault({}),
});
const server = z.strictObject({
  command: z.string(),
  args: z.array(z.string()).default([]),
  env_allow: z.array(z.string()).default([]),
  tools: z.record(z.string(), tool).default({}),
});
const schema = z.strictObject({
  version: z.literal(1),
  default: z.literal("deny"),
  servers: z.record(z.string(), server),
});

export type ToolPolicy = z.infer<typeof tool>;
export type ServerConfig = z.infer<typeof server>;
export type Manifest = z.infer<typeof schema> & { dir: string; file: string };

export function loadManifest(file: string): Manifest {
  const manifest = schema.parse(parse(readFileSync(file, "utf8")));
  // Relative paths and server launches resolve against the manifest's folder.
  const full = realpathSync(resolve(file));
  return { ...manifest, dir: dirname(full), file: full };
}
