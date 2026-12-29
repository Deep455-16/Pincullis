import { realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse } from "yaml";
import { z } from "zod";
import { detectionConfigSchema } from "./detect.js";
import { safeReadFileNoFollow } from "./safefs.js";
import { p8ConfigSchema, p8ReservedEnvNames } from "./p8.js";
import { p9ConfigSchema, p9ReservedEnvNames } from "./p9.js";
import { semanticPolicySchema } from "./p12/semantic.js";
import { responseInspectionSchema } from "./p12/response-inspector.js";
import { p10ConfigSchema, p10ReservedEnvNames } from "./p10.js";

const scope = z.strictObject({ paths: z.array(z.string()).default([]), hosts: z.array(z.string()).default([]) });

const argRuleSchema = z.strictObject({
  type: z.enum(["string", "number", "boolean", "array", "object"]).optional(),
  max_length: z.number().int().positive().max(1_048_576).optional(),
  max_depth: z.number().int().positive().max(16).optional(),
  pattern: z.string().optional(),
  deny_patterns: z.array(z.string()).optional(),
});

const sandboxConfigSchema = z.strictObject({
  mode: z.enum(["auto", "required", "off"]).default("auto"),
  network: z.enum(["auto", "allow", "deny"]).default("auto"),
  allow_read: z.array(z.string()).default([]),
  allow_write: z.array(z.string()).default([]),
  deny_read: z.array(z.string()).default([]),
});

const toolApprovalSchema = z.strictObject({
  required: z.boolean().default(false),
  timeout_ms: z.number().int().min(1_000).max(300_000).default(30_000),
  reason: z.string().max(256).optional(),
});

const tool = z.strictObject({
  path_args: z.array(z.string()).default([]),
  url_args: z.array(z.string()).default([]),
  args: z.array(z.string()).default([]), // declared free-text/structured args (validated & inspected)
  arg_rules: z.record(z.string(), argRuleSchema).optional(),
  approval: toolApprovalSchema.optional(),
  semantic: semanticPolicySchema.optional(),
  response_inspection: responseInspectionSchema.optional(),
  allow: scope.prefault({}),
  deny: scope.prefault({}),
});

const server = z.strictObject({
  command: z.string(),
  args: z.array(z.string()).default([]),
  env_allow: z.array(z.string()).default([]),
  sandbox: sandboxConfigSchema.optional(),
  response_inspection: responseInspectionSchema.optional(),
  tools: z.record(z.string(), tool).default({}),
});

export const manifestSchema = z.strictObject({
  version: z.literal(1),
  default: z.literal("deny"),
  servers: z.record(z.string(), server),
  detection: detectionConfigSchema.optional(),
  p8: p8ConfigSchema.optional(),
  p9: p9ConfigSchema.optional(),
  p10: p10ConfigSchema.optional(),
});

export type ArgRule = z.infer<typeof argRuleSchema>;
export type SandboxConfig = z.infer<typeof sandboxConfigSchema>;
export type ToolPolicy = z.infer<typeof tool>;
export type ServerConfig = z.infer<typeof server>;
export type Manifest = z.infer<typeof manifestSchema> & { dir: string; file: string };

export function loadManifest(file: string): Manifest {
  const resolved = resolve(file);
  const raw = safeReadFileNoFollow(resolved, { allowDarwinSystemRoots: true });
  const manifest = manifestSchema.parse(parse(raw));
  if (manifest.p8) {
    const reserved = p8ReservedEnvNames(manifest.p8);
    for (const [serverName, serverConfig] of Object.entries(manifest.servers)) {
      const conflict = serverConfig.env_allow.find((name) => reserved.has(name));
      if (conflict) throw new Error(`server ${serverName} env_allow conflicts with reserved P8 environment variable ${conflict}`);
    }
  }
  if (manifest.p9) {
    const reservedP9 = p9ReservedEnvNames(manifest.p9);
    for (const [serverName, serverConfig] of Object.entries(manifest.servers)) {
      const conflict = serverConfig.env_allow.find((name) => reservedP9.has(name));
      if (conflict) throw new Error(`server ${serverName} env_allow conflicts with reserved P9 environment variable ${conflict}`);
    }
  }
  if (manifest.p10) {
    const reservedP10 = p10ReservedEnvNames(manifest.p10);
    for (const [serverName, serverConfig] of Object.entries(manifest.servers)) {
      const conflict = serverConfig.env_allow.find((name) => reservedP10.has(name));
      if (conflict) throw new Error(`server ${serverName} env_allow conflicts with reserved P10 environment variable ${conflict}`);
    }
  }
  // Relative paths and server launches resolve against the manifest's folder.
  const full = realpathSync(resolved);
  return { ...manifest, dir: dirname(full), file: full };
}
