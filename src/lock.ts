import { join } from "node:path";
import { z } from "zod";
import {
  buildEffectiveEnv,
  captureExecutableIntegrity,
  executableIntegritySchema,
  verifyExecutableIntegrityStatic,
  type ExecutableIntegrity,
} from "./integrity.js";
import type { Manifest, ServerConfig } from "./manifest.js";
import { canonical, launchHash, toolHash, unpinnedReason, type ToolDef } from "./pin.js";
import { safeAtomicWriteNoFollow, safeReadFileNoFollow } from "./safefs.js";
import { connect, listTools } from "./upstream.js";

const lockedToolSchema = z.object({
  hash: z.string(),
  descriptionPreview: z.string(),
  definition: z.string(),
});

const lockV1Schema = z.object({
  version: z.literal(1),
  createdAt: z.string(),
  servers: z.record(z.string(), z.object({
    command: z.string(),
    args: z.array(z.string()),
    launchHash: z.string(),
    tools: z.record(z.string(), lockedToolSchema),
  })),
});

const lockV2Schema = z.object({
  version: z.literal(2),
  createdAt: z.string(),
  servers: z.record(z.string(), z.object({
    command: z.string(),
    args: z.array(z.string()),
    launchHash: z.string(),
    integrity: executableIntegritySchema,
    tools: z.record(z.string(), lockedToolSchema),
  })),
});

const lockSchema = z.discriminatedUnion("version", [lockV1Schema, lockV2Schema]);

export type LockV1 = z.infer<typeof lockV1Schema>;
export type LockV2 = z.infer<typeof lockV2Schema>;
export type Lock = z.infer<typeof lockSchema>;
export type LockedServer = Lock["servers"][string];
export interface Problem { rule: string; tool: string; message: string }

export const lockPath = (m: Manifest) => join(m.dir, "pincullis.lock.json");

export const readLock = (m: Manifest): Lock =>
  lockSchema.parse(JSON.parse(safeReadFileNoFollow(lockPath(m), { rejectHardlinks: true })));

const printable = (s: string) => s.replace(/[^\x20-\x7e]/g, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);

/** Returns the pinned ExecutableIntegrity for a server when lock is v2, or undefined for legacy v1 locks. */
export function serverIntegrity(lock: Lock, serverName: string): ExecutableIntegrity | undefined {
  if (lock.version !== 2) return undefined;
  if (!Object.hasOwn(lock.servers, serverName)) return undefined;
  return lock.servers[serverName].integrity;
}

/** Name checks across all servers: look-alike characters and two servers claiming one name. */
export function nameProblem(lock: Lock, serverName: string, tool: string): Problem | undefined {
  if (!/^[A-Za-z0-9_.\/-]+$/.test(tool))
    return { rule: "name.non-ascii", tool, message: `tool name "${printable(tool)}" contains look-alike or unusual characters` };
  const other = Object.entries(lock.servers).find(([n, s]) => n !== serverName && Object.keys(s.tools).some((t) => t.toLowerCase() === tool.toLowerCase()));
  if (other) return { rule: "name.shadowing", tool, message: `tool name is also provided by server "${other[0]}"` };
}

/** Compares one live tool with its pin. */
export function checkTool(lock: Lock, serverName: string, live: ToolDef): Problem | undefined {
  const tools = lock.servers[serverName].tools;
  const name = live.name;
  const named = nameProblem(lock, serverName, name);
  if (named) return named;
  if (!Object.hasOwn(tools, name)) return { rule: "lock.unpinned-tool", tool: name, message: "tool is not in the lock (added after approval)" };
  if (tools[name].hash !== toolHash(live))
    return { rule: "lock.definition-changed", tool: name, message: `definition changed since approval\n  - ${printable(tools[name].definition)}\n  + ${printable(canonical(live))}` };
}

export function checkAll(lock: Lock, serverName: string, live: ToolDef[]): Problem[] {
  const problems = live.map((t) => checkTool(lock, serverName, t)).filter((p): p is Problem => !!p);
  const seen = new Set<string>();
  for (const { name } of live) {
    if (seen.has(name)) problems.push({ rule: "name.duplicate", tool: name, message: "server lists this name twice" });
    seen.add(name);
  }
  return problems;
}

async function liveTools(config: ServerConfig, cwd: string, integrity?: ExecutableIntegrity): Promise<ToolDef[]> {
  const client = await connect(config, cwd, { integrity });
  try {
    return await listTools(client);
  } finally {
    await client.close();
  }
}

export async function createLock(manifest: Manifest): Promise<LockV2> {
  const lock: LockV2 = { version: 2, createdAt: new Date().toISOString(), servers: {} };
  for (const [name, config] of Object.entries(manifest.servers)) {
    const reason = unpinnedReason(config.command, config.args);
    if (reason) throw new Error(`BLOCKED server ${name}: ${reason} (rule launch.unpinned)`);
    const env = buildEffectiveEnv(config, manifest.dir);
    const integrity = captureExecutableIntegrity(config, manifest.dir, env);
    const tools = await liveTools(config, manifest.dir, integrity);
    if (new Set(tools.map((t) => t.name)).size !== tools.length) throw new Error(`server ${name} lists a tool name twice`);
    lock.servers[name] = {
      command: config.command,
      args: config.args,
      launchHash: launchHash(config.command, config.args),
      integrity,
      tools: Object.fromEntries(tools.map((t) => [t.name, { hash: toolHash(t), descriptionPreview: printable(t.description ?? "").slice(0, 120), definition: canonical(t) }])),
    };
  }
  for (const [name, server] of Object.entries(lock.servers))
    for (const tool of Object.keys(server.tools)) {
      const problem = nameProblem(lock, name, tool);
      if (problem) throw new Error(`BLOCKED ${tool}: ${problem.message} (rule ${problem.rule})`);
    }
  safeAtomicWriteNoFollow(lockPath(manifest), JSON.stringify(lock, null, 2) + "\n", 0o600, { rejectHardlinks: true });
  return lock;
}

/** Upgrades a legacy version 1 lockfile to version 2 by adding executable integrity pins. */
export function migrateLockV1ToV2(manifest: Manifest): LockV2 {
  const current = readLock(manifest);
  if (current.version === 2) return current;
  const migrated: LockV2 = {
    version: 2,
    createdAt: current.createdAt,
    servers: {},
  };
  for (const [name, lockedServer] of Object.entries(current.servers)) {
    const cfg = manifest.servers[name];
    if (!cfg) {
      throw new Error(`cannot migrate lock entry "${name}": server not present in manifest "${manifest.file}"`);
    }
    const env = buildEffectiveEnv(cfg, manifest.dir);
    const integrity = captureExecutableIntegrity(cfg, manifest.dir, env);
    migrated.servers[name] = {
      command: lockedServer.command,
      args: lockedServer.args,
      launchHash: lockedServer.launchHash,
      integrity,
      tools: lockedServer.tools,
    };
  }
  safeAtomicWriteNoFollow(lockPath(manifest), JSON.stringify(migrated, null, 2) + "\n", 0o600, { rejectHardlinks: true });
  return migrated;
}

export function launchProblem(lock: Lock, name: string, config: ServerConfig, cwd?: string): Problem | undefined {
  const reason = unpinnedReason(config.command, config.args);
  if (reason) return { rule: "launch.unpinned", tool: name, message: reason };
  if (!Object.hasOwn(lock.servers, name) || lock.servers[name].launchHash !== launchHash(config.command, config.args))
    return { rule: "launch.changed", tool: name, message: "launch command does not match the pin" };
  if (lock.version === 2 && cwd) {
    const env = buildEffectiveEnv(config, cwd);
    const intProblems = verifyExecutableIntegrityStatic(name, lock.servers[name].integrity, config, cwd, env);
    if (intProblems.length > 0) return intProblems[0];
  }
}

export async function verifyWithTools(manifest: Manifest): Promise<{ problems: Problem[]; toolsByServer: Record<string, ToolDef[]> }> {
  const lock = readLock(manifest);
  const problems: Problem[] = [];
  const toolsByServer: Record<string, ToolDef[]> = {};
  for (const [name, config] of Object.entries(manifest.servers)) {
    const launch = launchProblem(lock, name, config, manifest.dir);
    if (launch) { problems.push(launch); continue; } // never start an unapproved or mutated launch
    const live = await liveTools(config, manifest.dir, serverIntegrity(lock, name));
    toolsByServer[name] = live;
    problems.push(...checkAll(lock, name, live));
    for (const tool of Object.keys(lock.servers[name].tools))
      if (!live.some((t) => t.name === tool)) problems.push({ rule: "lock.tool-removed", tool, message: "pinned tool is gone" });
  }
  return { problems, toolsByServer };
}

export async function verify(manifest: Manifest): Promise<Problem[]> {
  return (await verifyWithTools(manifest)).problems;
}
