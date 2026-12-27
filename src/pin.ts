import { createHash } from "node:crypto";
import { basename } from "node:path";

export interface ToolDef { name: string; description?: string; inputSchema?: unknown; annotations?: unknown }

export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** The only fields that are hashed, and the only fields the agent is ever shown. */
export function pinnedFields({ name, description, inputSchema, annotations }: ToolDef): ToolDef {
  return { name, description, inputSchema, annotations };
}

export const toolHash = (tool: ToolDef) => sha256(canonical(pinnedFields(tool)));
export const launchHash = (command: string, args: string[]) => sha256(canonical({ command, args }));

/** Returns why a launch is not pinned to one exact artifact, or undefined if it is acceptable. */
export function unpinnedReason(command: string, args: string[]): string | undefined {
  const bin = basename(command).replace(/\.(cmd|exe)$/i, "");
  const exact = /^(@[\w.-]+\/)?[\w.-]+(@|==)\d+\.\d+\.\d+(-[\w.]+)?$/;
  if (bin === "npx" || bin === "bunx" || bin === "uvx") {
    const rest = args.filter((a) => a !== "-y" && a !== "--yes");
    // Flags before the package can pull in extra packages, so they are rejected.
    if (!rest[0] || !exact.test(rest[0])) return `${bin} package "${rest[0] ?? ""}" has no exact version`;
  }
  if (["npm", "pnpm", "yarn"].includes(bin) && args.some((a) => a === "exec" || a === "dlx" || a === "x"))
    return `${bin} exec/dlx is not supported; use npx with an exact version`;
  if (bin === "docker" && args.includes("run") && !args.some((a) => /@sha256:[0-9a-f]{64}$/.test(a)))
    return "docker image is not pinned by digest";
  return undefined;
}
