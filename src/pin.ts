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

const DOCKER_VALUE_FLAGS = new Set([
  "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
  "-w", "--workdir", "-u", "--user", "--name", "--network", "--net",
  "--entrypoint", "--platform", "--hostname", "-h", "--label", "-l",
  "--add-host", "--cpus", "--memory", "-m",
]);

function containerImageArg(args: string[]): string | undefined {
  const runIdx = args.indexOf("run");
  if (runIdx < 0) return undefined;
  for (let i = runIdx + 1; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return args[i + 1];
    if (DOCKER_VALUE_FLAGS.has(a)) { i++; continue; }
    if (a.startsWith("-")) continue;
    return a;
  }
  return undefined;
}

/** Returns why a launch is not pinned to one exact artifact, or undefined if it is acceptable. */
export function unpinnedReason(command: string, args: string[]): string | undefined {
  const bin = basename(command).replace(/\.(cmd|exe)$/i, "");
  const exact = /^(@[\w.-]+\/)?[\w.-]+(@|==)\d+\.\d+\.\d+(-[\w.]+)?$/;
  if (["sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"].includes(bin)) {
    return `launch uses shell wrapper "${bin}", which permits mutable command execution`;
  }
  if (bin === "npx" || bin === "bunx" || bin === "uvx") {
    const rest = args.filter((a) => a !== "-y" && a !== "--yes");
    // Flags before the package can pull in extra packages, so they are rejected.
    if (!rest[0] || !exact.test(rest[0])) return `${bin} package "${rest[0] ?? ""}" has no exact version`;
    for (let i = 1; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") break;
      if (a === "-c" || a === "--call" || a.startsWith("--call=")) {
        return `${bin} flag "${a}" executes arbitrary shell commands`;
      }
      if (a === "-p" || a === "--package" || a === "--with" || a === "--from") {
        const spec = rest[i + 1] ?? "";
        if (!exact.test(spec)) return `${bin} extra package "${spec}" has no exact version`;
        i++;
        continue;
      }
      for (const prefix of ["--package=", "--with=", "--from="]) {
        if (a.startsWith(prefix)) {
          const spec = a.slice(prefix.length);
          if (!exact.test(spec)) return `${bin} extra package "${spec}" has no exact version`;
        }
      }
    }
  }
  if (["npm", "pnpm", "yarn"].includes(bin) && args.some((a) => a === "exec" || a === "dlx" || a === "x"))
    return `${bin} exec/dlx is not supported; use npx with an exact version`;
  if (["docker", "podman", "nerdctl"].includes(bin) && args.includes("run")) {
    const image = containerImageArg(args);
    if (!image || !/@sha256:[0-9a-f]{64}$/.test(image)) return `${bin} image is not pinned by digest`;
  }
  return undefined;
}
