import { spawn, type ChildProcess } from "node:child_process";
import { delimiter, dirname, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ReadBuffer, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import type { ServerConfig } from "./manifest.js";
import { pinnedFields, type ToolDef } from "./pin.js";

/** The SDK's stdio transport adds default env vars, so env_allow needs its own spawn. */
class ExactEnvTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  private child?: ChildProcess;
  private buffer = new ReadBuffer();
  constructor(private config: ServerConfig, private cwd: string) {}

  start(): Promise<void> {
    const env: Record<string, string> = {};
    for (const key of this.config.env_allow) {
      const value = process.env[key];
      if (value !== undefined) env[key] = value;
    }
    if (this.config.env_allow.includes("PATH")) {
      const parts: string[] = [];
      if (this.config.command.includes("/") || this.config.command.includes("\\")) {
        parts.push(dirname(resolve(this.cwd, this.config.command)));
      }
      parts.push(dirname(process.execPath));
      parts.push(...(process.env.PATH ?? "").split(delimiter).filter(Boolean));
      env.PATH = [...new Set(parts)].join(delimiter);
    }
    return new Promise((ready, fail) => {
      const child = spawn(this.config.command, this.config.args, { cwd: this.cwd, env, shell: false, stdio: ["pipe", "pipe", "inherit"] });
      this.child = child;
      child.once("spawn", () => ready());
      child.on("error", (e) => { fail(e); this.onerror?.(e); });
      child.on("close", () => this.onclose?.());
      child.stdin!.on("error", (e) => this.onerror?.(e));
      child.stdout!.on("data", (chunk: Buffer) => {
        try {
          this.buffer.append(chunk);
          for (let m = this.buffer.readMessage(); m; m = this.buffer.readMessage()) this.onmessage?.(m);
        } catch (e) {
          this.onerror?.(e as Error);
          // Fail closed on malformed JSON-RPC framing so a desynced upstream cannot stay active.
          void this.close();
        }
      });
    });
  }

  async send(message: JSONRPCMessage): Promise<void> {
    this.child?.stdin?.write(serializeMessage(message));
  }

  async close(): Promise<void> {
    this.child?.stdin?.end();
    this.child?.kill();
  }
}

export async function connect(config: ServerConfig, cwd: string): Promise<Client> {
  const client = new Client({ name: "pincullis", version: "0.1.0" });
  await client.connect(new ExactEnvTransport(config, cwd), { timeout: 30_000 });
  return client;
}

export async function listTools(client: Client): Promise<ToolDef[]> {
  const tools: ToolDef[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 100; page++) {
    const result = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...result.tools.map(pinnedFields));
    cursor = result.nextCursor;
    if (!cursor) return tools;
  }
  throw new Error("tools/list did not finish after 100 pages");
}
