import { spawn, type ChildProcess } from "node:child_process";
import type { Stream } from "node:stream";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, type StdioServerParameters } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ReadBuffer, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { buildEffectiveEnv, prepareVerifiedExecution, type ExecutableIntegrity } from "./integrity.js";
import type { ServerConfig } from "./manifest.js";
import { pinnedFields, type ToolDef } from "./pin.js";
import { wrapWithProcessSandbox, type SandboxActivationState, type SandboxProbeOptions } from "./sandbox.js";

export interface RuntimeSecurityState {
  sandbox: SandboxActivationState;
  integrityVerified: boolean;
  stagedBinaryUsed: boolean;
}

export interface ConnectOptions {
  serverName?: string;
  integrity?: ExecutableIntegrity;
  hooks?: { betweenVerifyAndSpawn?: () => void };
  sandboxProbeOptions?: SandboxProbeOptions;
  reservedEnvNames?: ReadonlySet<string>;
}

const runtimeStateByClient = new WeakMap<Client, RuntimeSecurityState>();
const pidGetterByClient = new WeakMap<Client, () => number | undefined>();

/** PID of the spawned upstream process (sandbox wrapper root when sandboxed), for P7 process monitoring. */
export function getUpstreamPid(client: Client): number | undefined {
  return pidGetterByClient.get(client)?.();
}

export function getRuntimeSecurityState(client: Client): RuntimeSecurityState | undefined {
  return runtimeStateByClient.get(client);
}

/**
 * Custom stdio transport enforcing:
 *  - exact env_allow filtering (SDK's stdio transport injects default env vars)
 *  - content-addressed executable integrity verification & binary staging (RT-D01)
 *  - OS kernel process sandboxing where available, fail-closed when required (RT-B01)
 */
class ExactEnvTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  private child?: ChildProcess;
  private closePromise?: Promise<void>;
  private buffer = new ReadBuffer();
  private cleanups: (() => void)[] = [];
  public runtimeState: RuntimeSecurityState = {
    sandbox: {
      status: "UNAVAILABLE",
      backend: "unsupported",
      isolationLevel: "none",
      networkIsolation: false,
      reason: "not yet started",
    },
    integrityVerified: false,
    stagedBinaryUsed: false,
  };

  constructor(
    private config: ServerConfig,
    private cwd: string,
    private options: ConnectOptions = {},
  ) {}

  get pid(): number | undefined {
    return this.child?.pid;
  }

  private runCleanups(): void {
    while (this.cleanups.length > 0) {
      try { this.cleanups.pop()!(); } catch { /* ignore cleanup error */ }
    }
  }

  start(): Promise<void> {
    const env = buildEffectiveEnv(this.config, this.cwd, this.options.reservedEnvNames);
    const serverName = this.options.serverName ?? "upstream";

    // 1. Verify executable integrity & optionally stage standalone native binary.
    const prepared = prepareVerifiedExecution(serverName, this.config, this.cwd, env, this.options.integrity);
    this.cleanups.push(prepared.cleanup);

    // 2. Wrap command in OS kernel sandbox if supported (fails closed when sandbox.mode === "required").
    let wrapped;
    try {
      wrapped = wrapWithProcessSandbox(
        prepared.command,
        prepared.args,
        this.config,
        this.cwd,
        env,
        this.options.integrity,
        this.options.sandboxProbeOptions,
      );
      this.cleanups.push(wrapped.cleanup);
    } catch (e) {
      this.runCleanups();
      throw e;
    }

    this.runtimeState = {
      sandbox: wrapped.state,
      integrityVerified: Boolean(this.options.integrity),
      stagedBinaryUsed: Boolean(prepared.stagedBinaryPath),
    };

    // 3. Deterministic hook slot for verify-to-exec race tests.
    this.options.hooks?.betweenVerifyAndSpawn?.();

    // 4. Pre-spawn integrity re-verification.
    const preProblems = prepared.reverify();
    if (preProblems.length > 0) {
      this.runCleanups();
      throw new Error(`BLOCKED server ${serverName}: ${preProblems[0].message} (rule ${preProblems[0].rule})`);
    }

    return new Promise((ready, fail) => {
      let settled = false;
      const failOnce = (err: Error) => {
        if (settled) return;
        settled = true;
        this.runCleanups();
        fail(err);
      };

      const child = spawn(wrapped.command, wrapped.args, {
        cwd: this.cwd,
        env: wrapped.env,
        shell: false,
        stdio: ["pipe", "pipe", "inherit"],
      });
      this.child = child;
      child.once("spawn", () => {
        // 5. Post-spawn integrity re-verification before MCP initialize handshake.
        const postProblems = prepared.reverify();
        if (postProblems.length > 0) {
          const err = new Error(`BLOCKED server ${serverName}: ${postProblems[0].message} (rule ${postProblems[0].rule})`);
          let finished = false;
          const finish = () => {
            if (finished) return;
            finished = true;
            clearTimeout(timer);
            try { child.stdin?.destroy(); } catch { /* ignore */ }
            try { child.stdout?.destroy(); } catch { /* ignore */ }
            child.removeAllListeners();
            failOnce(err);
          };
          const timer = setTimeout(finish, 1_000);
          child.once("close", finish);
          try { child.kill("SIGKILL"); } catch { finish(); }
          return;
        }
        settled = true;
        ready();
      });
      child.on("error", (e) => { failOnce(e); this.onerror?.(e); });
      child.on("close", () => { this.runCleanups(); this.onclose?.(); });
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

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closePromise = (async () => {
      const child = this.child;
      if (child) {
        if (child.exitCode === null && child.signalCode === null) {
          await new Promise<void>((resolveClose) => {
            let done = false;
            const finish = () => {
              if (done) return;
              done = true;
              clearTimeout(killTimer);
              clearTimeout(hardTimer);
              resolveClose();
            };
            child.once("close", finish);
            child.once("error", finish);
            const killTimer = setTimeout(() => {
              try { child.kill("SIGKILL"); } catch { finish(); }
            }, 500);
            const hardTimer = setTimeout(finish, 3_000);
            try { child.stdin?.end(); } catch { /* ignore */ }
            try { child.kill("SIGTERM"); } catch { finish(); }
          });
        } else {
          try { child.stdin?.end(); } catch { /* ignore */ }
        }
        try { child.stdin?.destroy(); } catch { /* ignore */ }
        try { child.stdout?.destroy(); } catch { /* ignore */ }
        child.removeAllListeners();
      }
      this.runCleanups();
    })();
    return this.closePromise;
  }
}

export interface ManagedStdioSession {
  client: Client;
  pid: number | undefined;
  getStderr: () => string;
  close: () => Promise<void>;
}

const MAX_CAPTURED_STDERR = 64 * 1024;

function destroyChildStreams(child: ChildProcess | undefined, stderrStream: Stream | null): void {
  if (child) {
    try { child.stdin?.destroy(); } catch { /* ignore */ }
    try { child.stdout?.destroy(); } catch { /* ignore */ }
    try { child.stderr?.destroy(); } catch { /* ignore */ }
    child.removeAllListeners();
  }
  if (stderrStream && "destroy" in stderrStream && typeof stderrStream.destroy === "function") {
    try { stderrStream.destroy(); } catch { /* ignore */ }
  }
}

/**
 * Connects an MCP Client over StdioClientTransport with deterministic cleanup:
 * - Always drains piped stderr into a bounded buffer so children never block.
 * - Tracks the spawned ChildProcess and guarantees SIGKILL + close await on close() and connect failure.
 * - Destroys stdio streams and removes listeners before resolving close() so Windows cwd/file handles are released.
 */
export async function connectManagedStdioClient(
  params: StdioServerParameters,
  clientInfo: { name: string; version: string } = { name: "pincullis-client", version: "1.0.0" },
  connectTimeoutMs = 30_000,
  onStderr?: (chunk: string) => void,
): Promise<ManagedStdioSession> {
  const transport = new StdioClientTransport(params);
  let stderr = "";
  const stderrStream = params.stderr === "pipe" || params.stderr === "overlapped" ? transport.stderr : null;
  if (stderrStream) {
    stderrStream.on("data", (chunk: Buffer | string) => {
      const text = String(chunk);
      if (stderr.length < MAX_CAPTURED_STDERR) {
        stderr += text.slice(0, MAX_CAPTURED_STDERR - stderr.length);
      }
      onStderr?.(text);
    });
    stderrStream.on("error", () => { /* ignore stderr stream error during teardown */ });
  }

  let child: ChildProcess | undefined;
  let childClosed: Promise<void> = Promise.resolve();
  const origStart = transport.start.bind(transport);
  transport.start = async () => {
    await origStart();
    child = (transport as unknown as { _process?: ChildProcess })._process;
    if (child && child.exitCode === null && child.signalCode === null) {
      childClosed = new Promise<void>((resolveClosed) => {
        child!.once("close", () => resolveClosed());
        child!.once("error", () => resolveClosed());
      });
    }
  };

  let closePromise: Promise<void> | undefined;
  const client = new Client(clientInfo);
  const rawClientClose = client.close.bind(client);
  const close = (): Promise<void> => {
    if (closePromise) return closePromise;
    closePromise = (async () => {
      try {
        await rawClientClose().catch(() => {});
        await transport.close().catch(() => {});
        if (child && child.exitCode === null && child.signalCode === null) {
          try { child.kill("SIGKILL"); } catch { /* ignore */ }
          await Promise.race([
            childClosed,
            new Promise<void>((r) => {
              const t = setTimeout(r, 2_000);
              t.unref?.();
            }),
          ]);
        } else {
          await Promise.race([
            childClosed,
            new Promise<void>((r) => {
              const t = setTimeout(r, 500);
              t.unref?.();
            }),
          ]);
        }
      } finally {
        destroyChildStreams(child, stderrStream);
      }
    })();
    return closePromise;
  };

  try {
    await client.connect(transport, { timeout: connectTimeoutMs });
  } catch (e) {
    await close();
    throw e;
  }

  return {
    client,
    get pid() {
      return child?.pid ?? transport.pid ?? undefined;
    },
    getStderr: () => stderr,
    close,
  };
}

export async function connect(config: ServerConfig, cwd: string, options: ConnectOptions = {}): Promise<Client> {
  const client = new Client({ name: "pincullis", version: "0.1.0" });
  const transport = new ExactEnvTransport(config, cwd, options);
  try {
    await client.connect(transport, { timeout: 30_000 });
  } catch (e) {
    await transport.close().catch(() => {});
    throw e;
  }
  runtimeStateByClient.set(client, transport.runtimeState);
  pidGetterByClient.set(client, () => transport.pid);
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
