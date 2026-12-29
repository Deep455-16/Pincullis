import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ALLOWED_DESKTOP_METHODS } from "../src/p12/types.js";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
// @ts-expect-error ESM .mjs module without declarations
import { DesktopIpcDispatcher, IPC_STATES, IpcDispatchError } from "../desktop/electron/ipc-dispatcher.mjs";

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "pc-ipc-")));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe("Electron IPC Dispatcher & Lifecycle (null dispatch bug regression)", () => {
  it("1. rejects IPC call before backend initialization with BACKEND_NOT_READY", async () => {
    const d = new DesktopIpcDispatcher({ allowedMethods: ["getOverview"] });
    await expect(d.dispatch("getOverview", undefined)).rejects.toMatchObject({
      name: "IpcDispatchError",
      code: "BACKEND_NOT_READY",
    });
    expect(d.getStatus().state).toBe(IPC_STATES.UNINITIALIZED);
    expect(d.getStatus().ready).toBe(false);
  });

  it("2. succeeds on IPC call after deterministic backend initialization", async () => {
    const dir = makeTmp();
    const d = new DesktopIpcDispatcher();
    const st = await d.initialize(() => ({
      backend: new PincullisDesktopBackend({ stateDir: dir, home: dir, cwd: dir }),
      allowedMethods: [...ALLOWED_DESKTOP_METHODS],
    }));
    expect(st.state).toBe(IPC_STATES.READY);
    expect(st.ready).toBe(true);

    const info = (await d.dispatch("getApplicationInfo", undefined)) as { name: string };
    expect(info.name).toBe("Pincullis Desktop");

    const gates = (await d.dispatch("evaluateProtectionGates", undefined)) as { globalState: string };
    expect(gates.globalState).toBeTruthy();

    await d.shutdown();
  });

  it("3. surfaces structured BACKEND_INIT_FAILED when backend initialization throws", async () => {
    const d = new DesktopIpcDispatcher({ allowedMethods: ["getOverview"] });
    await expect(
      d.initialize(async () => {
        throw new Error("corrupt engine module");
      }),
    ).rejects.toMatchObject({ code: "BACKEND_INIT_FAILED" });
    expect(d.getStatus().state).toBe(IPC_STATES.FAILED);
    expect(d.getStatus().error?.message).toContain("corrupt engine module");

    await expect(d.dispatch("getOverview", undefined)).rejects.toMatchObject({ code: "BACKEND_INIT_FAILED" });
  });

  it("4. fails closed with DISPATCHER_UNAVAILABLE if backend reference becomes null unexpectedly", async () => {
    const d = new DesktopIpcDispatcher({ allowedMethods: ["getOverview"] });
    await d.initialize(() => ({
      backend: { dispatch: async () => ({ ok: true }) },
      allowedMethods: ["getOverview"],
    }));
    // Simulate unexpected null corruption without shutdown.
    (d as { backend: unknown }).backend = null;
    await expect(d.dispatch("getOverview", undefined)).rejects.toMatchObject({
      code: "DISPATCHER_UNAVAILABLE",
    });
    expect(d.getStatus().state).toBe(IPC_STATES.DEGRADED);
  });

  it("5. rejects malformed IPC requests (non-string method, cycle, __proto__, non-finite number)", async () => {
    const d = new DesktopIpcDispatcher();
    await d.initialize(() => ({
      backend: { dispatch: async () => ({ ok: true }) },
      allowedMethods: ["getOverview"],
    }));

    await expect(d.dispatch(null, {})).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await expect(d.dispatch("", {})).rejects.toMatchObject({ code: "INVALID_REQUEST" });

    const cyc: Record<string, unknown> = {};
    cyc.self = cyc;
    await expect(d.dispatch("getOverview", cyc)).rejects.toMatchObject({ code: "INVALID_REQUEST" });

    const polluted = JSON.parse('{"__proto__":{"polluted":true}}');
    await expect(d.dispatch("getOverview", polluted)).rejects.toMatchObject({ code: "INVALID_REQUEST" });

    await expect(d.dispatch("getOverview", { x: Number.NaN })).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await expect(d.dispatch("getOverview", { fn: () => 1 })).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await d.shutdown();
  });

  it("6. rejects unknown IPC operations with METHOD_NOT_ALLOWED", async () => {
    const d = new DesktopIpcDispatcher();
    await d.initialize(() => ({
      backend: { dispatch: async () => ({ ok: true }) },
      allowedMethods: ["getOverview"],
    }));
    await expect(d.dispatch("execArbitraryShell", { cmd: "id" })).rejects.toMatchObject({
      code: "METHOD_NOT_ALLOWED",
    });
    await d.shutdown();
  });

  it("7. supports clean backend restart and tracks restartCount", async () => {
    let instanceNum = 0;
    const d = new DesktopIpcDispatcher();
    const factory = () => {
      const id = ++instanceNum;
      return {
        backend: { dispatch: async () => ({ id }), shutdown: async () => {} },
        allowedMethods: ["getApplicationInfo"],
      };
    };
    await d.initialize(factory);
    expect(await d.dispatch("getApplicationInfo", undefined)).toEqual({ id: 1 });
    await d.restart(factory);
    expect(d.getStatus().restartCount).toBe(1);
    expect(await d.dispatch("getApplicationInfo", undefined)).toEqual({ id: 2 });
    await d.shutdown();
  });

  it("8. handles simulated BrowserWindow recreation without losing backend readiness", async () => {
    const d = new DesktopIpcDispatcher();
    await d.initialize(() => ({
      backend: { dispatch: async (m: string) => ({ method: m, alive: true }) },
      allowedMethods: ["getOverview"],
    }));
    // Renderer 1 invokes, closes, Renderer 2 invokes against the same live dispatcher.
    expect(await d.dispatch("getOverview", undefined)).toEqual({ method: "getOverview", alive: true });
    expect(d.getStatus().ready).toBe(true);
    expect(await d.dispatch("getOverview", undefined)).toEqual({ method: "getOverview", alive: true });
    await d.shutdown();
  });

  it("9. drains outstanding in-flight request safely on shutdown and blocks new requests", async () => {
    let release!: () => void;
    let shutdownCalled = false;
    const d = new DesktopIpcDispatcher({ shutdownDrainMs: 2_000 });
    await d.initialize(() => ({
      backend: {
        dispatch: () =>
          new Promise((resolve) => {
            release = () => resolve({ drained: true });
          }),
        shutdown: async () => {
          shutdownCalled = true;
        },
      },
      allowedMethods: ["getOverview"],
    }));

    const pending = d.dispatch("getOverview", undefined);
    await new Promise((r) => setTimeout(r, 20));
    const shutPromise = d.shutdown();

    // New call during shutdown is immediately rejected with BACKEND_SHUTTING_DOWN.
    await expect(d.dispatch("getOverview", undefined)).rejects.toMatchObject({
      code: "BACKEND_SHUTTING_DOWN",
    });

    release();
    expect(await pending).toEqual({ drained: true });
    const finalStatus = await shutPromise;
    expect(shutdownCalled).toBe(true);
    expect(finalStatus.state).toBe(IPC_STATES.STOPPED);
    expect(finalStatus.ready).toBe(false);

    // Post-shutdown calls never throw TypeError: Cannot read properties of null.
    await expect(d.dispatch("getOverview", undefined)).rejects.toBeInstanceOf(IpcDispatchError);
  });

  it("10. keeps exact 1:1 IPC method parity across ALLOWED_DESKTOP_METHODS, preload.cjs, and backend.dispatch", async () => {
    const preloadSrc = readFileSync(resolve(process.cwd(), "desktop/electron/preload.cjs"), "utf8");
    const m = preloadSrc.match(/const ALLOWED_METHODS = new Set\(\[([\s\S]*?)\]\);/);
    const preloadMethods = [...(m?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((x) => x[1]).sort();
    const expected = [...ALLOWED_DESKTOP_METHODS].sort();
    expect(preloadMethods).toEqual(expected);

    const backendSrc = readFileSync(resolve(process.cwd(), "src/p12/backend.ts"), "utf8");
    for (const method of ALLOWED_DESKTOP_METHODS) {
      expect(backendSrc).toContain(`case "${method}":`);
    }

    const mainSrc = readFileSync(resolve(process.cwd(), "desktop/electron/main.mjs"), "utf8");
    expect(mainSrc).toContain("DesktopIpcDispatcher");
    expect(mainSrc).not.toContain("return backend.dispatch(");
    expect(mainSrc).toContain("app.exit(0)");
    expect(mainSrc).toContain('win.on("closed"');
    expect(mainSrc).toContain("requestSingleInstanceLock");
  });
});
