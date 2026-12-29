export interface IpcLifecycleStatus {
  state:
    | "UNINITIALIZED"
    | "INITIALIZING"
    | "READY"
    | "DEGRADED"
    | "FAILED"
    | "SHUTTING_DOWN"
    | "STOPPED";
  ready: boolean;
  initializing: boolean;
  error: { code: string; message: string; at: string } | null;
  initStartedAt?: string | null;
  readyAt?: string | null;
  restartCount?: number;
  inFlightCount?: number;
  requestCount?: number;
  errorCount?: number;
  allowedMethodCount?: number;
}

export interface PincullisDesktopBridge {
  getStatus?: () => Promise<IpcLifecycleStatus>;
  reinitialize?: () => Promise<IpcLifecycleStatus>;
  invoke(method: string, params?: unknown): Promise<unknown>;
}

declare global {
  interface Window {
    pincullisApi?: PincullisDesktopBridge;
  }
}

function getSessionToken(): string {
  const meta = document.querySelector('meta[name="pincullis-session-token"]');
  return meta?.getAttribute("content") ?? "";
}

/**
 * Checks whether the Electron IPC backend dispatcher (or loopback HTTP server) is ready.
 * Never fabricates readiness if the bridge is unavailable.
 */
export async function getLifecycleStatus(): Promise<IpcLifecycleStatus> {
  if (window.pincullisApi && typeof window.pincullisApi.getStatus === "function") {
    return await window.pincullisApi.getStatus();
  }
  if (window.pincullisApi && typeof window.pincullisApi.invoke === "function") {
    try {
      await window.pincullisApi.invoke("getApplicationInfo");
      return { state: "READY", ready: true, initializing: false, error: null };
    } catch (e) {
      return {
        state: "FAILED",
        ready: false,
        initializing: false,
        error: {
          code: "DISPATCHER_UNAVAILABLE",
          message: e instanceof Error ? e.message : String(e),
          at: new Date().toISOString(),
        },
      };
    }
  }
  // Loopback HTTP server mode (`pincullis desktop`)
  try {
    const token = getSessionToken();
    const res = await fetch("/api/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ method: "getApplicationInfo" }),
    });
    if (res.ok) return { state: "READY", ready: true, initializing: false, error: null };
    return {
      state: "FAILED",
      ready: false,
      initializing: false,
      error: { code: "BACKEND_NOT_READY", message: `HTTP backend returned ${res.status}`, at: new Date().toISOString() },
    };
  } catch (e) {
    return {
      state: "FAILED",
      ready: false,
      initializing: false,
      error: {
        code: "DISPATCHER_UNAVAILABLE",
        message: e instanceof Error ? e.message : String(e),
        at: new Date().toISOString(),
      },
    };
  }
}

export async function reinitializeBackend(): Promise<IpcLifecycleStatus> {
  if (window.pincullisApi && typeof window.pincullisApi.reinitialize === "function") {
    return await window.pincullisApi.reinitialize();
  }
  return getLifecycleStatus();
}

/**
 * Invokes a typed backend management method via Electron contextBridge IPC when running
 * inside Pincullis Desktop, or via the authenticated loopback-only HTTP RPC endpoint
 * when launched with `pincullis desktop`.
 */
export async function callBackend<T>(method: string, params?: unknown): Promise<T> {
  if (window.pincullisApi && typeof window.pincullisApi.invoke === "function") {
    return (await window.pincullisApi.invoke(method, params)) as T;
  }
  const token = getSessionToken();
  const res = await fetch("/api/rpc", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ method, params }),
  });
  const data = (await res.json()) as { ok?: boolean; result?: T; error?: { message?: string } };
  if (!res.ok || !data.ok) {
    throw new Error(data.error?.message ?? `RPC "${method}" failed (${res.status})`);
  }
  return data.result as T;
}
