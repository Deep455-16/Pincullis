export interface PincullisDesktopBridge {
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
