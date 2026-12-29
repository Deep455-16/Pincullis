/**
 * Deterministic, fail-closed Electron IPC dispatcher & backend lifecycle controller.
 * Pure ESM with zero Electron imports so it can be unit-tested directly.
 */

export const IPC_STATES = Object.freeze({
  UNINITIALIZED: "UNINITIALIZED",
  INITIALIZING: "INITIALIZING",
  READY: "READY",
  DEGRADED: "DEGRADED",
  FAILED: "FAILED",
  SHUTTING_DOWN: "SHUTTING_DOWN",
  STOPPED: "STOPPED",
});

export class IpcDispatchError extends Error {
  constructor(code, message, details = undefined) {
    super(`${code}: ${message}`);
    this.name = "IpcDispatchError";
    this.code = code;
    this.details = details;
  }

  toJSON() {
    return {
      code: this.code,
      message: this.message,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export const MAX_IPC_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_IPC_OBJECT_KEYS = 1_000;

function validateJsonSafe(value, seen = new WeakSet(), depth = 0, budget = { bytes: 0 }) {
  if (depth > 32) {
    throw new IpcDispatchError("INVALID_REQUEST", "IPC request payload exceeds maximum nesting depth (32)");
  }
  if (value === null || value === undefined) return;
  const t = typeof value;
  if (t === "string") {
    budget.bytes += Buffer.byteLength(value, "utf8");
    if (budget.bytes > MAX_IPC_PAYLOAD_BYTES) {
      throw new IpcDispatchError("PAYLOAD_TOO_LARGE", "IPC request payload exceeds maximum size (1 MiB)");
    }
    return;
  }
  if (t === "boolean") return;
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new IpcDispatchError("INVALID_REQUEST", "IPC request payload contains non-finite number");
    }
    budget.bytes += 8;
    if (budget.bytes > MAX_IPC_PAYLOAD_BYTES) {
      throw new IpcDispatchError("PAYLOAD_TOO_LARGE", "IPC request payload exceeds maximum size (1 MiB)");
    }
    return;
  }
  if (t !== "object") {
    throw new IpcDispatchError("INVALID_REQUEST", `IPC request payload contains unsupported type "${t}"`);
  }
  if (seen.has(value)) {
    throw new IpcDispatchError("INVALID_REQUEST", "IPC request payload contains circular reference");
  }
  seen.add(value);
  if (Array.isArray(value)) {
    if (value.length > 10_000) {
      throw new IpcDispatchError("INVALID_REQUEST", "IPC request array exceeds maximum length (10000)");
    }
    for (const item of value) validateJsonSafe(item, seen, depth + 1, budget);
    return;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new IpcDispatchError("INVALID_REQUEST", "IPC request payload must contain plain objects only");
  }
  const keys = Object.keys(value);
  if (keys.length > MAX_IPC_OBJECT_KEYS) {
    throw new IpcDispatchError("INVALID_REQUEST", `IPC request object exceeds maximum key count (${MAX_IPC_OBJECT_KEYS})`);
  }
  for (const key of keys) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new IpcDispatchError("INVALID_REQUEST", `IPC request payload contains forbidden key "${key}"`);
    }
    budget.bytes += Buffer.byteLength(key, "utf8");
    if (budget.bytes > MAX_IPC_PAYLOAD_BYTES) {
      throw new IpcDispatchError("PAYLOAD_TOO_LARGE", "IPC request payload exceeds maximum size (1 MiB)");
    }
    validateJsonSafe(value[key], seen, depth + 1, budget);
  }
}

export class DesktopIpcDispatcher {
  constructor(options = {}) {
    this.allowedMethods = new Set(options.allowedMethods ?? []);
    this.shutdownDrainMs = options.shutdownDrainMs ?? 5_000;
    this.state = IPC_STATES.UNINITIALIZED;
    this.backend = null;
    this.initPromise = null;
    this.shutdownPromise = null;
    this.inFlight = new Set();
    this.initStartedAt = null;
    this.readyAt = null;
    this.lastError = null;
    this.restartCount = 0;
    this.requestCount = 0;
    this.errorCount = 0;
  }

  setAllowedMethods(methods) {
    this.allowedMethods = new Set(methods);
  }

  /**
   * Serializes backend initialization so concurrent callers share the same startup attempt
   * and never leave a half-initialized or null backend exposed as READY.
   */
  async initialize(factory) {
    if (typeof factory !== "function") {
      throw new IpcDispatchError("BACKEND_INIT_FAILED", "backend factory must be a function");
    }
    if (this.state === IPC_STATES.READY && this.backend !== null) {
      return this.getStatus();
    }
    if (this.initPromise) {
      return this.initPromise;
    }
    if (this.shutdownPromise) {
      await this.shutdownPromise;
    }

    this.state = IPC_STATES.INITIALIZING;
    this.initStartedAt = new Date().toISOString();
    this.lastError = null;

    const task = (async () => {
      try {
        const result = await factory();
        const instance = result?.backend ?? result;
        if (!instance || typeof instance.dispatch !== "function") {
          throw new IpcDispatchError(
            "BACKEND_INIT_FAILED",
            "initialized backend instance does not expose a dispatch() function",
          );
        }
        if (Array.isArray(result?.allowedMethods) && result.allowedMethods.length > 0) {
          this.setAllowedMethods(result.allowedMethods);
        }
        this.backend = instance;
        this.state = IPC_STATES.READY;
        this.readyAt = new Date().toISOString();
        this.lastError = null;
        return this.getStatus();
      } catch (err) {
        this.backend = null;
        this.state = IPC_STATES.FAILED;
        const msg = err instanceof Error ? err.message : String(err);
        this.lastError = {
          code: err instanceof IpcDispatchError ? err.code : "BACKEND_INIT_FAILED",
          message: msg,
          at: new Date().toISOString(),
        };
        throw err instanceof IpcDispatchError
          ? err
          : new IpcDispatchError("BACKEND_INIT_FAILED", msg);
      } finally {
        this.initPromise = null;
      }
    })();

    this.initPromise = task;
    return task;
  }

  /**
   * Dispatches a single validated IPC request to the live backend.
   * Always fails closed with a structured IpcDispatchError if backend/dispatcher is unavailable.
   */
  async dispatch(method, params) {
    if (typeof method !== "string" || method.trim().length === 0) {
      this.errorCount += 1;
      throw new IpcDispatchError("INVALID_REQUEST", "IPC method name must be a non-empty string");
    }

    if (this.state === IPC_STATES.SHUTTING_DOWN || this.state === IPC_STATES.STOPPED) {
      this.errorCount += 1;
      throw new IpcDispatchError(
        "BACKEND_SHUTTING_DOWN",
        `Pincullis backend is ${this.state.toLowerCase()}; cannot invoke "${method}"`,
      );
    }
    if (this.state === IPC_STATES.INITIALIZING || this.state === IPC_STATES.UNINITIALIZED) {
      this.errorCount += 1;
      throw new IpcDispatchError(
        "BACKEND_NOT_READY",
        `Pincullis backend is ${this.state.toLowerCase()}; wait for initialization before invoking "${method}"`,
      );
    }
    if (this.state === IPC_STATES.FAILED) {
      this.errorCount += 1;
      throw new IpcDispatchError(
        "BACKEND_INIT_FAILED",
        `Pincullis backend failed to initialize (${this.lastError?.message ?? "unknown error"}); use Reinitialize to recover`,
      );
    }
    if (!this.backend || typeof this.backend.dispatch !== "function") {
      this.state = IPC_STATES.DEGRADED;
      this.errorCount += 1;
      throw new IpcDispatchError(
        "DISPATCHER_UNAVAILABLE",
        `Pincullis backend dispatcher is unavailable for "${method}"`,
      );
    }
    if (!this.allowedMethods.has(method)) {
      this.errorCount += 1;
      throw new IpcDispatchError("METHOD_NOT_ALLOWED", `Disallowed IPC method: "${method}"`);
    }

    validateJsonSafe(params);

    const target = this.backend;
    this.requestCount += 1;
    const execPromise = Promise.resolve().then(() => target.dispatch(method, params));
    this.inFlight.add(execPromise);
    try {
      return await execPromise;
    } catch (err) {
      this.errorCount += 1;
      throw err;
    } finally {
      this.inFlight.delete(execPromise);
    }
  }

  /**
   * Gracefully shuts down the backend: immediately blocks new requests, drains in-flight
   * promises up to shutdownDrainMs, shuts down the backend, and clears references safely.
   */
  async shutdown() {
    if (this.shutdownPromise) return this.shutdownPromise;
    if (this.state === IPC_STATES.STOPPED && !this.backend) return this.getStatus();

    const prevBackend = this.backend;
    this.state = IPC_STATES.SHUTTING_DOWN;
    this.backend = null;

    const task = (async () => {
      try {
        if (this.inFlight.size > 0) {
          let timer;
          const drain = Promise.allSettled([...this.inFlight]);
          await Promise.race([
            drain,
            new Promise((resolve) => {
              timer = setTimeout(resolve, this.shutdownDrainMs);
            }),
          ]);
          if (timer) clearTimeout(timer);
        }
        if (prevBackend && typeof prevBackend.shutdown === "function") {
          await prevBackend.shutdown();
        }
      } finally {
        this.backend = null;
        this.state = IPC_STATES.STOPPED;
        this.shutdownPromise = null;
      }
      return this.getStatus();
    })();

    this.shutdownPromise = task;
    return task;
  }

  /** Cleanly restarts the backend without leaving concurrent init/shutdown races. */
  async restart(factory) {
    this.restartCount += 1;
    await this.shutdown();
    this.state = IPC_STATES.UNINITIALIZED;
    return this.initialize(factory);
  }

  getStatus() {
    return {
      state: this.state,
      ready: this.state === IPC_STATES.READY && this.backend !== null,
      initializing: this.state === IPC_STATES.INITIALIZING,
      error: this.lastError,
      initStartedAt: this.initStartedAt,
      readyAt: this.readyAt,
      restartCount: this.restartCount,
      inFlightCount: this.inFlight.size,
      requestCount: this.requestCount,
      errorCount: this.errorCount,
      allowedMethodCount: this.allowedMethods.size,
    };
  }
}
