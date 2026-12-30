import { app, BrowserWindow, ipcMain, Menu, nativeImage, session, Tray } from "electron";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DesktopIpcDispatcher, IpcDispatchError } from "./ipc-dispatcher.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const indexPath = resolve(__dirname, "..", "ui", "index.html");

function normalizeLocalFilePath(filePath) {
  let resolved = resolve(filePath);
  const idx = resolved.toLowerCase().indexOf(".asar");
  try {
    if (idx !== -1 && (resolved[idx + 5] === "/" || resolved[idx + 5] === "\\")) {
      // Canonicalize the real .asar archive on disk (expands Windows 8.3 short paths like RUNNER~1
      // and macOS /var -> /private/var) while preserving the internal archive subpath.
      const archivePart = resolved.slice(0, idx + 5);
      const innerPart = resolved.slice(idx + 5);
      const realArchive = typeof realpathSync.native === "function" ? realpathSync.native(archivePart) : realpathSync(archivePart);
      resolved = realArchive + innerPart;
    } else if (typeof realpathSync.native === "function") {
      resolved = realpathSync.native(resolved);
    } else {
      resolved = realpathSync(resolved);
    }
  } catch {
    // Keep resolved path if filesystem realpath cannot inspect it.
  }
  return process.platform === "win32" ? resolved.replace(/\//g, "\\").toLowerCase() : resolved;
}

const trustedIndexPath = normalizeLocalFilePath(indexPath);

function isTrustedIndexUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.startsWith("file://")) return false;
  const clean = rawUrl.split("#")[0].split("?")[0];
  try {
    return normalizeLocalFilePath(fileURLToPath(clean)) === trustedIndexPath;
  } catch {
    return false;
  }
}

function getArgValue(prefix) {
  const match = process.argv.find((a) => a.startsWith(prefix));
  return match ? match.slice(prefix.length) : undefined;
}

const isSmokeTest = process.argv.includes("--smoke-test");
const smokeOutPath = getArgValue("--smoke-out=");
const customStateDir = getArgValue("--state-dir=");

function resolveEngineRoot() {
  if (app.isPackaged) {
    return join(process.resourcesPath, "engine");
  }
  return resolve(__dirname, "..", "..");
}

function resolveTrayIconPath() {
  const trayPng = resolve(__dirname, "..", "build", "tray-icon.png");
  if (existsSync(trayPng)) return trayPng;
  const appPng = resolve(__dirname, "..", "build", "icon.png");
  if (existsSync(appPng)) return appPng;
  return resolve(__dirname, "..", "build", "icon.svg");
}

async function loadEngine() {
  const engineRoot = resolveEngineRoot();
  const p12Path = join(engineRoot, "dist", "p12.js");
  const cliPath = join(engineRoot, "dist", "cli.js");
  if (!existsSync(p12Path)) {
    throw new Error(`Bundled Pincullis engine module not found: ${p12Path}`);
  }
  if (!existsSync(cliPath)) {
    throw new Error(`Bundled Pincullis CLI entry not found: ${cliPath}`);
  }
  const mod = await import(pathToFileURL(p12Path).href);
  if (typeof mod.PincullisDesktopBackend !== "function" || !Array.isArray(mod.ALLOWED_DESKTOP_METHODS)) {
    throw new Error("Bundled Pincullis engine module is missing PincullisDesktopBackend or ALLOWED_DESKTOP_METHODS");
  }
  return {
    engineRoot,
    p12Path,
    cliPath,
    ALLOWED_DESKTOP_METHODS: mod.ALLOWED_DESKTOP_METHODS,
    PincullisDesktopBackend: mod.PincullisDesktopBackend,
  };
}

let mainWindow = null;
let tray = null;
let isQuitting = false;
let shutdownCompleted = false;
let ipcRegistered = false;
let cachedEngine = null;

const dispatcher = new DesktopIpcDispatcher();

function getStateDirOption() {
  if (customStateDir) {
    const resolved = resolve(customStateDir);
    return { stateDir: resolved, home: isSmokeTest ? resolved : undefined };
  }
  return {};
}

async function initBackend() {
  const engine = cachedEngine ?? (await loadEngine());
  cachedEngine = engine;
  const opts = getStateDirOption();
  return dispatcher.initialize(async () => {
    const instance = new engine.PincullisDesktopBackend({
      cliPath: engine.cliPath,
      ...(opts.stateDir ? { stateDir: opts.stateDir } : {}),
      ...(opts.home ? { home: opts.home } : {}),
    });
    return {
      backend: instance,
      allowedMethods: engine.ALLOWED_DESKTOP_METHODS,
    };
  });
}

async function reinitBackend() {
  const engine = cachedEngine ?? (await loadEngine());
  cachedEngine = engine;
  const opts = getStateDirOption();
  return dispatcher.restart(async () => {
    const instance = new engine.PincullisDesktopBackend({
      cliPath: engine.cliPath,
      ...(opts.stateDir ? { stateDir: opts.stateDir } : {}),
      ...(opts.home ? { home: opts.home } : {}),
    });
    return {
      backend: instance,
      allowedMethods: engine.ALLOWED_DESKTOP_METHODS,
    };
  });
}

function assertTrustedIpcSender(event) {
  const frameUrl = typeof event?.senderFrame?.url === "string" ? event.senderFrame.url : "";
  const isMain = Boolean(
    mainWindow &&
      !mainWindow.isDestroyed() &&
      event?.sender === mainWindow.webContents &&
      event?.senderFrame === event.sender.mainFrame &&
      isTrustedIndexUrl(frameUrl),
  );
  if (!isMain) {
    throw new IpcDispatchError(
      "UNAUTHORIZED_IPC_SENDER",
      `IPC request rejected: untrusted sender frame`,
    );
  }
}

function registerIpcHandlers() {
  if (ipcRegistered) return;
  ipcRegistered = true;

  ipcMain.handle("pincullis:status", async (event) => {
    assertTrustedIpcSender(event);
    return dispatcher.getStatus();
  });

  ipcMain.handle("pincullis:reinitialize", async (event) => {
    assertTrustedIpcSender(event);
    if (isQuitting) {
      throw new Error("BACKEND_SHUTTING_DOWN: Pincullis Desktop is shutting down");
    }
    return reinitBackend();
  });

  ipcMain.handle("pincullis:invoke", async (event, method, params) => {
    assertTrustedIpcSender(event);
    return dispatcher.dispatch(method, params);
  });
}

function destroyAllWindows() {
  for (const win of BrowserWindow.getAllWindows()) {
    if (!win.isDestroyed()) {
      win.removeAllListeners("close");
      win.destroy();
    }
  }
  mainWindow = null;
}

function createWindow({ hidden = false } = {}) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    if (!hidden) {
      mainWindow.show();
      mainWindow.focus();
    }
    return Promise.resolve();
  }

  const win = new BrowserWindow({
    width: 1320,
    height: 840,
    minWidth: 920,
    minHeight: 620,
    show: !hidden,
    title: "Pincullis Desktop",
    icon: resolve(__dirname, "..", "build", "icon.png"),
    webPreferences: {
      preload: join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      navigateOnDragDrop: false,
    },
  });
  mainWindow = win;

  // Block unexpected navigations, redirects, webviews, and popup windows.
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (event, url) => {
    if (!isTrustedIndexUrl(url)) {
      event.preventDefault();
    }
  });
  win.webContents.on("will-redirect", (event, url) => {
    if (!isTrustedIndexUrl(url)) {
      event.preventDefault();
    }
  });
  win.webContents.on("will-attach-webview", (event) => {
    event.preventDefault();
  });

  win.on("close", (event) => {
    if (!hidden && !isQuitting && dispatcher.getStatus().ready) {
      // Check minimizeToTray via guarded synchronous-safe snapshot only when ready.
      try {
        const shouldHide = Boolean(dispatcher.backend?.getSettings?.()?.minimizeToTray);
        if (shouldHide) {
          event.preventDefault();
          win.hide();
        }
      } catch {
        // Fall through to normal window close on settings read error.
      }
    }
  });

  win.on("closed", () => {
    if (mainWindow === win) {
      mainWindow = null;
    }
  });

  return win.loadFile(indexPath);
}

function showOrCreateMainWindow() {
  if (!mainWindow || mainWindow.isDestroyed()) {
    void createWindow();
    return;
  }
  mainWindow.show();
  mainWindow.focus();
}

function buildTray() {
  try {
    const iconPath = resolveTrayIconPath();
    const icon = nativeImage.createFromPath(iconPath);
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon);
    const updateMenu = () => {
      if (isQuitting) return;
      const st = dispatcher.getStatus();
      let gwLabel = st.ready ? "Initializing" : `Backend: ${st.state}`;
      let monitorActive = false;
      if (st.ready) {
        try {
          const gw = dispatcher.backend.getGatewayStatus();
          gwLabel = `Pincullis Gateway: ${gw.healthy ? "Healthy" : "Attention"}`;
          monitorActive = Boolean(gw.monitorActive);
        } catch {
          gwLabel = "Pincullis Gateway: Status unavailable";
        }
      }
      const menu = Menu.buildFromTemplate([
        { label: gwLabel, enabled: false },
        { type: "separator" },
        {
          label: "Open Control Center",
          click: () => showOrCreateMainWindow(),
        },
        {
          label: "Verify Protection",
          enabled: st.ready,
          click: () => {
            void dispatcher.dispatch("verifyProtection", { live: false }).then(
              () => updateMenu(),
              () => updateMenu(),
            );
          },
        },
        {
          label: monitorActive ? "Stop Health Monitor" : "Start Health Monitor",
          enabled: st.ready,
          click: () => {
            const m = monitorActive ? "stopGatewayMonitor" : "startGatewayMonitor";
            void dispatcher.dispatch(m, undefined).then(
              () => updateMenu(),
              () => updateMenu(),
            );
          },
        },
        { type: "separator" },
        {
          label: "Quit Pincullis",
          click: () => {
            void performGracefulQuit();
          },
        },
      ]);
      tray.setToolTip("Pincullis MCP Security Control Center");
      tray.setContextMenu(menu);
    };
    updateMenu();
    tray.on("click", () => showOrCreateMainWindow());
  } catch {
    // Headless or unsupported tray environment: continue safely without tray.
  }
}

async function performGracefulQuit() {
  if (shutdownCompleted) return;
  isQuitting = true;
  destroyAllWindows();
  if (tray) {
    try {
      tray.destroy();
    } catch {
      // Ignore tray teardown errors.
    }
    tray = null;
  }
  try {
    await dispatcher.shutdown();
  } catch (err) {
    console.error("Error during Pincullis Desktop shutdown:", err);
  } finally {
    shutdownCompleted = true;
    // Exit deterministically on the next tick so macOS AppKit cannot cancel quit
    // and leave a zombie window attached to a null backend.
    setImmediate(() => app.exit(0));
  }
}

function runEmbeddedCliSelfTest(cliPath) {
  return new Promise((resolvePromise) => {
    const minimalPath = process.platform === "win32"
      ? `${process.env.SystemRoot ?? "C:\\Windows"}\\System32;${process.env.SystemRoot ?? "C:\\Windows"}`
      : "/usr/bin:/bin";
    const child = spawn(process.execPath, [cliPath, "platform"], {
      env: {
        PATH: minimalPath,
        ELECTRON_RUN_AS_NODE: "1",
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        ...(process.env.HOME ? { HOME: process.env.HOME } : {}),
        ...(process.env.USERPROFILE ? { USERPROFILE: process.env.USERPROFILE } : {}),
        ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
        ...(process.env.TMP ? { TMP: process.env.TMP } : {}),
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolvePromise({ ok: false, exitCode: null, error: "CLI self-test timed out after 15000ms" });
    }, 15_000);
    child.stdout.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolvePromise({ ok: false, exitCode: null, error: err.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({
        ok: code === 0 && stdout.trim().length > 0,
        exitCode: code,
        stdoutBytes: Buffer.byteLength(stdout, "utf8"),
        stderr: stderr.trim() ? stderr.trim().slice(0, 500) : undefined,
      });
    });
  });
}

function writeSmokeReport(report) {
  const json = JSON.stringify(report, null, 2);
  console.log(json);
  if (smokeOutPath) {
    const outDir = dirname(resolve(smokeOutPath));
    if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });
    writeFileSync(resolve(smokeOutPath), json + "\n", "utf8");
  }
}

async function runSmokeTest() {
  const stateDir = customStateDir ? resolve(customStateDir) : undefined;
  const startedAt = new Date().toISOString();
  const rendererConsoleErrors = [];
  const report = {
    ok: false,
    startedAt,
    platform: process.platform,
    arch: process.arch,
    isPackaged: app.isPackaged,
    electronVersion: process.versions.electron,
    nodeVersion: process.versions.node,
    engineRoot: null,
    cliPath: null,
    stateDir: stateDir ?? null,
    appInfo: null,
    dispatcherState: null,
    systemCheckOk: false,
    gatewayHealthy: false,
    gatewayMonitorStartedAndStopped: false,
    agentCount: 0,
    registryLoaded: false,
    auditHealthy: false,
    cliSelfTestOk: false,
    cliSelfTest: null,
    uiLoaded: false,
    preloadBridgeReady: false,
    uiRootRendered: false,
    navSectionCount: 0,
    rendererIpcAudit: {},
    rendererConsoleErrors,
    errors: [],
  };

  try {
    registerIpcHandlers();
    await initBackend();
    report.engineRoot = cachedEngine?.engineRoot ?? null;
    report.cliPath = cachedEngine?.cliPath ?? null;
    report.dispatcherState = dispatcher.getStatus().state;

    const appInfo = await dispatcher.dispatch("getApplicationInfo", undefined);
    const sysCheck = await dispatcher.dispatch("getSystemCheck", undefined);
    const engineStatus = await dispatcher.dispatch("getEngineStatus", undefined);
    const gwBefore = await dispatcher.dispatch("getGatewayStatus", undefined);
    const gwStarted = await dispatcher.dispatch("startGatewayMonitor", undefined);
    const gwStopped = await dispatcher.dispatch("stopGatewayMonitor", undefined);
    const discovery = await dispatcher.dispatch("discoverAgents", stateDir ? { home: stateDir } : {});
    const overview = await dispatcher.dispatch("getOverview", undefined);
    const registry = await dispatcher.dispatch("getRegistry", undefined);
    const audit = await dispatcher.dispatch("getAuditStatus", undefined);

    report.appInfo = {
      name: appInfo.name,
      version: appInfo.version,
      apiVersion: appInfo.apiVersion,
      codeSigningConfigured: appInfo.codeSigningConfigured,
    };
    report.systemCheckOk = Boolean(sysCheck.ok);
    report.engineApiVersion = engineStatus.apiVersion;
    report.gatewayHealthy = Boolean(gwBefore.healthy);
    report.gatewayMonitorStartedAndStopped = Boolean(gwStarted.monitorActive && !gwStopped.monitorActive);
    report.agentCount = discovery.agents.length;
    report.overviewVersion = overview.version;
    report.registryLoaded = Boolean(registry && registry.schemaVersion === 1);
    report.auditHealthy = Boolean(audit.healthy);

    const cliRes = await runEmbeddedCliSelfTest(cachedEngine.cliPath);
    report.cliSelfTest = cliRes;
    report.cliSelfTestOk = Boolean(cliRes.ok);

    // Load hidden real BrowserWindow and audit IPC + all 14 nav sections + continuous typing DOM regression.
    await createWindow({ hidden: true });
    report.uiLoaded = true;
    mainWindow.webContents.on("console-message", (details) => {
      if (details?.level === "error" || details?.level === 3) {
        rendererConsoleErrors.push(String(details?.message ?? ""));
      }
    });

    const probe = await mainWindow.webContents.executeJavaScript(
      `(async () => {
        const api = window.pincullisApi;
        const hasBridge = typeof api === "object" && typeof api.invoke === "function" && typeof api.getStatus === "function" && typeof api.reinitialize === "function";
        const results = {};
        const typingTest = { serversSearch: null, eventsSearch: null };
        if (hasBridge) {
          const calls = [
            ["status", () => api.getStatus()],
            ["getApplicationInfo", () => api.invoke("getApplicationInfo")],
            ["getSystemCheck", () => api.invoke("getSystemCheck")],
            ["getOverview", () => api.invoke("getOverview")],
            ["listAgents", () => api.invoke("listAgents")],
            ["listMcpServers", () => api.invoke("listMcpServers")],
            ["getRegistry", () => api.invoke("getRegistry")],
            ["getGatewayStatus", () => api.invoke("getGatewayStatus")],
            ["getSecurityEvents", () => api.invoke("getSecurityEvents", { limit: 10, offset: 0 })],
            ["getAuditStatus", () => api.invoke("getAuditStatus")],
            ["listApprovals", () => api.invoke("listApprovals", {})],
            ["getSettings", () => api.invoke("getSettings")],
            ["evaluateProtectionGates", () => api.invoke("evaluateProtectionGates")],
            ["runDiagnostics", () => api.invoke("runDiagnostics")],
            ["getThreatDetectionSummary", () => api.invoke("getThreatDetectionSummary")],
            ["listToolPins", () => api.invoke("listToolPins", {})],
            ["getSkillStatus", () => api.invoke("getSkillStatus")],
            ["runSkillCommand", () => api.invoke("runSkillCommand", { command: "status" })],
            ["checkVersionCompatibility", () => api.invoke("checkVersionCompatibility", {})],
            ["getInterceptionCenter", () => api.invoke("getInterceptionCenter")],
            ["reconcileRegistry", () => api.invoke("reconcileRegistry")],
          ];
          for (const [name, fn] of calls) {
            try {
              const res = await fn();
              results[name] = { ok: true, hasValue: res !== undefined };
            } catch (e) {
              results[name] = { ok: false, error: e && e.message ? e.message : String(e) };
            }
          }
          // Verify security invariants in live packaged renderer.
          const hasCspMeta = Boolean(document.querySelector('meta[http-equiv="Content-Security-Policy"]'));
          const sandboxIsolated = typeof window.require === "undefined" && typeof window.process === "undefined";
          let unknownRejected = false;
          try { await api.invoke("execArbitraryShell", { cmd: "id" }); }
          catch (e) { unknownRejected = /METHOD_NOT_ALLOWED/.test(e && e.message ? e.message : String(e)); }
          let oversizedRejected = false;
          try { await api.invoke("getSecurityEvents", { search: "a".repeat(1200000) }); }
          catch (e) { oversizedRejected = /PAYLOAD_TOO_LARGE/.test(e && e.message ? e.message : String(e)); }
          var securityAudit = {
            ok: hasCspMeta && sandboxIsolated && unknownRejected && oversizedRejected,
            hasCspMeta,
            sandboxIsolated,
            unknownRejected,
            oversizedRejected,
          };
          // Click through every navigation section to verify zero null dispatch errors.
          const navBtns = [...document.querySelectorAll("#nav [data-view]")];
          for (const btn of navBtns) {
            btn.click();
            await new Promise((r) => setTimeout(r, 70));
          }
          // Real continuous-typing + paste + select-all DOM regression test helper.
          async function testContinuousInput(viewId, inputId, sampleText) {
            const tab = document.querySelector('#nav [data-view="' + viewId + '"]');
            if (!tab) return { ok: false, error: "tab not found: " + viewId };
            tab.click();
            let el = null;
            for (let i = 0; i < 30; i++) {
              el = document.getElementById(inputId);
              if (el) break;
              await new Promise((r) => setTimeout(r, 50));
            }
            if (!el) return { ok: false, error: "input not found: " + inputId + " (activeTitle=" + (document.getElementById("view-title")?.textContent ?? "") + ")" };
            // Wait briefly for initial table fetch to settle before typing.
            await new Promise((r) => setTimeout(r, 150));
            el.focus();
            el.value = "";
            for (const ch of sampleText) {
              el.value += ch;
              el.dispatchEvent(new Event("input", { bubbles: true }));
            }
            await new Promise((r) => setTimeout(r, 300));
            const sameNode = document.getElementById(inputId) === el;
            const keptFocus = document.activeElement === el;
            const keptValue = el.value === sampleText;
            // Test select-all + paste replacement
            el.select();
            el.value = "pasted-mcp-query";
            el.dispatchEvent(new Event("input", { bubbles: true }));
            await new Promise((r) => setTimeout(r, 300));
            const pasteOk = document.getElementById(inputId) === el && el.value === "pasted-mcp-query";
            return { ok: sameNode && keptFocus && keptValue && pasteOk, sameNode, keptFocus, keptValue, pasteOk, value: el.value };
          }
          typingTest.serversSearch = await testContinuousInput("servers", "srv-search", "filesystem-server");
          typingTest.eventsSearch = await testContinuousInput("events", "ev-q", "blocked-read");

          // Automated packaged Chromium WCAG 2.2 AA accessibility audit
          const hasSkipLink = Boolean(document.querySelector('a.skip-link[href="#main-content"]'));
          const hasSrPolite = Boolean(document.querySelector('#sr-announcer[role="status"][aria-live="polite"]'));
          const hasSrAssertive = Boolean(document.querySelector('#sr-alert-announcer[role="alert"][aria-live="assertive"]'));
          const tablist = document.querySelector('#nav[role="tablist"]');
          const tabs = [...document.querySelectorAll('#nav [role="tab"]')];
          const rovingOk = tabs.filter((t) => t.getAttribute("tabindex") === "0").length === 1;
          let homeEndOk = false;
          if (tabs.length >= 2) {
            tabs[0].focus();
            tabs[0].dispatchEvent(new KeyboardEvent("keydown", { key: "End", bubbles: true }));
            const atEnd = document.activeElement === tabs[tabs.length - 1];
            tabs[tabs.length - 1].dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
            homeEndOk = atEnd && document.activeElement === tabs[0];
          }
          // Check table headers have scope="col" and inputs have labels or aria-label
          const missingThScope = [...document.querySelectorAll("table th")].filter((th) => !th.getAttribute("scope")).length;
          const unlabeledInputs = [...document.querySelectorAll("input, select, textarea")].filter((el) => {
            if (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby")) return false;
            if (el.id && document.querySelector('label[for="' + el.id + '"]')) return false;
            if (el.closest("label")) return false;
            return true;
          }).length;
          // Test modal focus trap, background inert, and Escape focus restoration
          const notifBtn = document.getElementById("appbar-notif-btn");
          let modalTrapOk = false;
          let backgroundInertOk = false;
          let escapeRestoreOk = false;
          if (notifBtn) {
            notifBtn.focus();
            notifBtn.click();
            await new Promise((r) => setTimeout(r, 80));
            const appEl = document.getElementById("app");
            backgroundInertOk = Boolean(appEl && (appEl.inert || appEl.getAttribute("aria-hidden") === "true"));
            const modalRoot = document.getElementById("modal-root");
            modalTrapOk = Boolean(modalRoot && !modalRoot.classList.contains("hidden") && modalRoot.contains(document.activeElement));
            document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
            await new Promise((r) => setTimeout(r, 50));
            escapeRestoreOk = Boolean(modalRoot && modalRoot.classList.contains("hidden") && document.activeElement === notifBtn);
          }
          // Test theme switching
          document.getElementById("theme-toggle-btn")?.click();
          const switchedTheme = document.documentElement.getAttribute("data-theme");
          document.getElementById("theme-toggle-btn")?.click();
          const themeToggleOk = switchedTheme === "light" || switchedTheme === "dark";
          var accessibilityAudit = {
            ok: hasSkipLink && hasSrPolite && hasSrAssertive && Boolean(tablist) && rovingOk && homeEndOk && missingThScope === 0 && unlabeledInputs === 0 && backgroundInertOk && modalTrapOk && escapeRestoreOk && themeToggleOk,
            hasSkipLink,
            hasSrPolite,
            hasSrAssertive,
            tablistRole: Boolean(tablist),
            rovingOk,
            homeEndOk,
            missingThScope,
            unlabeledInputs,
            backgroundInertOk,
            modalTrapOk,
            escapeRestoreOk,
            themeToggleOk,
          };
        }
        return {
          hasBridge,
          hasRoot: Boolean(document.getElementById("main-content") || document.querySelector("main")),
          title: document.title,
          navCount: document.querySelectorAll("#nav [data-view]").length,
          results,
          typingTest,
          securityAudit: typeof securityAudit !== "undefined" ? securityAudit : { ok: false },
          accessibilityAudit: typeof accessibilityAudit !== "undefined" ? accessibilityAudit : { ok: false },
          bodyText: document.body.innerText.slice(0, 4000),
        };
      })()`,
      true,
    );

    report.preloadBridgeReady = Boolean(probe?.hasBridge);
    report.uiRootRendered = Boolean(probe?.hasRoot);
    report.uiTitle = probe?.title ?? "";
    report.navSectionCount = Number(probe?.navCount ?? 0);
    report.rendererIpcAudit = probe?.results ?? {};
    report.typingTest = probe?.typingTest ?? {};
    report.securityAudit = probe?.securityAudit ?? { ok: false };
    report.accessibilityAudit = probe?.accessibilityAudit ?? { ok: false };

    const ipcFailed = Object.entries(report.rendererIpcAudit).filter(([, v]) => !v?.ok);
    const typingFailed = !report.typingTest?.serversSearch?.ok || !report.typingTest?.eventsSearch?.ok;
    const secAuditFailed = !report.securityAudit?.ok;
    const a11yAuditFailed = !report.accessibilityAudit?.ok;
    const hasNullDispatch =
      /Cannot read properties of null.*dispatch/i.test(String(probe?.bodyText ?? "")) ||
      rendererConsoleErrors.some((m) => /Cannot read properties of null.*dispatch/i.test(m));

    if (ipcFailed.length > 0) {
      report.errors.push(`Renderer IPC audit failures: ${ipcFailed.map(([k, v]) => `${k}=${v?.error}`).join("; ")}`);
    }
    if (typingFailed) {
      report.errors.push(`Continuous typing test failed: ${JSON.stringify(report.typingTest)}`);
    }
    if (secAuditFailed) {
      report.errors.push(`Renderer security audit failed: ${JSON.stringify(report.securityAudit)}`);
    }
    if (hasNullDispatch) {
      report.errors.push("Detected null dispatch error in renderer output or console");
    }

    report.ok =
      report.dispatcherState === "READY" &&
      report.systemCheckOk &&
      report.gatewayHealthy &&
      report.gatewayMonitorStartedAndStopped &&
      report.registryLoaded &&
      report.cliSelfTestOk &&
      report.uiLoaded &&
      report.preloadBridgeReady &&
      report.uiRootRendered &&
      report.navSectionCount === 15 &&
      ipcFailed.length === 0 &&
      !typingFailed &&
      !secAuditFailed &&
      !a11yAuditFailed &&
      !hasNullDispatch &&
      rendererConsoleErrors.length === 0 &&
      report.errors.length === 0;
  } catch (err) {
    report.errors.push(err instanceof Error ? (err.stack ?? err.message) : String(err));
  } finally {
    destroyAllWindows();
    try {
      await dispatcher.shutdown();
    } catch (err) {
      report.errors.push(`shutdown error: ${err instanceof Error ? err.message : String(err)}`);
      report.ok = false;
    }
    report.finishedAt = new Date().toISOString();
    writeSmokeReport(report);
    app.exit(report.ok ? 0 : 1);
  }
}

// Enforce single instance for normal interactive launches so duplicate windows
// never race on state.json or leave orphaned backends.
const gotLock = isSmokeTest ? true : app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    showOrCreateMainWindow();
  });

  app.whenReady().then(async () => {
    // Deny all browser permission requests/checks by default.
    session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
    session.defaultSession.setPermissionCheckHandler(() => false);

    // Always register IPC handlers BEFORE creating any BrowserWindow so renderer
    // calls receive structured BACKEND_NOT_READY/BACKEND_INIT_FAILED errors instead
    // of missing-handler or null-dispatch crashes.
    registerIpcHandlers();

    if (isSmokeTest) {
      await runSmokeTest();
      return;
    }

    try {
      await initBackend();
    } catch (err) {
      // Do NOT crash silently; open window so the UI shows the explicit recovery screen
      // backed by pincullis:status / pincullis:reinitialize.
      console.error("Pincullis Desktop backend initialization failed:", err);
    }

    void createWindow();
    buildTray();

    app.on("activate", () => {
      showOrCreateMainWindow();
    });
  });

  app.on("before-quit", (event) => {
    if (shutdownCompleted) return;
    event.preventDefault();
    void performGracefulQuit();
  });

  app.on("window-all-closed", () => {
    if (isSmokeTest) return;
    if (process.platform !== "darwin") {
      void performGracefulQuit();
    }
  });
}
