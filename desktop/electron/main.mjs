import { app, BrowserWindow, ipcMain, Menu, nativeImage, Tray } from "electron";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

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
let backend = null;
let allowedMethods = new Set();

function createWindow({ hidden = false } = {}) {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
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
    },
  });

  // Block unexpected navigations and popup windows to non-local origins.
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, url) => {
    if (!url.startsWith("file://")) {
      event.preventDefault();
    }
  });

  const indexPath = resolve(__dirname, "..", "ui", "index.html");
  const loadPromise = mainWindow.loadFile(indexPath);

  mainWindow.on("close", (event) => {
    if (!hidden && backend && backend.getSettings().minimizeToTray && !app.isQuiting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });

  return loadPromise;
}

function buildTray() {
  try {
    const iconPath = resolveTrayIconPath();
    const icon = nativeImage.createFromPath(iconPath);
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon);
    const updateMenu = () => {
      if (!backend) return;
      const gw = backend.getGatewayStatus();
      const menu = Menu.buildFromTemplate([
        { label: `Pincullis Gateway: ${gw.healthy ? "Healthy" : "Attention"}`, enabled: false },
        { type: "separator" },
        {
          label: "Open Dashboard",
          click: () => {
            if (!mainWindow) void createWindow();
            mainWindow.show();
            mainWindow.focus();
          },
        },
        {
          label: "Verify Protection",
          click: () => {
            void backend.verifyProtection({ live: false }).then(() => updateMenu());
          },
        },
        {
          label: gw.monitorActive ? "Stop Health Monitor" : "Start Health Monitor",
          click: () => {
            if (gw.monitorActive) backend.stopGatewayMonitor();
            else backend.startGatewayMonitor();
            updateMenu();
          },
        },
        { type: "separator" },
        {
          label: "Quit Pincullis",
          click: () => {
            app.isQuiting = true;
            app.quit();
          },
        },
      ]);
      tray.setToolTip("Pincullis MCP Security Desktop");
      tray.setContextMenu(menu);
    };
    updateMenu();
  } catch {
    // Headless or unsupported tray environment: continue safely without tray.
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

async function runSmokeTest(engine) {
  const stateDir = customStateDir ? resolve(customStateDir) : undefined;
  const startedAt = new Date().toISOString();
  const report = {
    ok: false,
    startedAt,
    platform: process.platform,
    arch: process.arch,
    isPackaged: app.isPackaged,
    electronVersion: process.versions.electron,
    nodeVersion: process.versions.node,
    engineRoot: engine.engineRoot,
    cliPath: engine.cliPath,
    stateDir: stateDir ?? null,
    appInfo: null,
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
    errors: [],
  };

  try {
    backend = new engine.PincullisDesktopBackend({
      cliPath: engine.cliPath,
      ...(stateDir ? { stateDir, home: stateDir } : {}),
    });

    ipcMain.handle("pincullis:invoke", async (_event, method, params) => {
      if (typeof method !== "string" || !allowedMethods.has(method)) {
        throw new Error(`Disallowed IPC method: ${String(method)}`);
      }
      return backend.dispatch(method, params);
    });

    const appInfo = backend.getApplicationInfo();
    const sysCheck = backend.getSystemCheck();
    const engineStatus = backend.getEngineStatus();
    const gwBefore = backend.getGatewayStatus();
    const gwStarted = backend.startGatewayMonitor();
    const gwStopped = backend.stopGatewayMonitor();
    const discovery = await backend.discoverAgents(stateDir ? { home: stateDir } : {});
    const overview = await backend.getOverview();
    const registry = backend.getRegistry();
    const audit = backend.getAuditStatus();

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

    // Zero-terminal proof: run packaged CLI via Electron binary with ELECTRON_RUN_AS_NODE=1 and minimal PATH.
    const cliRes = await runEmbeddedCliSelfTest(engine.cliPath);
    report.cliSelfTest = cliRes;
    report.cliSelfTestOk = Boolean(cliRes.ok);

    // Verify Electron renderer UI + sandboxed preload bridge load without errors.
    await createWindow({ hidden: true });
    report.uiLoaded = true;
    const probe = await mainWindow.webContents.executeJavaScript(
      `({
        hasBridge: typeof window.pincullisApi === "object" && typeof window.pincullisApi.invoke === "function",
        hasRoot: Boolean(document.getElementById("main") || document.querySelector("main") || document.body.children.length > 0),
        title: document.title
      })`,
      true,
    );
    report.preloadBridgeReady = Boolean(probe?.hasBridge);
    report.uiRootRendered = Boolean(probe?.hasRoot);
    report.uiTitle = probe?.title ?? "";

    report.ok =
      report.systemCheckOk &&
      report.gatewayHealthy &&
      report.gatewayMonitorStartedAndStopped &&
      report.registryLoaded &&
      report.cliSelfTestOk &&
      report.uiLoaded &&
      report.preloadBridgeReady &&
      report.uiRootRendered &&
      report.errors.length === 0;
  } catch (err) {
    report.errors.push(err instanceof Error ? (err.stack ?? err.message) : String(err));
  } finally {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.destroy();
      mainWindow = null;
    }
    if (backend) {
      const b = backend;
      backend = null;
      try {
        await b.shutdown();
      } catch (err) {
        report.errors.push(`shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        report.ok = false;
      }
    }
    report.finishedAt = new Date().toISOString();
    writeSmokeReport(report);
    app.exit(report.ok ? 0 : 1);
  }
}

app.whenReady().then(async () => {
  try {
    const engine = await loadEngine();
    allowedMethods = new Set(engine.ALLOWED_DESKTOP_METHODS);

    if (isSmokeTest) {
      await runSmokeTest(engine);
      return;
    }

    backend = new engine.PincullisDesktopBackend({
      cliPath: engine.cliPath,
      ...(customStateDir ? { stateDir: resolve(customStateDir) } : {}),
    });

    ipcMain.handle("pincullis:invoke", async (_event, method, params) => {
      if (typeof method !== "string" || !allowedMethods.has(method)) {
        throw new Error(`Disallowed IPC method: ${String(method)}`);
      }
      return backend.dispatch(method, params);
    });

    void createWindow();
    buildTray();

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) void createWindow();
      else mainWindow?.show();
    });
  } catch (err) {
    console.error("FATAL: Pincullis Desktop failed to start:", err);
    if (isSmokeTest) {
      writeSmokeReport({
        ok: false,
        isPackaged: app.isPackaged,
        platform: process.platform,
        arch: process.arch,
        errors: [err instanceof Error ? (err.stack ?? err.message) : String(err)],
      });
    }
    app.exit(1);
  }
});

app.on("before-quit", async (event) => {
  if (!backend) return;
  app.isQuiting = true;
  event.preventDefault();
  const b = backend;
  backend = null;
  try {
    await b.shutdown();
  } finally {
    app.quit();
  }
});

app.on("window-all-closed", () => {
  if (isSmokeTest) return;
  if (process.platform !== "darwin") {
    app.quit();
  }
});
