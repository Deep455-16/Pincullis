import { app, BrowserWindow, ipcMain, Menu, nativeImage, Tray } from "electron";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ALLOWED_DESKTOP_METHODS, PincullisDesktopBackend } from "../../dist/p12.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ALLOWED_METHODS = new Set(ALLOWED_DESKTOP_METHODS);

let mainWindow = null;
let tray = null;
let backend = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 920,
    minHeight: 620,
    title: "Pincullis Desktop",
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
  void mainWindow.loadFile(indexPath);

  mainWindow.on("close", (event) => {
    if (backend && backend.getSettings().minimizeToTray && !app.isQuiting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
}

function buildTray() {
  try {
    const iconPath = resolve(__dirname, "..", "build", "icon.svg");
    const icon = nativeImage.createFromPath(iconPath);
    tray = new Tray(icon.isEmpty() ? nativeImage.createEmpty() : icon);
    const updateMenu = () => {
      const gw = backend.getGatewayStatus();
      const menu = Menu.buildFromTemplate([
        { label: `Pincullis Gateway: ${gw.healthy ? "Healthy" : "Attention"}`, enabled: false },
        { type: "separator" },
        {
          label: "Open Dashboard",
          click: () => {
            if (!mainWindow) createWindow();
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

app.whenReady().then(() => {
  backend = new PincullisDesktopBackend({
    cliPath: resolve(__dirname, "..", "..", "dist", "cli.js"),
  });

  ipcMain.handle("pincullis:invoke", async (_event, method, params) => {
    if (typeof method !== "string" || !ALLOWED_METHODS.has(method)) {
      throw new Error(`Disallowed IPC method: ${String(method)}`);
    }
    return backend.dispatch(method, params);
  });

  createWindow();
  buildTray();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
    else mainWindow?.show();
  });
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
  if (process.platform !== "darwin") {
    app.quit();
  }
});
