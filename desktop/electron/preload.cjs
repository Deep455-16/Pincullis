const { contextBridge, ipcRenderer } = require("electron");

const ALLOWED_METHODS = new Set([
  "getApplicationInfo",
  "getSystemCheck",
  "getEngineStatus",
  "getGatewayStatus",
  "getOverview",
  "discoverAgents",
  "listAgents",
  "addCustomAgent",
  "listMcpServers",
  "inspectMcpServer",
  "addMcpServer",
  "importMcpConfiguration",
  "previewConfiguration",
  "generatePolicy",
  "validatePolicy",
  "savePolicy",
  "getPolicyHistory",
  "rollbackPolicy",
  "activateProtection",
  "verifyProtection",
  "deactivateProtection",
  "restoreConfiguration",
  "getSecurityEvents",
  "getAuditStatus",
  "exportEvidence",
  "checkForUpdates",
  "startGatewayMonitor",
  "stopGatewayMonitor",
  "getSettings",
  "updateSettings",
  "getRegistry",
  "assignServerToAgent",
  "unassignServerFromAgent",
  "previewSync",
  "syncIntegration",
  "syncAllIntegrations",
  "detectExternalChanges",
  "resolveSyncConflict",
  "listApprovals",
  "decideApproval",
  "assessBypassPosture",
  "isolateServerCredentials",
  "getSiemStatus",
  "configureSiem",
  "flushSiem",
]);

contextBridge.exposeInMainWorld("pincullisApi", {
  invoke: (method, params) => {
    if (typeof method !== "string" || !ALLOWED_METHODS.has(method)) {
      return Promise.reject(new Error(`Disallowed Pincullis IPC method: ${String(method)}`));
    }
    return ipcRenderer.invoke("pincullis:invoke", method, params);
  },
});
