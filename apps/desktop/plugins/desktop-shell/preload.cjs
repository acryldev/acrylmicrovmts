// Sandboxed preload: the only bridge the page gets. It can only ask the main
// process to change the AI agent access switch, nothing else.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("acrylDesktop", {
  setAgentAccess: (enabled) => ipcRenderer.invoke("desktop:set-agent-access", enabled === true),
});
