/**
 * acrylmicrovmts desktop main process.
 *
 * Built on the ACRYL Blends desktop shell: the window security options, bounded
 * shutdown, startup log and GitHub release updater are the shell's own modules
 * (window.ts, shutdown.ts, startup.ts, updater.ts). Product additions live here:
 * the local vault + broker supervisor (or the microVM that runs them), the
 * tray/menu-bar menu, start-at-login, local CA trust and the offline MCP mode.
 */

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

import { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, nativeImage, Notification, shell, Tray } from "electron";

import { LocalServices, logsDir, readAppConfig, tlsDir, writeAppConfig, type RunningServices } from "./services.ts";
import { trustLocalCa } from "./local-tls.ts";
import { createStartupLog, captureConsole } from "./startup.ts";
import { downloadInstaller, isNewer, latestRelease, startInstall, type ReleaseSource } from "./updater.ts";
import { windowOptions } from "./window.ts";

const APP_NAME = "acrylmicrovmts";
const packagedRoot = app.isPackaged ? app.getAppPath() : resolve(import.meta.dirname, "..", "..");
const appRoot = packagedRoot;

void main();

async function main(): Promise<void> {
  const startup = createStartupLog();
  captureConsole(console, startup);

  // OS app-data folder, never ~/.acryl: the product's own folder holds the vault,
  // broker, TLS, logs, pairing token and connection.json; Electron's cache is beside them.
  const dataRoot = join(app.getPath("appData"), APP_NAME);
  mkdirSync(dataRoot, { recursive: true, mode: 0o700 });
  app.setPath("userData", join(dataRoot, "electron"));
  app.setName(APP_NAME);
  startup.attach(logsDir(dataRoot));

  if (!app.requestSingleInstanceLock()) {
    console.log("desktop: another acrylmicrovmts is already running; bringing its window forward");
    app.quit();
    return;
  }

  let tray: Tray | undefined;
  let mainWindow: BrowserWindow | undefined;
  let running: RunningServices | undefined;
  let quitting = false;
  let startAtLogin = readAppConfig(dataRoot).startAtLogin === true;
  let releaseSource: ReleaseSource | undefined;
  try {
    const product = JSON.parse(readFileSync(join(appRoot, "product.json"), "utf8")) as { releases?: ReleaseSource };
    if (product.releases?.repo && product.releases.file) releaseSource = product.releases;
  } catch {
    // a dev checkout has no product.json; updates are available in the installed app
  }

  const services = new LocalServices({
    dataRoot,
    mcpCommand: buildMcpCommandTemplate(),
    microvmRootfs: join(appRoot, "vendor", "microvm", "rootfs"),
    log: (line) => startup.line(line),
  });

  function buildMcpCommandTemplate(): string {
    const exe = `"${process.execPath.replace(/"/g, '\\"')}"`;
    const script = `"${join(appRoot, "mcp.mjs").replace(/"/g, '\\"')}"`;
    return `${exe} ${script} --broker-url {{brokerUrl}} --token {{token}}`;
  }

  let toggling: Promise<{ agentAccess: boolean; isolation: { mode: "microvm" | "process"; reason?: string } }> = Promise.resolve({
    agentAccess: false,
    isolation: { mode: "process" },
  });

  async function setAgentAccess(enabled: boolean): Promise<{ agentAccess: boolean; isolation: { mode: "microvm" | "process"; reason?: string } }> {
    const wanted = enabled === true;
    const run = async () => {
      if (running !== undefined && running.agentAccess === wanted) {
        return { agentAccess: running.agentAccess, isolation: running.isolation };
      }
      const previous = readAppConfig(dataRoot).agentAccess === true;
      writeAppConfig(dataRoot, { ...readAppConfig(dataRoot), agentAccess: wanted });
      await services.stop();
      running = undefined;
      try {
        running = await services.start();
      } catch (error) {
        writeAppConfig(dataRoot, { ...readAppConfig(dataRoot), agentAccess: previous });
        running = await services.start().catch(() => undefined);
        throw error;
      }
      rebuildTrayMenu();
      return { agentAccess: running.agentAccess, isolation: running.isolation };
    };
    toggling = toggling.then(run, run);
    return toggling;
  }

  ipcMain.handle("desktop:set-agent-access", (_event, enabled: unknown) => setAgentAccess(enabled === true));

  const trayIconPath = (): string => {
    const file = join(appRoot, "assets", "tray.png");
    return existsSync(file) ? file : join(appRoot, "plugins", "desktop-shell", "assets", "acrylblends-logo.png");
  };

  function showWindow(): void {
    if (mainWindow === undefined || mainWindow.isDestroyed()) {
      mainWindow = createWindow();
      return;
    }
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }

  function lockVault(): void {
    if (mainWindow !== undefined && !mainWindow.isDestroyed()) {
      void mainWindow.webContents
        .executeJavaScript('try { sessionStorage.removeItem("acryl-vault-session"); } catch (e) {} window.location.replace("/");')
        .catch(() => undefined);
      mainWindow.hide();
    }
  }

  function copyServerUrl(): void {
    if (running === undefined) return;
    clipboard.writeText(running.vaultUrl);
    console.log("desktop: copied the server URL for Bitwarden apps");
    if (Notification.isSupported()) {
      new Notification({ title: APP_NAME, body: "Server URL copied for Bitwarden apps" }).show();
    }
  }

  function linuxAutostartFile(): string {
    const configHome = process.env.XDG_CONFIG_HOME && process.env.XDG_CONFIG_HOME.trim() !== "" ? process.env.XDG_CONFIG_HOME : join(homedir(), ".config");
    return join(configHome, "autostart", "acrylmicrovmts.desktop");
  }

  function setStartAtLogin(enabled: boolean): void {
    try {
      if (process.platform === "linux") {
        const file = linuxAutostartFile();
        if (enabled) {
          mkdirSync(join(file, ".."), { recursive: true });
          const exe = process.execPath.replace(/(["\\$`])/g, "\\$1");
          writeFileSync(
            file,
            `[Desktop Entry]\nType=Application\nName=${APP_NAME}\nComment=Local vault and broker\nExec="${exe}" --hidden\nX-GNOME-Autostart-enabled=true\nTerminal=false\n`,
            { mode: 0o644 },
          );
        } else if (existsSync(file)) {
          rmSync(file, { force: true });
        }
      } else {
        app.setLoginItemSettings({
          openAtLogin: enabled,
          ...(process.platform === "darwin" ? { openAsHidden: true } : {}),
          ...(process.platform === "win32" ? { args: enabled ? ["--hidden"] : [] } : {}),
        });
      }
      startAtLogin = enabled;
    } catch (error) {
      console.warn(`desktop: start at login could not be changed: ${error instanceof Error ? error.message : String(error)}`);
      dialog.showMessageBox({
        type: "warning",
        message: "Start at login could not be changed",
        detail: "Try again, or add acrylmicrovmts to your computer's login items in system settings.",
      });
    }
    writeAppConfig(dataRoot, { ...readAppConfig(dataRoot), startAtLogin });
    rebuildTrayMenu();
  }

  function ask(options: Electron.MessageBoxOptions): Promise<number> {
    const parent = mainWindow !== undefined && !mainWindow.isDestroyed() && mainWindow.isVisible() ? mainWindow : undefined;
    return (parent === undefined ? dialog.showMessageBox(options) : dialog.showMessageBox(parent, options)).then((result) => result.response);
  }

  let updateBusy = false;
  async function checkForUpdates(manual: boolean): Promise<void> {
    if (releaseSource === undefined) {
      if (manual) {
        await ask({
          type: "info",
          message: `${APP_NAME} ${app.getVersion()}`,
          detail: "Updates are checked in the installed copy of acrylmicrovmts. This copy is running from a checkout.",
        });
      }
      return;
    }
    if (updateBusy) return;
    updateBusy = true;
    try {
      const release = await latestRelease(releaseSource, process.platform, process.arch);
      if (release === undefined || !isNewer(release.version, app.getVersion())) {
        if (manual) await ask({ type: "info", message: `${APP_NAME} ${app.getVersion()} is the latest version.` });
        return;
      }
      const choice = await ask({
        type: "info",
        message: `${APP_NAME} ${release.version} is available`,
        detail: `You have ${app.getVersion()}. The update is downloaded (${Math.round(release.asset.size / 1e6)} MB) and installed in place. Your vault, agents and settings stay as they are.`,
        buttons: ["Download and install", "Later", "What is new"],
        defaultId: 0,
        cancelId: 1,
      });
      if (choice === 2) {
        void shell.openExternal(release.page);
        return;
      }
      if (choice !== 0) return;
      const owner = mainWindow !== undefined && !mainWindow.isDestroyed() ? mainWindow : undefined;
      let file: string;
      try {
        file = await downloadInstaller(release, join(dataRoot, "updates"), (fraction) => owner?.setProgressBar(fraction));
      } finally {
        owner?.setProgressBar(-1);
      }
      if (process.platform === "linux") {
        await ask({
          type: "info",
          message: `${APP_NAME} ${release.version} is downloaded`,
          detail: `Install it with:\n\nsudo apt install ${file}`,
        });
        shell.showItemInFolder(file);
        return;
      }
      const restart = await ask({
        type: "info",
        message: `${APP_NAME} ${release.version} is ready`,
        detail: "Restart to finish the update. Your vault, agents and settings stay as they are.",
        buttons: ["Restart now", "Later"],
        defaultId: 0,
        cancelId: 1,
      });
      if (restart !== 0) return;
      if (startInstall(file, process.platform, process.execPath, process.pid)) {
        await quit();
      } else {
        shell.showItemInFolder(file);
      }
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      console.warn(`desktop: update: ${message}`);
      if (manual) await ask({ type: "warning", message: "The update could not be checked or downloaded", detail: message });
    } finally {
      updateBusy = false;
    }
  }

  function rebuildTrayMenu(): void {
    if (tray === undefined || tray.isDestroyed()) return;
    const menu = Menu.buildFromTemplate([
      { label: "Open vault", click: () => showWindow() },
      { label: "Lock", click: () => lockVault() },
      { label: "Copy server URL for Bitwarden apps", click: () => copyServerUrl() },
      { type: "separator" },
      { label: "Start at login", type: "checkbox", checked: startAtLogin, click: (item) => setStartAtLogin(item.checked) },
      { label: "Check for Updates...", click: () => void checkForUpdates(true) },
      { type: "separator" },
      { label: "Quit", click: () => void quit() },
    ]);
    tray.setContextMenu(menu);
  }

  function createWindow(): BrowserWindow {
    const created = new BrowserWindow(
      windowOptions({
        title: APP_NAME,
        icon: join(appRoot, "assets", "icon.png"),
        preload: join(appRoot, "plugins", "desktop-shell", "preload.cjs"),
        width: 1200,
        height: 840,
      }),
    );
    const origin = new URL(running!.vaultUrl).origin;
    const pageUrl = new URL(running!.vaultUrl);
    pageUrl.searchParams.set("desktopIsolation", running!.isolation.mode);
    pageUrl.searchParams.set("desktopAgentAccess", running!.agentAccess ? "1" : "0");
    if (running!.isolation.reason) pageUrl.searchParams.set("desktopReason", running!.isolation.reason);
    created.once("ready-to-show", () => {
      if (!process.argv.includes("--hidden")) created.show();
    });
    created.on("close", (event) => {
      if (!quitting) {
        event.preventDefault();
        created.hide();
      }
    });
    created.webContents.setWindowOpenHandler(({ url }) => {
      try {
        const parsed = new URL(url);
        if (parsed.origin === origin) return { action: "allow" };
        if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "mailto:") void shell.openExternal(url);
      } catch {
        // ignore malformed URLs
      }
      return { action: "deny" };
    });
    created.webContents.on("will-navigate", (event, url) => {
      try {
        const parsed = new URL(url);
        if (parsed.origin === origin) return;
        event.preventDefault();
        if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "mailto:") void shell.openExternal(url);
      } catch {
        event.preventDefault();
      }
    });
    void created.loadURL(pageUrl.toString()).catch((error: unknown) => {
      console.error(`desktop: the window could not load the vault: ${error instanceof Error ? error.message : String(error)}`);
    });
    return created;
  }

  function createTray(): void {
    const image = nativeImage.createFromPath(trayIconPath());
    const icon = process.platform === "darwin" ? image.resize({ width: 18, height: 18 }) : image.resize({ width: 20, height: 20 });
    if (process.platform === "darwin") icon.setTemplateImage(true);
    tray = new Tray(icon);
    tray.setToolTip(APP_NAME);
    rebuildTrayMenu();
  }

  async function quit(): Promise<void> {
    if (quitting) return;
    quitting = true;
    try {
      if (tray !== undefined && !tray.isDestroyed()) tray.destroy();
      await services.stop({ shutdownRuntime: true });
    } finally {
      app.quit();
    }
  }

  app.on("before-quit", (event) => {
    if (!quitting) {
      event.preventDefault();
      void quit();
    }
  });

  app.on("second-instance", () => showWindow());
  app.on("activate", () => {
    if (running !== undefined) showWindow();
  });

  app.on("certificate-error", (event, _webContents, url, _error, _certificate, callback) => {
    try {
      if (running !== undefined && new URL(url).origin === new URL(running.vaultUrl).origin) {
        event.preventDefault();
        callback(true);
        return;
      }
    } catch {
      // fall through
    }
    callback(false);
  });

  await app.whenReady();
  console.log(`desktop: starting ${APP_NAME} ${app.getVersion()} (${process.platform} ${process.arch})`);

  try {
    running = await services.start();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`desktop: the vault services did not start: ${message}`);
    dialog.showErrorBox(
      `${APP_NAME} cannot start`,
      `The local vault service did not start: ${message}\n\nThe details are in ${logsDir(dataRoot)}. Close the app and open it again; if it still fails, check that no other program blocks the loopback ports.`,
    );
    app.exit(1);
    return;
  }
  console.log(`desktop: vault at ${running.vaultUrl}, broker at ${running.brokerUrl} (${running.isolation.mode})`);

  mainWindow = createWindow();
  createTray();

  void trustLocalCa(tlsDir(dataRoot), running.tls)
    .then((result) => startup.line(`desktop: local CA trust: ${result.trusted ? result.detail : `not trusted (${result.detail})`}`))
    .catch((error: unknown) => startup.line(`desktop: local CA trust failed: ${error instanceof Error ? error.message : String(error)}`));

  if (releaseSource !== undefined) {
    setTimeout(() => void checkForUpdates(false), 15_000).unref();
  }
}
