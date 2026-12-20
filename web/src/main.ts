import "./styles.css";

import { api } from "./api.js";
import type { App, Route } from "./app.js";
import { renderActivity } from "./activity.js";
import { renderAgents } from "./agents.js";
import { renderAuth } from "./auth.js";
import { renderItems } from "./items.js";
import { renderSettings } from "./settings.js";
import { initTheme, toast, toggleTheme } from "./dom.js";
import { icon, logo } from "./icons.js";
import { VaultSession, type SetupInfo } from "./session.js";

const SESSION_KEY = "acryl-vault-session";

const ROUTES: Array<{ route: Route; label: string; icon: string; path: string }> = [
  { route: "items", label: "Items", icon: "items", path: "/items" },
  { route: "agents", label: "Agents", icon: "agents", path: "/agents" },
  { route: "activity", label: "Activity", icon: "activity", path: "/activity" },
  { route: "settings", label: "Settings", icon: "settings", path: "/settings" },
];

const routeFromPath = (pathname: string): Route => {
  if (pathname.startsWith("/agents")) return "agents";
  if (pathname.startsWith("/activity")) return "activity";
  if (pathname.startsWith("/settings")) return "settings";
  return "items";
};

const appElement = document.getElementById("app")!;
const desktopParams = new URLSearchParams(window.location.search);
const desktopParam = desktopParams.get("desktopIsolation");
const desktopReason = desktopParams.get("desktopReason")?.trim();
const desktopAgentAccess = desktopParams.get("desktopAgentAccess");
const BRAND = "acrylmicrovmts";

const state: App = {
  session: null,
  ...(desktopParam === "microvm" || desktopParam === "process"
    ? {
        desktop: {
          mode: desktopParam,
          ...(desktopReason ? { reason: desktopReason } : {}),
          ...(desktopAgentAccess === "1" || desktopAgentAccess === "0" ? { agentAccess: desktopAgentAccess === "1" } : {}),
        },
      }
    : {}),
  setup: null,
  route: routeFromPath(window.location.pathname),
  search: "",
  folder: null,
  setSession(session) {
    state.session = session;
    try {
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(session.serialize()));
    } catch {
      // ignore
    }
    if (window.location.pathname === "/" || window.location.pathname === "/index.html") {
      const path = `/${state.route}`;
      window.history.replaceState({}, "", path);
    }
    state.render();
  },
  signOut(message) {
    state.session = null;
    try {
      sessionStorage.removeItem(SESSION_KEY);
    } catch {
      // ignore
    }
    window.history.replaceState({}, "", "/");
    state.route = "items";
    state.search = "";
    state.folder = null;
    void api
      .setup()
      .then((setup) => {
        state.setup = setup as unknown as SetupInfo;
      })
      .catch(() => {
        state.setup = { state: "login" };
      })
      .finally(() => {
        state.render();
        if (message) toast(message);
      });
  },
  navigate(route) {
    if (!state.session) return;
    state.route = route;
    const path = route === "items" ? "/items" : `/${route}`;
    if (window.location.pathname !== path) window.history.pushState({}, "", path);
    state.render();
  },
  render() {
    render();
  },
  async refreshSetup() {
    try {
      state.setup = (await api.setup()) as unknown as SetupInfo;
    } catch {
      state.setup = null;
    }
    state.render();
  },
};

function navButtons(mobile = false): string {
  return ROUTES.map(
    (entry) => `<button type="button" class="nav-item ${state.route === entry.route ? "active" : ""}" data-route="${entry.route}" ${state.route === entry.route ? 'aria-current="page"' : ""}>
      ${icon(entry.icon)}<span>${entry.label}</span>
      ${mobile ? "" : `<span class="nav-arrow">${icon("arrow")}</span>`}
    </button>`,
  ).join("");
}

function renderAppShell(): void {
  const session = state.session!;
  appElement.innerHTML = `<div class="app-shell">
    <aside class="sidebar">
      <div class="sidebar-brand">${logo(34)}<div><div class="brand-name">${BRAND}</div><div class="brand-sub">${escEmail(session.email)}</div></div></div>
      <nav class="nav" aria-label="Main">${navButtons(false)}</nav>
      <div class="sidebar-foot">
        <div class="sidebar-foot-row">
          <span class="sidebar-status">${icon("shield")} Zero-knowledge</span>
          <button type="button" class="icon-btn theme-toggle" data-action="toggle-theme" aria-label="Switch light or dark theme" title="Switch light or dark theme"><span class="theme-icon theme-icon-light">${icon("moon")}</span><span class="theme-icon theme-icon-dark">${icon("sun")}</span></button>
        </div>
        <button type="button" class="btn btn-ghost signout-btn" data-action="signout">${icon("logout")} Lock vault</button>
      </div>
    </aside>
    <header class="mobile-top">
      <div class="sidebar-brand">${logo(30)}<div class="brand-name">${BRAND}</div></div>
      <div class="mobile-top-actions">
        <button type="button" class="icon-btn theme-toggle" data-action="toggle-theme" aria-label="Switch light or dark theme"><span class="theme-icon theme-icon-light">${icon("moon")}</span><span class="theme-icon theme-icon-dark">${icon("sun")}</span></button>
        <button type="button" class="icon-btn" data-action="signout" aria-label="Lock vault" title="Lock vault">${icon("logout")}</button>
      </div>
    </header>
    <main class="content"><div id="view"></div></main>
    <nav class="mobile-nav" aria-label="Main">${navButtons(true)}</nav>
  </div>`;
  const view = document.getElementById("view")!;
  document.title = `${BRAND} · ${state.route.charAt(0).toUpperCase()}${state.route.slice(1)}`;
  if (state.route === "agents") renderAgents(view, state);
  else if (state.route === "activity") renderActivity(view, state);
  else if (state.route === "settings") renderSettings(view, state);
  else renderItems(view, state);
}

const escEmail = (value: string): string =>
  value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function render(): void {
  if (!state.session) {
    document.title = BRAND;
    renderAuth(appElement, state);
    return;
  }
  renderAppShell();
}

function bootLoading(): void {
  appElement.innerHTML = `<div class="boot-screen">${logo(44)}<div class="boot-name">${BRAND}</div><div class="boot-spinner"><span class="spinner"></span> Opening your vault…</div></div>`;
}

async function boot(): Promise<void> {
  initTheme();
  bootLoading();
  try {
    state.setup = (await api.setup()) as unknown as SetupInfo;
  } catch {
    appElement.innerHTML = `<div class="boot-screen">${logo(44)}<h1>${BRAND}</h1><p class="muted">Could not reach the vault server.</p><button type="button" class="btn btn-primary" id="retry-boot">Try again</button></div>`;
    document.getElementById("retry-boot")?.addEventListener("click", () => void boot());
    return;
  }
  const authPending = state.setup.state === "create" || state.setup.state === "claim";
  if (!authPending) {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY);
      if (raw) {
        const saved = JSON.parse(raw) as { accessToken: string; email: string; userId: string; kdf: never; userKey: string };
        state.session = await VaultSession.resume(saved);
      }
    } catch {
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch {
        // ignore
      }
      state.session = null;
    }
  }
  render();
}

document.addEventListener("click", (event) => {
  const target = (event.target as HTMLElement).closest<HTMLElement>("[data-route], [data-action='toggle-theme'], [data-action='signout']");
  if (!target) return;
  if (target.dataset.action === "toggle-theme") {
    toggleTheme();
    return;
  }
  if (target.dataset.action === "signout") {
    state.signOut();
    return;
  }
  const route = target.dataset.route as Route | undefined;
  if (route) state.navigate(route);
});

window.addEventListener("popstate", () => {
  state.route = routeFromPath(window.location.pathname);
  render();
});

void boot();
