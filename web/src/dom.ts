/** Small DOM helpers shared by the views. Everything user-derived is escaped. */

export function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function toast(message: string, tone: "ok" | "error" | "info" = "ok"): void {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const node = document.createElement("div");
  node.className = `toast toast-${tone}`;
  node.setAttribute("role", "status");
  node.textContent = message;
  root.append(node);
  window.setTimeout(() => {
    node.classList.add("toast-out");
    window.setTimeout(() => node.remove(), 250);
  }, 2600);
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.append(area);
      area.select();
      const ok = document.execCommand("copy");
      area.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

export function downloadFile(name: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const now = new Date();
  const sameDay = date.toDateString() === now.toDateString();
  if (sameDay) return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return date.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
}

export function relativeFuture(iso: string): string {
  const ms = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(ms)) return "";
  if (ms <= 0) return "expired";
  const days = Math.round(ms / 86400000);
  if (days >= 1) return `in ${days} day${days === 1 ? "" : "s"}`;
  const hours = Math.round(ms / 3600000);
  return `in ${hours} hour${hours === 1 ? "" : "s"}`;
}

// ---- modal --------------------------------------------------------------------

export interface ModalOptions {
  title?: string;
  body: string;
  size?: "small" | "medium" | "wide";
  onMount?: (dialog: HTMLElement, close: () => void) => void;
}

let escapeHandler: ((event: KeyboardEvent) => void) | undefined;

export function closeModal(): void {
  const root = document.getElementById("modal-root");
  if (!root) return;
  root.innerHTML = "";
  document.body.classList.remove("modal-open");
  if (escapeHandler) {
    document.removeEventListener("keydown", escapeHandler);
    escapeHandler = undefined;
  }
}

export function openModal(options: ModalOptions): void {
  const root = document.getElementById("modal-root");
  if (!root) return;
  closeModal();
  root.innerHTML = `<div class="modal-backdrop" data-modal-close="true">
    <section class="modal modal-${options.size ?? "medium"}" role="dialog" aria-modal="true" aria-label="${esc(options.title ?? "Dialog")}">
      ${options.title ? `<header class="modal-head"><h2>${esc(options.title)}</h2><button type="button" class="icon-btn" data-modal-close="true" aria-label="Close">✕</button></header>` : ""}
      <div class="modal-body">${options.body}</div>
    </section>
  </div>`;
  document.body.classList.add("modal-open");
  const dialog = root.querySelector<HTMLElement>(".modal")!;
  root.querySelectorAll<HTMLElement>("[data-modal-close]").forEach((el) => {
    el.addEventListener("click", (event) => {
      if (el.classList.contains("modal-backdrop") && event.target !== el) return;
      closeModal();
    });
  });
  escapeHandler = (event) => {
    if (event.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", escapeHandler);
  options.onMount?.(dialog, closeModal);
  const focusable = dialog.querySelector<HTMLElement>("input, select, textarea, button:not(.icon-btn)");
  focusable?.focus();
}

export function confirmDialog(params: { title: string; message: string; confirmLabel: string; danger?: boolean }): Promise<boolean> {
  return new Promise((resolve) => {
    openModal({
      title: params.title,
      size: "small",
      body: `<div class="confirm-body"><p>${esc(params.message)}</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-confirm-no>Cancel</button>
          <button type="button" class="btn ${params.danger ? "btn-danger" : "btn-primary"}" data-confirm-yes>${esc(params.confirmLabel)}</button>
        </div></div>`,
      onMount: (dialog, close) => {
        dialog.querySelector("[data-confirm-no]")?.addEventListener("click", () => {
          close();
          resolve(false);
        });
        dialog.querySelector("[data-confirm-yes]")?.addEventListener("click", () => {
          close();
          resolve(true);
        });
      },
    });
  });
}

// ---- theme --------------------------------------------------------------------

const THEME_KEY = "acryl-vault-theme";

export function initTheme(): void {
  try {
    const stored = localStorage.getItem(THEME_KEY);
    if (stored === "light" || stored === "dark") document.documentElement.dataset.theme = stored;
  } catch {
    // storage unavailable: follow the system
  }
}

export function currentTheme(): "light" | "dark" {
  const explicit = document.documentElement.dataset.theme;
  if (explicit === "light" || explicit === "dark") return explicit;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function toggleTheme(): void {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // ignore
  }
}

export function themeButton(): string {
  return `<button type="button" class="icon-btn theme-toggle" data-action="toggle-theme" aria-label="Switch light or dark theme" title="Switch light or dark theme">
    <span class="theme-icon theme-icon-light">☾</span><span class="theme-icon theme-icon-dark">☀</span>
  </button>`;
}
