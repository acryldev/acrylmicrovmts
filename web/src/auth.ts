import type { App } from "./app.js";
import { copyToClipboard, esc, themeButton, toast } from "./dom.js";
import { icon, logo } from "./icons.js";
import { ApiError } from "./api.js";
import { VaultSession, type SetupInfo } from "./session.js";

function setupMode(setup: SetupInfo | null): "create" | "claim" | "login" | "expired" {
  if (!setup) return "login";
  if (setup.state === "create") return "create";
  if (setup.state === "claim") return "claim";
  if (setup.state === "expired") return "expired";
  return "login";
}

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong. Try again.";
}

function artPanel(): string {
  return `<div class="auth-art">
    <div class="auth-brand">${logo(34)}<span>acrylmicrovmts</span></div>
    <div class="auth-art-copy">
      <p class="eyebrow">Your secrets, your device</p>
      <h2>One calm place for the keys your agents use.</h2>
      <p class="muted">Your master password unlocks the vault only in this browser. Our server stores ciphertext, so even its operator cannot read your items.</p>
    </div>
    <div class="vault-visual" aria-hidden="true">
      <svg viewBox="0 0 420 280" fill="none" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="door" x1="120" y1="40" x2="300" y2="250" gradientUnits="userSpaceOnUse">
            <stop stop-color="var(--accent)"/><stop offset="1" stop-color="var(--accent-deep)"/>
          </linearGradient>
        </defs>
        <ellipse cx="210" cy="252" rx="150" ry="15" fill="var(--art-shadow)" opacity=".55"/>
        <rect x="105" y="32" width="210" height="205" rx="30" fill="var(--surface)" stroke="var(--border)" stroke-width="2"/>
        <rect x="132" y="55" width="156" height="159" rx="20" fill="url(#door)"/>
        <circle cx="210" cy="130" r="42" fill="none" stroke="rgba(255,255,255,.35)" stroke-width="2"/>
        <circle cx="210" cy="130" r="22" fill="rgba(255,255,255,.16)" stroke="rgba(255,255,255,.55)" stroke-width="2"/>
        <circle cx="210" cy="130" r="7" fill="#fff" opacity=".9"/>
        <path d="M210 137v22" stroke="#fff" stroke-width="4" stroke-linecap="round" opacity=".85"/>
        <path d="M132 100h-16M132 135h-16M132 170h-16" stroke="var(--border-strong)" stroke-width="3" stroke-linecap="round"/>
        <rect x="292" y="66" width="74" height="44" rx="12" fill="var(--surface)" stroke="var(--border)" stroke-width="2"/>
        <circle cx="310" cy="88" r="7" fill="var(--accent)"/>
        <path d="M325 84h26M325 93h18" stroke="var(--muted)" stroke-width="3" stroke-linecap="round"/>
        <rect x="48" y="176" width="88" height="44" rx="12" fill="var(--surface)" stroke="var(--border)" stroke-width="2"/>
        <path d="M65 198h34M72 207h20" stroke="var(--muted)" stroke-width="3" stroke-linecap="round"/>
        <circle cx="116" cy="190" r="6" fill="var(--gold)"/>
      </svg>
    </div>
    <div class="auth-art-points">
      <span>${icon("shield")} Zero-knowledge</span>
      <span>${icon("agents")} Agents without raw keys</span>
      <span>${icon("link")} Works with Bitwarden apps</span>
    </div>
  </div>`;
}

export function renderAuth(container: HTMLElement, app: App): void {
  const mode = setupMode(app.setup);
  if (mode === "expired") {
    container.innerHTML = `<div class="auth-page">
      ${artPanel()}
      <div class="auth-panel">
        <div class="auth-panel-top">${themeButton()}</div>
        <div class="auth-card">
          <div class="auth-card-brand">${logo(30)}<span>acrylmicrovmts</span></div>
          <p class="eyebrow">One-time setup</p>
          <h1>Setup code expired</h1>
          <p class="auth-intro">This one-time setup code has expired or was already used. Run the install command again to generate a fresh 30-minute code.</p>
          <pre class="code-block">npx acrylmicrovmts up</pre>
        </div>
        <p class="auth-foot">${icon("lock")} Zero-knowledge: your master password and items never leave this browser.</p>
      </div>
    </div>`;
    return;
  }
  const savedEmail = (() => {
    try {
      return localStorage.getItem("acryl-vault-email") ?? "";
    } catch {
      return "";
    }
  })();
  const storedSession = sessionStorage.getItem("acryl-vault-session");
  const resumeEmail = storedSession ? (() => { try { return String(JSON.parse(storedSession).email ?? ""); } catch { return ""; } })() : "";
  const emailValue = mode === "login" ? (savedEmail || resumeEmail) : "";

  const heading =
    mode === "create" ? "Create your vault" : mode === "claim" ? "Set your master password" : "Welcome back";
  const eyebrow = mode === "create" ? "First run" : mode === "claim" ? "One-time setup" : "acrylmicrovmts";
  const intro =
    mode === "create"
      ? "Enter the setup code printed by the installer and choose a master password. It never leaves this browser."
      : mode === "claim"
        ? `Choose a new master password for <strong>${esc(app.setup?.email ?? "your account")}</strong>. Your existing items stay exactly where they are.`
        : "Unlock your vault. Everything is decrypted in this browser.";

  const codeField =
    mode === "create" || mode === "claim"
      ? `<label class="field">
          <span>One-time setup code</span>
          <input class="mono-input" name="setupCode" autocomplete="one-time-code" spellcheck="false" autocapitalize="characters"
            placeholder="XXXX-XXXX-XXXX-XXXX-XXXX" required value="">
        </label>`
      : "";
  const emailField =
    mode === "create"
      ? `<label class="field">
          <span>Email address</span>
          <input name="email" type="email" autocomplete="username" required placeholder="you@example.com" value="${esc(emailValue)}">
        </label>`
      : mode === "login"
        ? `<label class="field">
            <span>Email address</span>
            <input name="email" type="email" autocomplete="username" required placeholder="you@example.com" value="${esc(emailValue)}">
          </label>`
        : "";
  const passwordLabel = mode === "create" ? "Choose a master password" : mode === "claim" ? "New master password" : "Master password";
  const passwordField = `<label class="field">
      <span>${passwordLabel}</span>
      <input name="password" type="password" autocomplete="${mode === "login" ? "current-password" : "new-password"}" required minlength="8" placeholder="${mode === "login" ? "Your master password" : "At least 8 characters"}">
    </label>`;
  const confirmField =
    mode === "login"
      ? ""
      : `<label class="field">
          <span>Confirm master password</span>
          <input name="confirm" type="password" autocomplete="new-password" required minlength="8" placeholder="Type it again">
        </label>`;
  const submitLabel = mode === "create" ? "Create my vault" : mode === "claim" ? "Save password and open vault" : "Unlock vault";

  container.innerHTML = `<div class="auth-page">
    ${artPanel()}
    <div class="auth-panel">
      <div class="auth-panel-top">${themeButton()}</div>
      <div class="auth-card">
        <div class="auth-card-brand">${logo(30)}<span>acrylmicrovmts</span></div>
        <p class="eyebrow">${esc(eyebrow)}</p>
        <h1>${esc(heading)}</h1>
        <p class="auth-intro">${intro}</p>
        ${mode === "login" && app.setup?.requiresSetupCode ? `<p class="inline-note">${icon("alert")} This server still has an unclaimed setup code. Open the setup page from the install output or restart the install command to see it.</p>` : ""}
        <form class="auth-form" id="auth-form" novalidate>
          <div class="form-error" id="auth-error" role="alert" hidden></div>
          ${codeField}
          ${emailField}
          ${passwordField}
          ${confirmField}
          <button class="btn btn-primary btn-large" type="submit" id="auth-submit">${submitLabel}</button>
        </form>
        ${
          mode === "login"
            ? `<button type="button" class="link-btn auth-howto" id="copy-url">${icon("copy")} Copy this vault's server URL for Bitwarden</button>`
            : ""
        }
      </div>
      <p class="auth-foot">${icon("lock")} Zero-knowledge: your master password and items never leave this browser.</p>
    </div>
  </div>`;

  const errorBox = container.querySelector<HTMLElement>("#auth-error")!;
  const form = container.querySelector<HTMLFormElement>("#auth-form")!;
  const submit = container.querySelector<HTMLButtonElement>("#auth-submit")!;

  const showError = (message: string) => {
    errorBox.textContent = message;
    errorBox.hidden = false;
  };

  container.querySelector("#copy-url")?.addEventListener("click", async () => {
    const ok = await copyToClipboard(window.location.origin);
    toast(ok ? "Server URL copied" : "Could not copy", ok ? "ok" : "error");
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    const data = new FormData(form);
    const setupCode = String(data.get("setupCode") ?? "").trim();
    const email = String(data.get("email") ?? "").trim();
    const password = String(data.get("password") ?? "");
    const confirm = String(data.get("confirm") ?? "");
    if (mode === "create" && (app.setup?.requiresSetupCode ?? true) && setupCode === "") {
      showError("Enter the one-time setup code from the installer.");
      return;
    }
    if ((mode === "create" || mode === "claim") && password.length < 8) {
      showError("Choose a master password with at least 8 characters.");
      return;
    }
    if (mode !== "login" && password !== confirm) {
      showError("The two master passwords do not match.");
      return;
    }
    submit.disabled = true;
    submit.textContent = mode === "create" ? "Creating your vault…" : mode === "claim" ? "Saving…" : "Unlocking…";
    try {
      const session =
        mode === "create"
          ? await VaultSession.createVault({ setupCode, email, password })
          : mode === "claim"
            ? await VaultSession.claimVault({ setupCode, password })
            : await VaultSession.login(email, password);
      try {
        localStorage.setItem("acryl-vault-email", session.email);
      } catch {
        // ignore
      }
      app.setup = mode === "login" ? app.setup : { state: "login" };
      app.setSession(session);
      if (mode === "claim") toast("Master password set. Your vault is ready.");
      if (mode === "create") toast("Vault created. Welcome.");
    } catch (error) {
      showError(errorText(error));
      submit.disabled = false;
      submit.textContent = submitLabel;
    }
  });
}
