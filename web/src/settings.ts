import type { App } from "./app.js";
import { api } from "./api.js";
import { copyToClipboard, downloadFile, esc, toast } from "./dom.js";
import { icon } from "./icons.js";

function csvCell(value: string): string {
  return `"${value.replace(/"/g, '""')}"`;
}

function illustratedSteps(): string {
  return `<ol class="bitwarden-steps">
    <li>
      <div class="step-art" aria-hidden="true">
        <svg viewBox="0 0 120 82" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect x="12" y="8" width="96" height="66" rx="10" fill="var(--surface-2)" stroke="var(--border)" stroke-width="2"/>
          <rect x="24" y="22" width="72" height="12" rx="6" fill="var(--surface)" stroke="var(--border)"/>
          <circle cx="33" cy="28" r="3" fill="var(--accent)"/>
          <path d="M42 28h34" stroke="var(--muted)" stroke-width="2.5" stroke-linecap="round"/>
          <rect x="24" y="42" width="44" height="18" rx="6" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.6"/>
          <path d="M32 51h20M70 51l4 3 4-3" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div><strong>Open the Bitwarden extension</strong><span>On the sign-in screen, open <em>Logging in on</em> and choose <em>Self-hosted</em>.</span></div>
    </li>
    <li>
      <div class="step-art" aria-hidden="true">
        <svg viewBox="0 0 120 82" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect x="10" y="20" width="100" height="42" rx="10" fill="var(--surface-2)" stroke="var(--border)" stroke-width="2"/>
          <text x="22" y="35" fill="var(--muted)" font-size="8" font-family="system-ui, sans-serif">Server URL</text>
          <path d="M22 46h58" stroke="var(--accent)" stroke-width="2.5" stroke-linecap="round"/>
          <rect x="86" y="38" width="16" height="14" rx="4" fill="var(--accent)"/>
          <path d="M90 45l3 3 5-5" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div><strong>Paste this server URL and Save</strong><span>Use the copy button above, paste it into <em>Server URL</em>, and select <em>Save</em>.</span></div>
    </li>
    <li>
      <div class="step-art" aria-hidden="true">
        <svg viewBox="0 0 120 82" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect x="26" y="10" width="68" height="62" rx="12" fill="var(--surface-2)" stroke="var(--border)" stroke-width="2"/>
          <circle cx="60" cy="34" r="12" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.8"/>
          <path d="M55 34l3.5 3.5L65 30" stroke="var(--accent)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M44 53h32M48 60h24" stroke="var(--muted)" stroke-width="2.4" stroke-linecap="round"/>
        </svg>
      </div>
      <div><strong>Log in with your account email and master password</strong><span>Your items sync straight into Bitwarden. Edits here and there see the same vault.</span></div>
    </li>
  </ol>`;
}

export function renderSettings(container: HTMLElement, app: App): void {
  const session = app.session!;
  const serverUrl = window.location.origin;
  const agentAccess = app.desktop?.agentAccess === true;
  const desktopSwitch = app.desktop !== undefined && typeof window.acrylDesktop !== "undefined";
  container.innerHTML = `<div class="page settings-page">
    <header class="page-head">
      <div>
        <p class="eyebrow">Account &amp; connections</p>
        <h1>Settings</h1>
        <p class="page-sub">Signed in as <strong>${esc(session.email)}</strong>.</p>
      </div>
    </header>

    <div class="settings-grid">
      <section class="card settings-card">
        <div class="card-head">
          <div class="card-icon">${icon("lock")}</div>
          <div><h2>Change master password</h2><p>Re-protect your vault key. Your items stay intact and Bitwarden apps use the new password right after.</p></div>
        </div>
        <form id="password-form" class="item-form" novalidate>
          <div class="form-error" id="password-error" role="alert" hidden></div>
          <div class="form-success" id="password-success" role="status" hidden></div>
          <div class="field-row three">
            <label class="field"><span>Current password</span><input name="current" type="password" autocomplete="current-password" required></label>
            <label class="field"><span>New password</span><input name="new" type="password" autocomplete="new-password" minlength="8" required></label>
            <label class="field"><span>Confirm new password</span><input name="confirm" type="password" autocomplete="new-password" minlength="8" required></label>
          </div>
          <div class="card-actions">
            <button type="submit" class="btn btn-primary" id="change-password-btn">${icon("lock")} Change master password</button>
          </div>
        </form>
      </section>

      <section class="card settings-card">
        <div class="card-head">
          <div class="card-icon gold">${icon("link")}</div>
          <div><h2>Use with Bitwarden</h2><p>Point any standard Bitwarden client at this vault. Both apps open the same encrypted items.</p></div>
        </div>
        <div class="server-url-row">
          <div class="server-url-box"><span class="meta-label">Server URL</span><code id="server-url">${esc(serverUrl)}</code></div>
          <button type="button" class="btn btn-primary" data-action="copy-server-url">${icon("copy")} Copy URL</button>
        </div>
        ${illustratedSteps()}
      </section>

      ${desktopSwitch ? `<section class="card settings-card wide desktop-ai-card">
        <div class="card-head">
          <div class="card-icon">${icon("agents")}</div>
          <div><h2>AI agent access</h2><p>Agents can use keys you allow through the local broker without ever seeing them. Off by default.</p></div>
        </div>
        <div class="ai-switch-row">
          <input type="checkbox" id="agent-access-toggle" ${agentAccess ? "checked" : ""}>
          <label for="agent-access-toggle"><strong>Let AI agents use selected keys</strong><span>${agentAccess ? "On: the local broker is open on 127.0.0.1 and connected agents can use their selected scopes." : "Off: no broker port is open and agents cannot connect. Your vault works the same as a plain password and key vault."}</span></label>
        </div>
      </section>` : ""}

      ${app.desktop === undefined ? "" : `<section class="card settings-card wide desktop-isolation-card">
        <div class="card-head">
          <div class="card-icon">${icon("shield")}</div>
          <div><h2>MicroVM isolation: ${app.desktop.mode === "microvm" ? "on" : "off"}</h2><p>${app.desktop.mode === "microvm" ? "Your vault and broker run inside an ACRYL microVM on this computer. Your data stays in this app's data folder." : esc(app.desktop.reason?.trim() || "Your vault and broker run as local services on this computer. Your vault still works the same way.")}</p></div>
        </div>
      </section>`}

      <section class="card settings-card wide">
        <div class="card-head">
          <div class="card-icon">${icon("download")}</div>
          <div><h2>Backup &amp; export</h2><p>Keep a copy you control. The encrypted backup is safe to store privately; item exports are plain text.</p></div>
        </div>
        <div class="backup-grid">
          <div class="backup-option">
            <div><strong>Encrypted backup</strong><span>Vault ciphertext, wrapped keys, broker keys, scopes and signed audit log. Restore needs this file.</span></div>
            <button type="button" class="btn btn-ghost" data-action="backup">${icon("download")} Download backup</button>
          </div>
          <div class="backup-option">
            <div><strong>Export items</strong><span>Decrypted items as JSON or CSV for your own records. Keep this file somewhere safe.</span></div>
            <div class="backup-actions">
              <button type="button" class="btn btn-ghost" data-action="export-json">${icon("download")} JSON</button>
              <button type="button" class="btn btn-ghost" data-action="export-csv">${icon("download")} CSV</button>
            </div>
          </div>
        </div>
      </section>
    </div>
  </div>`;

  const page = container.querySelector<HTMLElement>(".page")!;

  const agentToggle = page.querySelector<HTMLInputElement>("#agent-access-toggle");
  agentToggle?.addEventListener("change", async () => {
    const wanted = agentToggle.checked;
    agentToggle.disabled = true;
    try {
      const result = await window.acrylDesktop!.setAgentAccess(wanted);
      if (app.desktop !== undefined) {
        app.desktop = {
          mode: result.isolation.mode,
          ...(result.isolation.reason ? { reason: result.isolation.reason } : {}),
          agentAccess: result.agentAccess,
        };
      }
      app.render();
      toast(result.agentAccess ? "AI agents can now use selected keys" : "AI agents are off; the broker is closed");
    } catch (error) {
      agentToggle.checked = !wanted;
      agentToggle.disabled = false;
      toast(error instanceof Error ? error.message : "Could not change AI agent access.", "error");
    }
  });

  page.addEventListener("click", async (event) => {
    const target = (event.target as HTMLElement).closest<HTMLElement>("[data-action]");
    if (!target) return;
    const action = target.dataset.action;
    if (action === "copy-server-url") {
      const ok = await copyToClipboard(serverUrl);
      toast(ok ? "Server URL copied" : "Could not copy", ok ? "ok" : "error");
    } else if (action === "backup") {
      const button = target as HTMLButtonElement;
      const original = button.innerHTML;
      button.disabled = true;
      button.textContent = "Preparing…";
      try {
        const bundle = await api.backup(session.accessToken);
        const today = new Date().toISOString().slice(0, 10);
        downloadFile(`acryl-vault-backup-${today}.json`, JSON.stringify(bundle, null, 2), "application/json");
        toast("Encrypted backup downloaded");
      } catch (error) {
        toast(error instanceof Error ? error.message : "Could not prepare backup.", "error");
      } finally {
        button.disabled = false;
        button.innerHTML = original;
      }
    } else if (action === "export-json") {
      const folderName = (id: string | null) => session.folders.find((folder) => folder.id === id)?.name ?? "";
      const rows = session.items.map((item) => ({
        name: item.name,
        username: item.username,
        password: item.password,
        url: item.uri,
        folder: folderName(item.folderId),
        broker_scope: item.scope,
        notes: item.notes,
      }));
      const today = new Date().toISOString().slice(0, 10);
      downloadFile(`acryl-vault-items-${today}.json`, JSON.stringify(rows, null, 2), "application/json");
      toast("Items exported as JSON");
    } else if (action === "export-csv") {
      const folderName = (id: string | null) => session.folders.find((folder) => folder.id === id)?.name ?? "";
      const header = ["name", "username", "password", "url", "folder", "broker_scope", "notes"];
      const lines = [header.map(csvCell).join(",")];
      for (const item of session.items) {
        lines.push(
          [item.name, item.username, item.password, item.uri, folderName(item.folderId), item.scope, item.notes]
            .map(csvCell)
            .join(","),
        );
      }
      const today = new Date().toISOString().slice(0, 10);
      downloadFile(`acryl-vault-items-${today}.csv`, lines.join("\n") + "\n", "text/csv;charset=utf-8");
      toast("Items exported as CSV");
    }
  });

  const form = page.querySelector<HTMLFormElement>("#password-form")!;
  const errorBox = page.querySelector<HTMLElement>("#password-error")!;
  const successBox = page.querySelector<HTMLElement>("#password-success")!;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    successBox.hidden = true;
    const data = new FormData(form);
    const current = String(data.get("current") ?? "");
    const next = String(data.get("new") ?? "");
    const confirm = String(data.get("confirm") ?? "");
    if (next.length < 8) {
      errorBox.textContent = "Choose a master password with at least 8 characters.";
      errorBox.hidden = false;
      return;
    }
    if (next !== confirm) {
      errorBox.textContent = "The two new passwords do not match.";
      errorBox.hidden = false;
      return;
    }
    const button = page.querySelector<HTMLButtonElement>("#change-password-btn")!;
    button.disabled = true;
    button.textContent = "Updating…";
    try {
      await session.changeMasterPassword(current, next);
      successBox.textContent = "Master password changed. Sign in again with your new password.";
      successBox.hidden = false;
      toast("Master password changed. Sign in again.");
      const email = session.email;
      window.setTimeout(() => {
        try {
          localStorage.setItem("acryl-vault-email", email);
        } catch {
          // ignore
        }
        app.signOut();
      }, 700);
    } catch (error) {
      errorBox.textContent = error instanceof Error ? error.message : "Could not change the master password.";
      errorBox.hidden = false;
      button.disabled = false;
      button.innerHTML = `${icon("lock")} Change master password`;
    }
  });
}
