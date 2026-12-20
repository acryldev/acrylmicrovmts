import type { App } from "./app.js";
import { confirmDialog, copyToClipboard, esc, openModal, toast } from "./dom.js";
import { icon } from "./icons.js";
import type { ItemInput, ItemView, VaultSession } from "./session.js";

function matchesSearch(item: ItemView, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === "") return true;
  return [item.name, item.username, item.uri, item.scope, item.notes, ...item.fields.map((f) => `${f.name} ${f.value}`)]
    .join("\n")
    .toLowerCase()
    .includes(q);
}

function filteredItems(session: VaultSession, app: App): ItemView[] {
  return session.items.filter((item) => {
    if (app.folder === "__none__" && item.folderId !== null) return false;
    if (app.folder !== null && app.folder !== "__none__" && item.folderId !== app.folder) return false;
    return matchesSearch(item, app.search);
  });
}

function itemListHtml(session: VaultSession, app: App): string {
  const items = filteredItems(session, app);
  if (session.items.length === 0) {
    return `<div class="empty-state">
      <div class="empty-art">${icon("vault")}</div>
      <h3>Your vault is ready</h3>
      <p>Add your first secret here. It is encrypted in this browser before it reaches the server.</p>
      <button type="button" class="btn btn-primary" data-action="add-item">${icon("plus")} Add your first item</button>
    </div>`;
  }
  if (items.length === 0) {
    return `<div class="empty-state small">
      <div class="empty-art">${icon("search")}</div>
      <h3>No items found</h3>
      <p>Try a different search or choose another folder.</p>
    </div>`;
  }
  return items
    .map((item) => {
      const secondary = [item.username, item.uri].filter(Boolean).join(" · ") || "Login item";
      return `<article class="item-card" data-action="edit-item" data-item-id="${esc(item.id)}" tabindex="0" role="button" aria-label="Edit ${esc(item.name)}">
        <div class="item-icon">${icon("key")}</div>
        <div class="item-main">
          <div class="item-title-line">
            <span class="item-name">${esc(item.name)}</span>
            ${item.scope ? `<span class="chip chip-scope" title="Broker scope">${esc(item.scope)}</span>` : ""}
          </div>
          <div class="item-sub">${esc(secondary)}</div>
        </div>
        <div class="item-actions">
          ${item.username ? `<button type="button" class="btn btn-ghost btn-small copy-btn" data-action="copy-username" data-item-id="${esc(item.id)}" aria-label="Copy username for ${esc(item.name)}" title="Copy username">${icon("user")} <span>Copy username</span></button>` : ""}
          <button type="button" class="btn btn-ghost btn-small copy-btn" data-action="copy-password" data-item-id="${esc(item.id)}" aria-label="Copy password for ${esc(item.name)}" title="Copy password">${icon("key")} <span>Copy password</span></button>
          <span class="item-chevron">${icon("edit")}</span>
        </div>
      </article>`;
    })
    .join("");
}

function refreshList(root: HTMLElement, session: VaultSession, app: App): void {
  const list = root.querySelector<HTMLElement>("#items-list");
  if (list) list.innerHTML = itemListHtml(session, app);
}

function openItemModal(app: App, item?: ItemView): void {
  const session = app.session!;
  const folders = session.folders;
  const folderOptions = [
    `<option value="">No folder</option>`,
    ...folders.map(
      (folder) =>
        `<option value="${esc(folder.id)}" ${item?.folderId === folder.id ? "selected" : ""}>${esc(folder.name)}</option>`,
    ),
  ].join("");
  openModal({
    title: item ? "Edit item" : "Add item",
    size: "medium",
    body: `<form class="item-form" id="item-form" novalidate>
      <div class="form-error" id="item-error" role="alert" hidden></div>
      <label class="field"><span>Name</span>
        <input name="name" required maxlength="200" placeholder="e.g. Coolify API token" value="${esc(item?.name ?? "")}" autocomplete="off">
      </label>
      <div class="field-row">
        <label class="field"><span>Username</span>
          <input name="username" placeholder="Optional" value="${esc(item?.username ?? "")}" autocomplete="off">
        </label>
        <label class="field"><span>Password</span>
          <span class="input-with-button">
            <input name="password" type="password" placeholder="Secret value" value="${esc(item?.password ?? "")}" autocomplete="new-password">
            <button type="button" class="icon-btn input-btn" id="toggle-password" aria-label="Show password" title="Show password">${icon("eye")}</button>
          </span>
        </label>
      </div>
      <label class="field"><span>Website or URL</span>
        <input name="uri" type="text" inputmode="url" placeholder="Optional" value="${esc(item?.uri ?? "")}" autocomplete="off">
      </label>
      <div class="field-row">
        <label class="field"><span>Folder</span>
          <select name="folderId">${folderOptions}</select>
        </label>
        <label class="field"><span>Broker scope</span>
          <input name="scope" placeholder="e.g. coolify/z370n" value="${esc(item?.scope ?? "")}" autocomplete="off" spellcheck="false">
        </label>
      </div>
      <p class="field-hint">A broker scope lets an approved agent use this item without ever seeing its password.</p>
      <label class="field"><span>Notes</span>
        <textarea name="notes" rows="3" placeholder="Optional notes">${esc(item?.notes ?? "")}</textarea>
      </label>
      <div class="modal-actions item-actions-footer">
        ${item ? `<button type="button" class="btn btn-danger-ghost" id="delete-item">${icon("trash")} Delete</button>` : "<span></span>"}
        <div class="actions-right">
          <button type="button" class="btn btn-ghost" data-modal-close="true">Cancel</button>
          <button type="submit" class="btn btn-primary" id="save-item">${item ? "Save changes" : "Save item"}</button>
        </div>
      </div>
    </form>`,
    onMount: (dialog, close) => {
      const form = dialog.querySelector<HTMLFormElement>("#item-form")!;
      const error = dialog.querySelector<HTMLElement>("#item-error")!;
      const passwordInput = form.querySelector<HTMLInputElement>("input[name=password]")!;
      const toggle = dialog.querySelector<HTMLButtonElement>("#toggle-password")!;
      toggle.addEventListener("click", () => {
        const show = passwordInput.type === "password";
        passwordInput.type = show ? "text" : "password";
        toggle.innerHTML = icon(show ? "eye-off" : "eye");
        toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
      });
      dialog.querySelector<HTMLButtonElement>("#delete-item")?.addEventListener("click", async () => {
        if (!item) return;
        const confirmed = await confirmDialog({
          title: "Delete item?",
          message: `"${item.name}" will be removed from the vault. This cannot be undone.`,
          confirmLabel: "Delete item",
          danger: true,
        });
        if (!confirmed) return;
        try {
          await session.deleteItem(item.id);
          close();
          toast("Item deleted");
          app.render();
        } catch (err) {
          error.textContent = err instanceof Error ? err.message : "Could not delete item.";
          error.hidden = false;
        }
      });
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.hidden = true;
        const data = new FormData(form);
        const input: ItemInput = {
          name: String(data.get("name") ?? "").trim(),
          username: String(data.get("username") ?? ""),
          password: String(data.get("password") ?? ""),
          uri: String(data.get("uri") ?? "").trim(),
          notes: String(data.get("notes") ?? ""),
          folderId: String(data.get("folderId") ?? "") || null,
          scope: String(data.get("scope") ?? "").trim(),
        };
        if (!input.name) {
          error.textContent = "Give the item a name.";
          error.hidden = false;
          return;
        }
        const save = dialog.querySelector<HTMLButtonElement>("#save-item")!;
        save.disabled = true;
        save.textContent = "Saving…";
        try {
          if (item) await session.updateItem(item.id, input);
          else await session.createItem(input);
          close();
          toast(item ? "Changes saved" : "Item saved");
          app.render();
        } catch (err) {
          error.textContent = err instanceof Error ? err.message : "Could not save the item.";
          error.hidden = false;
          save.disabled = false;
          save.textContent = item ? "Save changes" : "Save item";
        }
      });
    },
  });
}

function openFolderModal(app: App, folder?: { id: string; name: string }): void {
  const session = app.session!;
  openModal({
    title: folder ? "Rename folder" : "New folder",
    size: "small",
    body: `<form class="item-form" id="folder-form" novalidate>
      <div class="form-error" id="folder-error" role="alert" hidden></div>
      <label class="field"><span>Folder name</span>
        <input name="name" required maxlength="100" placeholder="e.g. Work" value="${esc(folder?.name ?? "")}" autocomplete="off">
      </label>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" data-modal-close="true">Cancel</button>
        <button type="submit" class="btn btn-primary">${folder ? "Save name" : "Create folder"}</button>
      </div>
    </form>`,
    onMount: (dialog, close) => {
      const form = dialog.querySelector<HTMLFormElement>("#folder-form")!;
      const error = dialog.querySelector<HTMLElement>("#folder-error")!;
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const name = String(new FormData(form).get("name") ?? "").trim();
        if (!name) return;
        try {
          if (folder) await session.renameFolder(folder.id, name);
          else await session.createFolder(name);
          close();
          toast(folder ? "Folder renamed" : "Folder created");
          app.render();
        } catch (err) {
          error.textContent = err instanceof Error ? err.message : "Could not save folder.";
          error.hidden = false;
        }
      });
    },
  });
}

export function renderItems(container: HTMLElement, app: App): void {
  const session = app.session!;
  const folders = session.folders;
  const counts = new Map<string, number>();
  let unfiled = 0;
  for (const item of session.items) {
    if (item.folderId) counts.set(item.folderId, (counts.get(item.folderId) ?? 0) + 1);
    else unfiled += 1;
  }
  const selected = app.folder;
  const folderRow = (id: string, label: string, count: number, iconName = "folder") => `
    <button type="button" class="folder-row ${selected === id ? "active" : ""}" data-action="select-folder" data-folder-id="${esc(id)}">
      ${icon(iconName)}<span class="folder-name">${esc(label)}</span><span class="folder-count">${count}</span>
    </button>`;
  const folderList = folders
    .map(
      (folder) => `<div class="folder-item">
        ${folderRow(folder.id, folder.name, counts.get(folder.id) ?? 0)}
        <div class="folder-tools">
          <button type="button" class="icon-btn tiny" data-action="rename-folder" data-folder-id="${esc(folder.id)}" title="Rename folder" aria-label="Rename folder ${esc(folder.name)}">${icon("edit")}</button>
          <button type="button" class="icon-btn tiny" data-action="delete-folder" data-folder-id="${esc(folder.id)}" title="Delete folder" aria-label="Delete folder ${esc(folder.name)}">${icon("trash")}</button>
        </div>
      </div>`,
    )
    .join("");

  container.innerHTML = `<div class="page">
    <header class="page-head">
      <div>
        <p class="eyebrow">Your vault</p>
        <h1>Items <span class="count-pill">${session.items.length}</span></h1>
        <p class="page-sub">Secrets encrypted on this device. Search, copy and edit them here.</p>
      </div>
      <button type="button" class="btn btn-primary" data-action="add-item">${icon("plus")} Add item</button>
    </header>
    <div class="items-layout">
      <aside class="folder-panel" aria-label="Folders">
        <div class="folder-panel-head">
          <span>Folders</span>
          <button type="button" class="icon-btn tiny" data-action="new-folder" title="New folder" aria-label="New folder">${icon("folder-plus")}</button>
        </div>
        <div class="folder-scroll">
          ${folderRow("__all__", "All items", session.items.length, "vault")}
          ${folderRow("__none__", "No folder", unfiled)}
          ${folders.length > 0 ? `<div class="folder-divider"></div>${folderList}` : ""}
          <button type="button" class="folder-add-btn" data-action="new-folder">${icon("plus")} New folder</button>
        </div>
      </aside>
      <section class="items-main">
        <div class="search-row">
          <div class="search-box">
            ${icon("search")}
            <input id="item-search" type="search" placeholder="Search your vault" aria-label="Search items" value="${esc(app.search)}" autocomplete="off">
            <button type="button" class="icon-btn tiny" data-action="clear-search" aria-label="Clear search" ${app.search ? "" : "hidden"}>${icon("x")}</button>
          </div>
        </div>
        <div id="items-list">${itemListHtml(session, app)}</div>
      </section>
    </div>
  </div>`;

  const root = container.querySelector<HTMLElement>(".page")!;
  const searchInput = root.querySelector<HTMLInputElement>("#item-search");
  const clearSearchBtn = root.querySelector<HTMLButtonElement>("[data-action='clear-search']");
  searchInput?.addEventListener("input", () => {
    app.search = searchInput.value;
    if (clearSearchBtn) clearSearchBtn.hidden = app.search === "";
    refreshList(root, session, app);
  });

  root.addEventListener("click", async (event) => {
    const target = event.target as HTMLElement;
    const control = target.closest<HTMLElement>("[data-action]");
    if (!control) return;
    const action = control.dataset.action;
    if (control.closest(".item-actions") && action?.startsWith("copy")) event.stopPropagation();
    if (action === "add-item") {
      openItemModal(app);
    } else if (action === "edit-item") {
      const item = session.item(control.dataset.itemId ?? "");
      if (item) openItemModal(app, item);
    } else if (action === "copy-password") {
      const item = session.item(control.dataset.itemId ?? "");
      if (!item) return;
      const ok = await copyToClipboard(item.password);
      toast(ok ? `Password copied for ${item.name}` : "Could not copy", ok ? "ok" : "error");
    } else if (action === "copy-username") {
      const item = session.item(control.dataset.itemId ?? "");
      if (!item) return;
      const ok = await copyToClipboard(item.username);
      toast(ok ? "Username copied" : "Could not copy", ok ? "ok" : "error");
    } else if (action === "select-folder") {
      const id = control.dataset.folderId ?? "__all__";
      app.folder = id === "__all__" ? null : id;
      app.render();
    } else if (action === "new-folder") {
      openFolderModal(app);
    } else if (action === "rename-folder") {
      const folder = folders.find((entry) => entry.id === control.dataset.folderId);
      if (folder) openFolderModal(app, folder);
    } else if (action === "delete-folder") {
      const folder = folders.find((entry) => entry.id === control.dataset.folderId);
      if (!folder) return;
      const confirmed = await confirmDialog({
        title: "Delete folder?",
        message: `"${folder.name}" will be removed. Its items stay in the vault and move to No folder.`,
        confirmLabel: "Delete folder",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await session.deleteFolder(folder.id);
        if (app.folder === folder.id) app.folder = null;
        toast("Folder deleted");
        app.render();
      } catch (err) {
        toast(err instanceof Error ? err.message : "Could not delete folder.", "error");
      }
    } else if (action === "clear-search") {
      app.search = "";
      app.render();
    }
  });

  root.addEventListener("keydown", (event) => {
    const target = (event.target as HTMLElement).closest<HTMLElement>(".item-card");
    if (target && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      const item = session.item(target.dataset.itemId ?? "");
      if (item) openItemModal(app, item);
    }
  });
}
