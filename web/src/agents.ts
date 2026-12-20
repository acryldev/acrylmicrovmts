import agentPrompt from "../../docs/agent-setup-prompt.md?raw";

import type { App } from "./app.js";
import { api } from "./api.js";
import { confirmDialog, copyToClipboard, esc, formatDate, formatTime, openModal, relativeFuture, toast } from "./dom.js";
import { icon } from "./icons.js";

interface ServiceInfo {
  id: string;
  plainName: string;
  verb: string;
  label: string;
  description: string;
}

interface AgentInfo {
  agentId: string;
  vaultId: string;
  services: string[];
  scopes: ServiceInfo[];
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastSummary: string | null;
}

interface RequestInfo {
  id: string;
  agentId: string;
  serviceId: string;
  plainName: string;
  reason: string | null;
  requestedAt: string;
  status: string;
}

interface AgentsPayload {
  agents: AgentInfo[];
  requests: RequestInfo[];
  services: ServiceInfo[];
  brokerUrl: string;
}

const scopeLabel = (scope: ServiceInfo): string => {
  const verb = scope.verb === "read" ? "Read" : scope.verb === "called" ? "Call" : scope.verb;
  return `${verb.charAt(0).toUpperCase()}${verb.slice(1)} ${scope.plainName}`;
};

function howToBody(): string {
  return `<div class="howto">
    <p class="muted">An agent gets a scoped token from this page, then talks to the local broker. It never receives the raw credential.</p>
    <h3>1. Give the agent its line</h3>
    <p>Create an agent below and hand it the one-line command. It sets the broker URL and token and starts the MCP server.</p>
    <pre class="code-block">ACRYL_BROKER_URL='http://127.0.0.1:14322' ACRYL_AGENT_TOKEN='&lt;agent token&gt;' npx acrylmicrovmts mcp</pre>
    <h3>2. What the agent can do</h3>
    <ul class="howto-list">
      <li><code>list_services</code> shows its allowed scopes in plain words.</li>
      <li><code>call_service</code> calls one allowed service with a path; the broker injects the real credential and never returns it.</li>
      <li><code>request_access</code> asks you for another scope; approve or deny it on this page.</li>
    </ul>
    <h3>Or call the broker over HTTP</h3>
    <pre class="code-block">curl -sS http://127.0.0.1:14322/v1/call \\
  -H 'content-type: application/json' \\
  -H "authorization: Bearer $ACRYL_AGENT_TOKEN" \\
  -d '{"url":"https://service.example/api","method":"GET","headers":{"authorization":"__placeholder__"}}'</pre>
    <p class="muted">Only hosts, ports, methods and paths in the agent's scopes are allowed. Every allowed call and every refusal is signed into Activity. See <a href="https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md#connect-an-agent" target="_blank" rel="noreferrer">the acrylmicrovmts guide</a> for the full setup and agent steps.</p>
  </div>`;
}

function openHowTo(): void {
  openModal({ title: "Agent how-to", size: "medium", body: howToBody() });
}

function openConnectModal(app: App, payload: AgentsPayload, rerender: () => void): void {
  const session = app.session!;
  if (payload.services.length === 0) {
    openModal({
      title: "Connect an agent",
      size: "small",
      body: `<div class="confirm-body"><p>No agent scopes are configured on this server yet. Install or start it with a broker policy file, then come back to connect an agent.</p>
        <div class="modal-actions"><button type="button" class="btn btn-primary" data-modal-close="true">Got it</button></div></div>`,
    });
    return;
  }
  const scopeOptions = payload.services
    .map(
      (service, index) => `<label class="scope-option">
        <input type="checkbox" name="scope" value="${esc(service.id)}" ${payload.services.length === 1 && index === 0 ? "checked" : ""}>
        <span class="scope-check">${icon("check")}</span>
        <span class="scope-text"><strong>${esc(scopeLabel(service))}</strong><small>${esc(service.description)}</small></span>
      </label>`,
    )
    .join("");
  openModal({
    title: "Connect an agent",
    size: "medium",
    body: `<form class="item-form" id="connect-form" novalidate>
      <div class="form-error" id="connect-error" role="alert" hidden></div>
      <label class="field"><span>Agent name</span>
        <input name="agentId" required maxlength="100" placeholder="e.g. all0e/topbar-timing" spellcheck="false" autocomplete="off">
      </label>
      <fieldset class="field scope-fieldset">
        <legend>What may it do?</legend>
        <div class="scope-options">${scopeOptions}</div>
      </fieldset>
      <p class="field-hint">The token is valid for 30 days and can be revoked here at any time. Only the token's hash is stored on the server.</p>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" data-modal-close="true">Cancel</button>
        <button type="submit" class="btn btn-primary" id="connect-submit">Create agent token</button>
      </div>
    </form>`,
    onMount: (dialog, close) => {
      const form = dialog.querySelector<HTMLFormElement>("#connect-form")!;
      const error = dialog.querySelector<HTMLElement>("#connect-error")!;
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.hidden = true;
        const data = new FormData(form);
        const agentId = String(data.get("agentId") ?? "").trim();
        const services = data.getAll("scope").map(String);
        if (!agentId) {
          error.textContent = "Give the agent a name.";
          error.hidden = false;
          return;
        }
        if (services.length === 0) {
          error.textContent = "Choose at least one scope.";
          error.hidden = false;
          return;
        }
        const submit = form.querySelector<HTMLButtonElement>("#connect-submit")!;
        submit.disabled = true;
        submit.textContent = "Creating…";
        try {
          const created = await api.createAgent(session.accessToken, { agentId, services });
          const oneLine = String(created.oneLine ?? "");
          const agent = created.agent as AgentInfo | undefined;
          rerender();
          dialog.classList.add("modal-token-result");
          dialog.querySelector(".modal-head h2")!.textContent = "Agent connected";
          dialog.querySelector<HTMLElement>(".modal-body")!.innerHTML = `<div class="token-result">
            <div class="success-ring">${icon("check")}</div>
            <h3>${esc(agent?.agentId ?? agentId)} is connected</h3>
            <p class="muted">Copy this line and give it to the agent. The token in it is shown once.</p>
            <div class="token-line">
              <code id="agent-one-line">${esc(oneLine)}</code>
              <button type="button" class="btn btn-primary btn-small" id="copy-agent-line">${icon("copy")} Copy line</button>
            </div>
            <p class="field-hint">It expires ${esc(formatDate(agent?.expiresAt ?? ""))}. You can revoke it from the Agents page any time.</p>
            <div class="modal-actions"><button type="button" class="btn btn-primary" id="done-agent">Done</button></div>
          </div>`;
          dialog.querySelector("#copy-agent-line")?.addEventListener("click", async () => {
            const ok = await copyToClipboard(oneLine);
            toast(ok ? "Agent line copied" : "Could not copy", ok ? "ok" : "error");
          });
          dialog.querySelector("#done-agent")?.addEventListener("click", () => {
            close();
            app.render();
          });
        } catch (err) {
          error.textContent = err instanceof Error ? err.message : "Could not create the agent.";
          error.hidden = false;
          submit.disabled = false;
          submit.textContent = "Create agent token";
        }
      });
    },
  });
}

export function renderAgents(container: HTMLElement, app: App): void {
  const agentAccessOff = app.desktop?.agentAccess === false;
  container.innerHTML = `<div class="page">
    <header class="page-head">
      <div>
        <p class="eyebrow">Agent access</p>
        <h1>Agents</h1>
        <p class="page-sub">Give an agent the power to use a credential without ever seeing it.</p>
      </div>
      <div class="head-actions">
        <button type="button" class="btn btn-ghost" data-action="agent-howto">${icon("help")} Agent how-to</button>
        ${agentAccessOff ? "" : `<button type="button" class="btn btn-primary" data-action="connect-agent">${icon("plus")} Connect an agent</button>`}
      </div>
    </header>
    ${agentAccessOff ? `<div class="agent-off-note">AI agent access is off. Turn on "Let AI agents use selected keys" in Settings to open the local broker and connect agents. Your vault works the same without it.</div>` : ""}
    <div id="agents-body"><div class="loading-card"><span class="spinner"></span> Loading agents…</div></div>
  </div>`;

  const page = container.querySelector<HTMLElement>(".page")!;
  const body = container.querySelector<HTMLElement>("#agents-body")!;
  const session = app.session!;
  let current: AgentsPayload | null = null;

  const load = async () => {
    try {
      current = (await api.agents(session.accessToken)) as unknown as AgentsPayload;
      renderBody(current);
    } catch (error) {
      body.innerHTML = `<div class="form-error">${esc(error instanceof Error ? error.message : "Could not load agents.")}</div>`;
    }
  };

  const renderBody = (payload: AgentsPayload) => {
    const active = payload.agents.filter((agent) => !agent.revokedAt);
    const revoked = payload.agents.filter((agent) => agent.revokedAt);
    const requestsHtml =
      payload.requests.length > 0
        ? `<section class="request-section">
            <div class="section-head"><h2>Access requests <span class="count-pill amber">${payload.requests.length}</span></h2><p>An agent asked for more. Approve to add the scope right away.</p></div>
            <div class="request-list">${payload.requests
              .map(
                (request) => `<article class="request-card">
                  <div class="request-icon">${icon("alert")}</div>
                  <div class="request-main">
                    <div class="request-title"><strong>${esc(request.agentId)}</strong> wants access to <strong>${esc(request.plainName)}</strong></div>
                    ${request.reason ? `<div class="request-reason">"${esc(request.reason)}"</div>` : ""}
                    <div class="request-time">Asked ${esc(formatTime(request.requestedAt))}</div>
                  </div>
                  <div class="request-actions">
                    <button type="button" class="btn btn-primary btn-small" data-action="approve-request" data-request-id="${esc(request.id)}">Approve</button>
                    <button type="button" class="btn btn-ghost btn-small" data-action="deny-request" data-request-id="${esc(request.id)}">Deny</button>
                  </div>
                </article>`,
              )
              .join("")}</div>
          </section>`
        : "";

    const agentCard = (agent: AgentInfo) => {
      const isRevoked = Boolean(agent.revokedAt);
      const scopes = agent.scopes.length
        ? agent.scopes
            .map(
              (scope) => `<span class="chip chip-scope" title="${esc(scope.description)}">${icon(scope.verb === "read" ? "shield" : "key")} ${esc(scopeLabel(scope))}</span>`,
            )
            .join("")
        : `<span class="muted">No scopes</span>`;
      return `<article class="agent-card ${isRevoked ? "revoked" : ""}">
        <div class="agent-card-top">
          <div class="agent-identity">
            <div class="agent-avatar">${icon("agents")}</div>
            <div>
              <div class="agent-name">${esc(agent.agentId)}</div>
              <div class="agent-meta">${isRevoked ? `Revoked ${esc(formatDate(agent.revokedAt))}` : `Added ${esc(formatDate(agent.createdAt))} · expires ${esc(relativeFuture(agent.expiresAt))}`}</div>
            </div>
          </div>
          <span class="status-pill ${isRevoked ? "off" : "on"}">${isRevoked ? "Revoked" : "Active"}</span>
        </div>
        <div class="agent-scopes">${scopes}</div>
        <div class="agent-card-bottom">
          <div class="agent-lastuse">
            <span class="meta-label">Last use</span>
            <span>${agent.lastUsedAt ? `${esc(formatTime(agent.lastUsedAt))}${agent.lastSummary ? ` · ${esc(agent.lastSummary.replace(/^agent\s+\S+\s+/, ""))}` : ""}` : "Not used yet"}</span>
          </div>
          ${isRevoked ? "" : `<button type="button" class="btn btn-danger-ghost btn-small" data-action="revoke-agent" data-agent-id="${esc(agent.agentId)}">${icon("trash")} Revoke</button>`}
        </div>
      </article>`;
    };

    const agentsHtml = payload.agents.length === 0
      ? `<div class="empty-state small">
          <div class="empty-art">${icon("agents")}</div>
          <h3>No agents connected yet</h3>
          <p>Connect an agent to give it a scoped token. It can use credentials through the broker but never read them.</p>
          ${agentAccessOff ? "" : `<button type="button" class="btn btn-primary" data-action="connect-agent">${icon("plus")} Connect an agent</button>`}
        </div>`
      : `<div class="agent-grid">${[...active, ...revoked].map(agentCard).join("")}</div>`;

    const servicesHtml = payload.services.length > 0
      ? `<section class="scopes-section">
          <div class="section-head"><h2>Available scopes</h2><p>What an agent can be allowed to reach through the broker.</p></div>
          <div class="scope-grid">${payload.services
            .map(
              (service) => `<div class="service-card">
                <div class="service-icon">${icon(service.verb === "read" ? "shield" : "key")}</div>
                <div><div class="service-name">${esc(scopeLabel(service))}</div><div class="service-desc">${esc(service.description)}</div></div>
              </div>`,
            )
            .join("")}</div>
        </section>`
      : "";

    const promptCard = `<section class="agent-prompt-card">
      <div class="agent-prompt-head">
        <div>
          <p class="eyebrow">Hands-off setup</p>
          <h2>Let an agent set this up</h2>
          <p>Copy this prompt into Claude Code, DeepSeek or another agent. It installs acrylmicrovmts and connects itself.</p>
        </div>
        <button type="button" class="btn btn-ghost" data-action="copy-agent-prompt">${icon("copy")} Copy prompt</button>
      </div>
      <pre class="agent-prompt-text" id="agent-setup-prompt">${esc(agentPrompt.trim())}</pre>
    </section>`;

    body.innerHTML = `${promptCard}${requestsHtml}
      <section class="agents-section">
        <div class="section-head"><h2>Connected agents <span class="count-pill">${active.length}</span></h2><p>What each agent can use. Revoke takes effect at once.</p></div>
        ${agentsHtml}
      </section>
      ${servicesHtml}`;

  };

  page.addEventListener("click", async (event) => {
    const target = (event.target as HTMLElement).closest<HTMLElement>("[data-action]");
    if (!target) return;
    const action = target.dataset.action;
    if (action === "connect-agent") {
      if (!current) {
        await load();
      }
      if (current) openConnectModal(app, current, () => void load());
    } else if (action === "agent-howto") {
      openHowTo();
    } else if (action === "copy-agent-prompt") {
      const ok = await copyToClipboard(agentPrompt.trim());
      toast(ok ? "Setup prompt copied" : "Could not copy", ok ? "ok" : "error");
    } else if (action === "revoke-agent") {
      const agentId = target.dataset.agentId ?? "";
      const confirmed = await confirmDialog({
        title: "Revoke agent?",
        message: `"${agentId}" will lose access immediately. Its token stops working on the next call.`,
        confirmLabel: "Revoke agent",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api.revokeAgent(session.accessToken, agentId);
        toast("Agent revoked");
        void load();
      } catch (err) {
        toast(err instanceof Error ? err.message : "Could not revoke agent.", "error");
      }
    } else if (action === "approve-request" || action === "deny-request") {
      const id = target.dataset.requestId ?? "";
      try {
        if (action === "approve-request") await api.approveRequest(session.accessToken, id);
        else await api.denyRequest(session.accessToken, id);
        toast(action === "approve-request" ? "Access approved" : "Request denied");
        void load();
      } catch (err) {
        toast(err instanceof Error ? err.message : "Could not update the request.", "error");
      }
    }
  });

  void load();
}
