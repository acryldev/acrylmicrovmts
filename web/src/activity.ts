import type { App } from "./app.js";
import { api } from "./api.js";
import { esc, formatTime, toast } from "./dom.js";
import { icon } from "./icons.js";

interface ActivityRow {
  index: number;
  type: string;
  at: string;
  agentId: string;
  serviceId: string | null;
  serviceLabel: string | null;
  summary: string;
  method: string | null;
  path: string | null;
  status: number | null;
  code: string | null;
  reason: string | null;
  auditHash: string;
}

interface ActivityPayload {
  verified: boolean;
  count: number;
  events: ActivityRow[];
  verdict: { ok: true } | { ok: false; reason: string };
}

function rowHtml(row: ActivityRow): string {
  const kind = row.type === "secret.denied" ? "denied" : row.type === "access.requested" ? "requested" : "used";
  const iconName = kind === "denied" ? "alert" : kind === "requested" ? "key" : "shield";
  const badge =
    kind === "denied"
      ? `<span class="status-pill off">Refused</span>`
      : kind === "requested"
        ? `<span class="status-pill warn">Request</span>`
        : row.status !== null
          ? `<span class="status-pill on">${esc(row.status)}</span>`
          : "";
  const detailParts: string[] = [];
  if (row.method && row.path) detailParts.push(`${row.method} ${row.path}`);
  if (row.reason) detailParts.push(row.reason);
  const detail = detailParts.join(" · ");
  return `<article class="activity-row activity-${kind}">
    <div class="activity-icon">${icon(iconName)}</div>
    <div class="activity-main">
      <div class="activity-summary">${esc(row.summary)}</div>
      ${detail ? `<div class="activity-detail">${esc(detail)}</div>` : ""}
    </div>
    <div class="activity-side">
      <time class="activity-time" datetime="${esc(row.at)}">${esc(formatTime(row.at))}</time>
      ${badge}
    </div>
  </article>`;
}

export function renderActivity(container: HTMLElement, app: App): void {
  container.innerHTML = `<div class="page">
    <header class="page-head">
      <div>
        <p class="eyebrow">Tamper-evident record</p>
        <h1>Activity</h1>
        <p class="page-sub">Every agent use and refusal, signed and chained. The log is verified on this page.</p>
      </div>
      <button type="button" class="btn btn-ghost" data-action="refresh-activity">${icon("activity")} Refresh</button>
    </header>
    <div id="activity-body"><div class="loading-card"><span class="spinner"></span> Checking the signed log…</div></div>
  </div>`;
  const body = container.querySelector<HTMLElement>("#activity-body")!;
  const session = app.session!;

  const load = async () => {
    try {
      const payload = (await api.activity(session.accessToken)) as unknown as ActivityPayload;
      const banner = payload.verified
        ? `<div class="verify-banner verified">${icon("shield")} <span><strong>Signed log verified</strong> · ${payload.count} event${payload.count === 1 ? "" : "s"} in the chain</span></div>`
        : `<div class="verify-banner failed">${icon("alert")} <span><strong>Signed log check failed</strong> · ${esc(payload.verdict.ok ? "" : payload.verdict.reason)}</span></div>`;
      const rows = [...payload.events].reverse();
      body.innerHTML = `${banner}${
        rows.length === 0
          ? `<div class="empty-state small">
              <div class="empty-art">${icon("activity")}</div>
              <h3>No agent activity yet</h3>
              <p>When an agent calls a service through the broker, its allowed use or refusal appears here.</p>
              <button type="button" class="btn btn-primary" data-action="go-agents">${icon("agents")} Connect an agent</button>
            </div>`
          : `<div class="activity-list">${rows.map(rowHtml).join("")}</div>`
      }`;
    } catch (error) {
      body.innerHTML = `<div class="form-error">${esc(error instanceof Error ? error.message : "Could not load activity.")}</div>`;
    }
  };

  const page = container.querySelector<HTMLElement>(".page")!;
  page.addEventListener("click", (event) => {
    const target = (event.target as HTMLElement).closest<HTMLElement>("[data-action]");
    if (!target) return;
    if (target.dataset.action === "refresh-activity") {
      void load().then(() => toast("Activity refreshed"));
    } else if (target.dataset.action === "go-agents") {
      app.navigate("agents");
    }
  });
  void load();
}
