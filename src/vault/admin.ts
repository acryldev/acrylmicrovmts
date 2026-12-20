/**
 * Owner-facing admin operations behind the web client's Agents, Activity and
 * Settings pages. These run in the vault server process and share the broker
 * state directory with the broker; the broker reads agents.json fresh per call.
 */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { eventHash, type AuditEvent } from "../audit.js";
import {
  addServiceToAgent,
  agentTokenHash,
  decideRequest,
  findAgent,
  listRequests,
  loadAgents,
  loadRequest,
  revokeAgent,
  upsertAgent,
  type AgentRecord,
  type AgentRequestRecord,
} from "../broker/agents.js";
import { describeService, plainServiceName, plainServiceVerb } from "../broker/policy.js";
import { loadBrokerAudit, loadBrokerKeys, loadBrokerPolicy } from "../broker/state.js";
import { mintAgentToken } from "../broker/token.js";
import type { BrokerPolicy, ServiceRule } from "../broker/types.js";

export class AdminError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const publicAgent = (record: AgentRecord) => ({
  agentId: record.agentId,
  vaultId: record.vaultId,
  services: record.services,
  createdAt: record.createdAt,
  expiresAt: record.expiresAt,
  revokedAt: record.revokedAt,
});

const serviceSummary = (service: ServiceRule) => ({
  id: service.id,
  plainName: plainServiceName(service),
  verb: plainServiceVerb(service),
  label: service.label,
  description: describeService(service),
});

const policyOrEmpty = (stateDir: string): BrokerPolicy => {
  try {
    return loadBrokerPolicy(stateDir);
  } catch {
    return { services: [] };
  }
};

const safeAudit = (stateDir: string): AuditEvent[] => {
  try {
    const keys = loadBrokerKeys(stateDir);
    return loadBrokerAudit(stateDir, keys);
  } catch {
    return [];
  }
};

export interface AgentOverview {
  agentId: string;
  vaultId: string;
  services: string[];
  scopes: Array<{ id: string; plainName: string; verb: string; label: string; description: string }>;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastSummary: string | null;
}

export function activitySummary(event: AuditEvent, policy: BrokerPolicy): string {
  const data = event.body.data ?? {};
  const agentId = typeof data.agentId === "string" ? data.agentId : "unknown";
  const serviceId = typeof data.serviceId === "string" ? data.serviceId : undefined;
  const service = policy.services.find((entry) => entry.id === serviceId);
  const serviceName = service ? plainServiceName(service) : (serviceId ?? "a service");
  if (event.body.type === "secret.used") {
    return `agent ${agentId} ${plainServiceVerb(service)} ${serviceName}`;
  }
  if (event.body.type === "secret.denied") {
    const method = typeof data.method === "string" ? data.method : "";
    const path = typeof data.path === "string" ? data.path : "";
    const target = `${method} ${path}`.trim() || serviceName;
    return `agent ${agentId} was refused ${target}`;
  }
  if (event.body.type === "access.requested") {
    return `agent ${agentId} asked for access to ${serviceName}`;
  }
  return `${event.body.type} by agent ${agentId}`;
}

export function listAgentsView(stateDir: string): {
  agents: AgentOverview[];
  requests: Array<AgentRequestRecord & { plainName: string }>;
  services: Array<ReturnType<typeof serviceSummary>>;
} {
  const policy = policyOrEmpty(stateDir);
  const file = loadAgents(stateDir);
  const events = safeAudit(stateDir);
  const lastByAgent = new Map<string, AuditEvent>();
  for (const event of events) {
    const agentId = event.body.data?.agentId;
    if (typeof agentId === "string") lastByAgent.set(agentId, event);
  }
  const services = policy.services.map(serviceSummary);
  const agents = file.agents.map((agent) => {
    const last = lastByAgent.get(agent.agentId);
    return {
      ...publicAgent(agent),
      scopes: agent.services.map((id) => {
        const rule = policy.services.find((entry) => entry.id === id);
        return rule ? serviceSummary(rule) : { id, plainName: id, verb: "call", label: id, description: id };
      }),
      lastUsedAt: last?.body.at ?? null,
      lastSummary: last ? activitySummary(last, policy) : null,
    };
  });
  const requests = listRequests(stateDir)
    .filter((request) => request.status === "pending")
    .map((request) => {
      const rule = policy.services.find((entry) => entry.id === request.serviceId);
      return { ...request, plainName: rule ? plainServiceName(rule) : request.serviceId };
    });
  return { agents, requests, services };
}

export function connectAgent(params: {
  stateDir: string;
  brokerUrl: string;
  vaultId: string;
  agentId: string;
  services: string[];
  ttlDays?: number;
  now?: Date;
  /** Shell command that starts the MCP server; default `npx acrylmicrovmts mcp`. */
  mcpCommand?: string;
}): { agent: ReturnType<typeof publicAgent>; token: string; oneLine: string } {
  const agentId = params.agentId.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$/.test(agentId)) {
    throw new AdminError(400, "Agent name must be 1 to 100 characters: letters, digits, dot, underscore, colon, slash or dash.");
  }
  const policy = loadBrokerPolicy(params.stateDir);
  const known = new Set(policy.services.map((service) => service.id));
  const services = [...new Set(params.services.map((entry) => entry.trim()).filter((entry) => entry !== ""))];
  if (services.length === 0) throw new AdminError(400, "Choose at least one scope.");
  for (const service of services) {
    if (!known.has(service)) throw new AdminError(400, `Unknown scope: ${service}`);
  }
  const ttlDays = params.ttlDays ?? 30;
  if (!Number.isFinite(ttlDays) || ttlDays < 1 || ttlDays > 365) throw new AdminError(400, "Expiry must be 1 to 365 days.");
  const now = params.now ?? new Date();
  const keys = loadBrokerKeys(params.stateDir);
  const { token, payload } = mintAgentToken({
    agentId,
    vaultId: params.vaultId,
    services,
    signer: keys.orchestrator,
    ttlMs: Math.round(ttlDays * 24 * 3600 * 1000),
    now,
  });
  const record: AgentRecord = {
    agentId,
    vaultId: params.vaultId,
    services,
    tokenHash: agentTokenHash(token),
    createdAt: now.toISOString(),
    expiresAt: payload.expiresAt,
    revokedAt: null,
  };
  upsertAgent(params.stateDir, record);
  const oneLine = params.mcpCommand?.includes("{{token}}")
    ? params.mcpCommand.replaceAll("{{token}}", token)
    : `ACRYL_BROKER_URL='${params.brokerUrl}' ACRYL_AGENT_TOKEN='${token}' ${params.mcpCommand ?? "npx acrylmicrovmts mcp"}`;
  return { agent: publicAgent(record), token, oneLine };
}

export function revokeAgentView(stateDir: string, agentId: string, now = new Date()): ReturnType<typeof publicAgent> {
  const record = revokeAgent(stateDir, agentId, now.toISOString());
  if (!record) throw new AdminError(404, "Agent not found.");
  return publicAgent(record);
}

export function decideRequestView(
  stateDir: string,
  requestId: string,
  decision: "approved" | "denied",
): { request: AgentRequestRecord; agent?: ReturnType<typeof publicAgent> } {
  const request = loadRequest(stateDir, requestId);
  if (!request) throw new AdminError(404, "Request not found.");
  if (request.status !== "pending") throw new AdminError(409, `Request was already ${request.status}.`);
  const decided = decideRequest(stateDir, requestId, decision);
  if (!decided) throw new AdminError(404, "Request not found.");
  if (decision === "approved") {
    const agent = addServiceToAgent(stateDir, request.agentId, request.serviceId);
    if (!agent) throw new AdminError(404, "Agent for this request no longer exists.");
    return { request: decided, agent: publicAgent(agent) };
  }
  return { request: decided };
}

export interface ActivityRow {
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

export function activityView(stateDir: string): {
  verified: boolean;
  count: number;
  events: ActivityRow[];
  verdict: { ok: true } | { ok: false; reason: string };
} {
  let events: AuditEvent[];
  try {
    const keys = loadBrokerKeys(stateDir);
    events = loadBrokerAudit(stateDir, keys);
  } catch (error) {
    return {
      verified: false,
      count: 0,
      events: [],
      verdict: { ok: false, reason: error instanceof Error ? error.message : String(error) },
    };
  }
  const policy = policyOrEmpty(stateDir);
  const rows = events.map((event, index): ActivityRow => {
    const data = event.body.data ?? {};
    const serviceId = typeof data.serviceId === "string" ? data.serviceId : null;
    const rule = serviceId ? policy.services.find((entry) => entry.id === serviceId) : undefined;
    return {
      index,
      type: event.body.type,
      at: event.body.at,
      agentId: typeof data.agentId === "string" ? data.agentId : "unknown",
      serviceId,
      serviceLabel: rule?.label ?? serviceId,
      summary: activitySummary(event, policy),
      method: typeof data.method === "string" ? data.method : null,
      path: typeof data.path === "string" ? data.path : null,
      status: typeof data.status === "number" ? data.status : null,
      code: typeof data.code === "string" ? data.code : null,
      reason: typeof data.reason === "string" ? data.reason : null,
      auditHash: eventHash(event),
    };
  });
  return { verified: true, count: rows.length, events: rows, verdict: { ok: true } };
}

const readOptional = (file: string): string | undefined => {
  try {
    return existsSync(file) ? readFileSync(file, "utf8") : undefined;
  } catch {
    return undefined;
  }
};

export function backupBundle(params: { vaultDataDir?: string; brokerStateDir?: string; now?: Date }): {
  version: 1;
  createdAt: string;
  files: Record<string, string>;
} {
  const files: Record<string, string> = {};
  const add = (name: string, file: string | undefined) => {
    if (!file) return;
    const text = readOptional(file);
    if (text !== undefined) files[name] = text;
  };
  if (params.vaultDataDir) {
    add("vault/vault.json", join(params.vaultDataDir, "vault.json"));
    add("vault/secrets.json", join(params.vaultDataDir, "secrets.json"));
    add("vault/setup.json", join(params.vaultDataDir, "setup.json"));
  }
  if (params.brokerStateDir) {
    add("broker/keys.json", join(params.brokerStateDir, "keys.json"));
    add("broker/policy.json", join(params.brokerStateDir, "policy.json"));
    add("broker/agents.json", join(params.brokerStateDir, "agents.json"));
    add("broker/audit.jsonl", join(params.brokerStateDir, "audit.jsonl"));
    const requests = join(params.brokerStateDir, "requests");
    if (existsSync(requests)) {
      for (const name of readdirSync(requests)) {
        if (name.endsWith(".json")) add(`broker/requests/${name}`, join(requests, name));
      }
    }
  }
  return { version: 1, createdAt: (params.now ?? new Date()).toISOString(), files };
}
