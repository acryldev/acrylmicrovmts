/**
 * Registered agents and their pending access requests, stored beside broker keys.
 *
 * The vault server admin API writes agents.json when the owner connects, approves
 * or revokes an agent. The broker reads it fresh on every call so revocation and
 * approval take effect immediately without a restart. Pending requests are one
 * small file each under requests/, so the broker and the admin API never rewrite
 * the same request file concurrently.
 */

import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { fail } from "../errors.js";
import type { AgentTokenPayload } from "./types.js";

export interface AgentRecord {
  agentId: string;
  vaultId: string;
  services: string[];
  tokenHash: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
}

export interface AgentsFile {
  version: 1;
  agents: AgentRecord[];
}

export type RequestStatus = "pending" | "approved" | "denied";

export interface AgentRequestRecord {
  id: string;
  agentId: string;
  vaultId: string;
  serviceId: string;
  reason: string | null;
  requestedAt: string;
  status: RequestStatus;
  decidedAt?: string;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export const agentTokenHash = (token: string): string => createHash("sha256").update(token).digest("base64");

export const agentsFile = (stateDir: string): string => join(stateDir, "agents.json");
export const requestsDir = (stateDir: string): string => join(stateDir, "requests");
export const requestFile = (stateDir: string, id: string): string => join(requestsDir(stateDir), `${id}.json`);

const writePrivateAtomic = (file: string, value: unknown): void => {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.tmp`;
  writeFileSync(temp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, file);
};

export function loadAgents(stateDir: string): AgentsFile {
  const file = agentsFile(stateDir);
  if (!existsSync(file)) return { version: 1, agents: [] };
  const parsed: unknown = JSON.parse(readFileSync(file, "utf8"));
  if (!isObject(parsed) || parsed.version !== 1 || !Array.isArray(parsed.agents)) {
    throw new Error(`agents file ${file} is invalid`);
  }
  const agents = parsed.agents.filter(isObject).map((entry) => {
    if (
      typeof entry.agentId !== "string" ||
      typeof entry.vaultId !== "string" ||
      !Array.isArray(entry.services) ||
      entry.services.some((service) => typeof service !== "string") ||
      typeof entry.tokenHash !== "string" ||
      typeof entry.createdAt !== "string" ||
      typeof entry.expiresAt !== "string"
    ) {
      throw new Error(`agents file ${file} has an invalid record`);
    }
    return {
      agentId: entry.agentId,
      vaultId: entry.vaultId,
      services: [...entry.services] as string[],
      tokenHash: entry.tokenHash,
      createdAt: entry.createdAt,
      expiresAt: entry.expiresAt,
      revokedAt: typeof entry.revokedAt === "string" ? entry.revokedAt : null,
    };
  });
  return { version: 1, agents };
}

export function saveAgents(stateDir: string, file: AgentsFile): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  writePrivateAtomic(agentsFile(stateDir), file);
}

export function findAgent(file: AgentsFile, agentId: string): AgentRecord | undefined {
  return file.agents.find((agent) => agent.agentId === agentId);
}

export function upsertAgent(
  stateDir: string,
  record: AgentRecord,
): AgentRecord {
  const file = loadAgents(stateDir);
  const existing = file.agents.findIndex((agent) => agent.agentId === record.agentId);
  if (existing >= 0) file.agents[existing] = record;
  else file.agents.push(record);
  saveAgents(stateDir, file);
  return record;
}

export function revokeAgent(stateDir: string, agentId: string, at: string): AgentRecord | undefined {
  const file = loadAgents(stateDir);
  const agent = file.agents.find((entry) => entry.agentId === agentId);
  if (!agent) return undefined;
  if (!agent.revokedAt) {
    agent.revokedAt = at;
    saveAgents(stateDir, file);
  }
  return agent;
}

export function addServiceToAgent(stateDir: string, agentId: string, serviceId: string): AgentRecord | undefined {
  const file = loadAgents(stateDir);
  const agent = file.agents.find((entry) => entry.agentId === agentId);
  if (!agent) return undefined;
  if (!agent.services.includes(serviceId)) {
    agent.services.push(serviceId);
    saveAgents(stateDir, file);
  }
  return agent;
}

export function loadRequest(stateDir: string, id: string): AgentRequestRecord | undefined {
  const file = requestFile(stateDir, id);
  if (!existsSync(file)) return undefined;
  const parsed: unknown = JSON.parse(readFileSync(file, "utf8"));
  if (
    !isObject(parsed) ||
    typeof parsed.id !== "string" ||
    typeof parsed.agentId !== "string" ||
    typeof parsed.vaultId !== "string" ||
    typeof parsed.serviceId !== "string" ||
    typeof parsed.requestedAt !== "string" ||
    (parsed.status !== "pending" && parsed.status !== "approved" && parsed.status !== "denied")
  ) {
    throw new Error(`request file ${file} is invalid`);
  }
  return {
    id: parsed.id,
    agentId: parsed.agentId,
    vaultId: parsed.vaultId,
    serviceId: parsed.serviceId,
    reason: typeof parsed.reason === "string" ? parsed.reason : null,
    requestedAt: parsed.requestedAt,
    status: parsed.status,
    ...(typeof parsed.decidedAt === "string" ? { decidedAt: parsed.decidedAt } : {}),
  };
}

export function saveRequest(stateDir: string, record: AgentRequestRecord): void {
  mkdirSync(requestsDir(stateDir), { recursive: true, mode: 0o700 });
  writePrivateAtomic(requestFile(stateDir, record.id), record);
}

export function listRequests(stateDir: string): AgentRequestRecord[] {
  const dir = requestsDir(stateDir);
  if (!existsSync(dir)) return [];
  const records: AgentRequestRecord[] = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(".json") || name.endsWith(".tmp")) continue;
    try {
      const record = loadRequest(stateDir, name.slice(0, -5));
      if (record) records.push(record);
    } catch {
      // A malformed request file must not take down the Agents page.
    }
  }
  return records.sort((a, b) => a.requestedAt.localeCompare(b.requestedAt));
}

export function createRequest(
  stateDir: string,
  params: { agentId: string; vaultId: string; serviceId: string; reason?: string | null; now?: Date },
): AgentRequestRecord {
  const pending = listRequests(stateDir).find(
    (request) =>
      request.status === "pending" &&
      request.agentId === params.agentId &&
      request.serviceId === params.serviceId,
  );
  if (pending) return pending;
  const record: AgentRequestRecord = {
    id: randomUUID(),
    agentId: params.agentId,
    vaultId: params.vaultId,
    serviceId: params.serviceId,
    reason: params.reason && params.reason.trim() !== "" ? params.reason.trim().slice(0, 500) : null,
    requestedAt: (params.now ?? new Date()).toISOString(),
    status: "pending",
  };
  saveRequest(stateDir, record);
  return record;
}

export function decideRequest(stateDir: string, id: string, decision: "approved" | "denied", now = new Date()): AgentRequestRecord | undefined {
  const record = loadRequest(stateDir, id);
  if (!record) return undefined;
  const next: AgentRequestRecord = { ...record, status: decision, decidedAt: now.toISOString() };
  saveRequest(stateDir, next);
  return next;
}

/**
 * Returns the effective service ids for a verified token, enforcing the agent
 * registry when this agent was connected through the vault UI. Unknown tokens
 * keep the original stateless behavior (their signed services list).
 */
export function effectiveAgentServices(params: {
  stateDir: string;
  token: string;
  payload: AgentTokenPayload;
  now?: Date;
}): string[] {
  const file = loadAgents(params.stateDir);
  const record = findAgent(file, params.payload.agentId);
  if (!record) return params.payload.services;
  if (record.revokedAt) fail("E904", "agent has been revoked");
  if (record.tokenHash !== agentTokenHash(params.token)) fail("E904", "agent token is not valid");
  if (record.vaultId !== params.payload.vaultId) fail("E904", "agent token is not valid for this vault");
  const now = (params.now ?? new Date()).getTime();
  if (Date.parse(record.expiresAt) <= now) fail("E904", "agent token has expired");
  return record.services;
}
