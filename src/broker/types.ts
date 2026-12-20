/**
 * Types for the agent broker: credentials an agent may *use* but not *read*.
 *
 * The model is deliberately small. An agent gets a short-lived token that names
 * the services it may reach. It sends requests to the broker; the broker decides,
 * injects the real credential, forwards, and records the use. The agent never
 * receives the credential, and neither does its environment or its snapshots.
 */

import type { SecretMeta } from "../keyring.js";

/** One outbound API the broker is allowed to reach on an agent's behalf. */
export type ServiceRule = {
  /** Stable id used in tokens, policies and audit records. */
  id: string;
  /** Human label, for logs and admin UIs. */
  label: string;
  /** Optional plain-language description for the owner-facing Agents page. */
  description?: string;
  /** Exact hostnames. No wildcards: a wildcard here is an exfiltration path. */
  hosts: string[];
  /** Exact ports allowed on those hosts. Omitted: any port the host answers on. */
  ports?: number[];
  /** Methods allowed. Default: GET. */
  methods?: ("GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD")[];
  /** Path prefixes allowed. Default: ["/"]. */
  pathPrefixes?: string[];
  /** Vault secret this service injects. Absent for a no-secret local health check. */
  secretId?: string;
  /** Expected `scope` on the stored secret, checked before use. */
  secretScope?: string;
  /** Header the credential is written into. */
  injectHeader?: string;
  /** Optional prefix, e.g. "Bearer ". */
  injectPrefix?: string;
  /** Upstream scheme when the rule is not plain http; defaults to http unless the port is 443. */
  protocol?: "http" | "https";
  /** Placeholder the agent may send in its own headers; replaced by the broker. */
  placeholder?: string;
  /** Response headers that must never reach the agent. */
  stripResponseHeaders?: string[];
};

export type BrokerPolicy = {
  services: ServiceRule[];
};

export type AgentTokenPayload = {
  v: 1;
  /** Who the token is for, e.g. "box-8f2a/claude-code". */
  agentId: string;
  /** Tenant vault the broker may read for this agent. */
  vaultId: string;
  /** Service ids this token may use. */
  services: string[];
  /** ISO timestamps, both signed. */
  issuedAt: string;
  expiresAt: string;
  /** Random, so two tokens issued in the same second differ. */
  nonce: string;
};

export type BrokeredRequest = {
  /** Where the agent wants to go. */
  url: string;
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
  /** Agent-supplied headers. The placeholder may appear here. */
  headers?: Record<string, string>;
  body?: string;
  /** Short-lived credential minted by the orchestrator. */
  agentToken: string;
};

export type BrokeredResponse = {
  status: number;
  /** Headers after redaction. */
  headers: Record<string, string>;
  /** Body after redaction. */
  body: string;
  /** What the broker did, for the caller's logs (no secrets in it). */
  decision: {
    allowed: true;
    serviceId: string;
    agentId: string;
    host: string;
    method: string;
    path: string;
    injected: boolean;
    auditHash: string;
  };
};

/** The store the broker resolves secrets from. Only the broker process holds it. */
export type CredentialStore = {
  resolve(params: {
    vaultId: string;
    secretId: string;
    expectedScope: string;
  }): Promise<string>;
};

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<{ status: number; headers: Record<string, string>; text: string }>;

export type VaultRecord = {
  secretId: string;
  version: number;
  meta: SecretMeta;
  ciphertext: string;
  nonce: string;
};
