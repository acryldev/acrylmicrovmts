/**
 * Agent tokens.
 *
 * A token is a signed statement: "agent X, in tenant vault V, may use services
 * [..] until T". It is signed by the orchestrator, not by the agent, and it is
 * short-lived on purpose. The broker verifies it before touching a credential,
 * so revoking access is as cheap as letting a token expire.
 *
 * Format: `<base64url(payload JSON)>.<signature>`. The signature covers the
 * canonical payload with the `broker/token` domain, so a token cannot be moved
 * between brokers or protocol versions.
 */

import { z } from "zod";

import {
  fromB64,
  signEnvelope,
  sodium,
  toB64,
  verifyEnvelope,
  type Signer,
} from "../crypto.js";
import { fail } from "../errors.js";
import type { AgentTokenPayload } from "./types.js";

export const AgentTokenSchema = z.object({
  v: z.literal(1),
  agentId: z.string().min(1),
  vaultId: z.string().min(1),
  services: z.array(z.string().min(1)),
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  nonce: z.string(),
});

const DEFAULT_TTL_MS = 15 * 60 * 1000;

export function mintAgentToken(params: {
  agentId: string;
  vaultId: string;
  services: string[];
  signer: Signer;
  ttlMs?: number;
  now?: Date;
}): { token: string; payload: AgentTokenPayload } {
  if (params.services.length === 0) fail("E904", "a token needs at least one service");
  const now = params.now ?? new Date();
  const payload: AgentTokenPayload = {
    v: 1,
    agentId: params.agentId,
    vaultId: params.vaultId,
    services: [...params.services],
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + (params.ttlMs ?? DEFAULT_TTL_MS)).toISOString(),
    nonce: toB64(sodium.randombytes_buf(16)),
  };

  const body = toB64(sodium.from_string(JSON.stringify(payload)));
  const signature = signEnvelope("broker/token", payload as unknown as Record<string, unknown>, params.signer.privateKey);
  return { token: `${body}.${signature}`, payload };
}

export function verifyAgentToken(params: {
  token: string;
  brokerPublicKey: string;
  now?: Date;
  requiredService?: string;
}): AgentTokenPayload {
  const [body, signature] = params.token.split(".");
  if (!body || !signature) fail("E904", "malformed agent token");

  let decoded: unknown;
  try {
    decoded = JSON.parse(new TextDecoder().decode(fromB64(body)));
  } catch {
    fail("E904", "malformed agent token payload");
  }

  const parsed = AgentTokenSchema.safeParse(decoded);
  if (!parsed.success) fail("E904", "agent token payload is not valid");
  const payload = parsed.data;

  const ok = verifyEnvelope(
    "broker/token",
    payload as unknown as Record<string, unknown>,
    signature,
    params.brokerPublicKey,
  );
  if (!ok) fail("E904", "agent token signature is invalid");

  const now = (params.now ?? new Date()).getTime();
  if (Date.parse(payload.expiresAt) <= now) fail("E904", "agent token has expired");
  if (Date.parse(payload.issuedAt) > now + 60_000) fail("E904", "agent token is not valid yet");

  if (params.requiredService && !payload.services.includes(params.requiredService)) {
    fail("E904", `agent token is not scoped for ${params.requiredService}`);
  }

  return payload;
}

/** Convenience for callers that want the agent id out of a token they hold. */
export function agentIdFromToken(token: string): string | undefined {
  const [body] = token.split(".");
  if (!body) return undefined;
  try {
    const parsed = AgentTokenSchema.safeParse(
      JSON.parse(new TextDecoder().decode(fromB64(body))),
    );
    return parsed.success ? parsed.data.agentId : undefined;
  } catch {
    return undefined;
  }
}
