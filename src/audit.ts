/**
 * Tamper-evident audit log for agent and box events.
 *
 * Deliberately smaller than the chain engine: an audit record has no reducer and
 * no permissions, it only has to prove *what happened, in what order, signed by
 * whom*. That makes it the right tool for "the agent ran this command in this
 * box under this grant", where the interesting question is history, not state.
 *
 * Each record signs `{ prevHash, event }` and is identified by the hash of the
 * whole record (author block included). Reordering breaks `prevHash`; editing any
 * field breaks the next record's `prevHash`.
 */

import { hashObject, signEnvelope, verifyEnvelope, type Signer } from "./crypto.js";

export const AUDIT_VERSION = 1;

export type AuditBody = {
  /** e.g. "box.created", "secret.attached", "tool.called". */
  type: string;
  /** ISO timestamp supplied by the writer; signed, therefore not repudiable. */
  at: string;
  /** Free-form payload. Never put plaintext secrets here. */
  data: Record<string, unknown>;
};

export type AuditEvent = {
  v: 1;
  prevHash: string | null;
  author: string;
  body: AuditBody;
  signature: string;
};

export function eventHash(event: AuditEvent): string {
  return hashObject(event);
}

export function appendAuditEvent(params: {
  prev?: AuditEvent;
  type: string;
  data?: Record<string, unknown>;
  signer: Signer;
  at?: Date;
}): AuditEvent {
  const prevHash = params.prev ? eventHash(params.prev) : null;
  const body: AuditBody = {
    type: params.type,
    at: (params.at ?? new Date()).toISOString(),
    data: params.data ?? {},
  };
  const signature = signEnvelope(
    "audit/event",
    { prevHash, body: body as unknown as Record<string, unknown> },
    params.signer.privateKey,
  );
  return { v: AUDIT_VERSION, prevHash, author: params.signer.publicKey, body, signature };
}

/**
 * Verify a complete log. Returns the first broken index, or `null` when the whole
 * log is consistent.
 */
export function verifyAuditLog(params: {
  events: AuditEvent[];
  allowedAuthors?: string[];
}): { ok: true } | { ok: false; index: number; reason: string } {
  let previousHash: string | null = null;

  for (let index = 0; index < params.events.length; index += 1) {
    const event = params.events[index] as AuditEvent;

    if (params.allowedAuthors && !params.allowedAuthors.includes(event.author)) {
      return { ok: false, index, reason: "author is not allowed" };
    }
    if (event.v !== AUDIT_VERSION) {
      return { ok: false, index, reason: "unsupported version" };
    }
    if (event.prevHash !== previousHash) {
      return { ok: false, index, reason: "prevHash does not match the previous event" };
    }
    const signatureOk = verifyEnvelope(
      "audit/event",
      { prevHash: event.prevHash, body: event.body as unknown as Record<string, unknown> },
      event.signature,
      event.author,
    );
    if (!signatureOk) return { ok: false, index, reason: "signature is invalid" };

    previousHash = eventHash(event);
  }

  return { ok: true };
}
