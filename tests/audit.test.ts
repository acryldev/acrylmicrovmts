import { describe, expect, it } from "vitest";

import {
  appendAuditEvent,
  eventHash,
  signSeedKeypair,
  verifyAuditLog,
  type AuditEvent,
} from "../src/index.js";

const agent = signSeedKeypair(new Uint8Array(32).fill(71));
const other = signSeedKeypair(new Uint8Array(32).fill(72));

function sampleLog(): AuditEvent[] {
  const first = appendAuditEvent({
    type: "box.created",
    data: { boxId: "b1", image: "python:slim" },
    signer: agent,
    at: new Date("2026-01-01T00:00:00.000Z"),
  });
  const second = appendAuditEvent({
    prev: first,
    type: "secret.attached",
    data: { boxId: "b1", secretId: "s1", host: "api.openai.com" },
    signer: agent,
    at: new Date("2026-01-01T00:00:01.000Z"),
  });
  const third = appendAuditEvent({
    prev: second,
    type: "tool.called",
    data: { boxId: "b1", tool: "http.request" },
    signer: agent,
    at: new Date("2026-01-01T00:00:02.000Z"),
  });
  return [first, second, third];
}

describe("audit log", () => {
  it("verifies a well-formed log", () => {
    expect(verifyAuditLog({ events: sampleLog() })).toEqual({ ok: true });
  });

  it("chains hashes so the order is provable", () => {
    const [first, second, third] = sampleLog();
    expect(first?.prevHash).toBeNull();
    expect(second?.prevHash).toBe(eventHash(first as AuditEvent));
    expect(third?.prevHash).toBe(eventHash(second as AuditEvent));
  });

  it("detects reordering", () => {
    const [first, second, third] = sampleLog();
    const result = verifyAuditLog({ events: [first as AuditEvent, third as AuditEvent, second as AuditEvent] });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it("detects a tampered payload", () => {
    const log = sampleLog();
    const second = log[1] as AuditEvent;
    const tampered: AuditEvent = {
      ...second,
      body: { ...second.body, data: { boxId: "b1", secretId: "s1", host: "evil.example" } },
    };
    const result = verifyAuditLog({ events: [log[0] as AuditEvent, tampered, log[2] as AuditEvent] });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it("detects a swapped author", () => {
    const log = sampleLog();
    const swapped = { ...(log[0] as AuditEvent), author: other.publicKey };
    const result = verifyAuditLog({ events: [swapped] });
    expect(result.ok).toBe(false);
  });

  it("enforces an author allow-list", () => {
    const log = sampleLog();
    expect(verifyAuditLog({ events: log, allowedAuthors: [agent.publicKey] }).ok).toBe(true);
    expect(verifyAuditLog({ events: log, allowedAuthors: [other.publicKey] }).ok).toBe(false);
  });

  it("refuses a truncated prefix", () => {
    const log = sampleLog();
    expect(verifyAuditLog({ events: [log[1] as AuditEvent] }).ok).toBe(false);
  });
});
