/**
 * The broker.
 *
 * One request in, one decision, one audit record. The ordering matters:
 *
 *   1. verify the agent token (signature, expiry, scope)
 *   2. resolve the host to a service rule, or deny
 *   3. check method and path
 *   4. open the vault, inject the credential, forward
 *   5. redact the response and append a signed audit event
 *
 * The agent never receives the credential. If the upstream echoes an auth header
 * back, the broker strips it before the response leaves; if the key appears in a
 * body, it is replaced. Error messages never carry the secret either.
 */

import { appendAuditEvent, eventHash, verifyAuditLog, type AuditEvent } from "../audit.js";
import { fail } from "../errors.js";
import type { Signer } from "../crypto.js";
import { assertAllowed, assertPolicyIsSane, findService } from "./policy.js";
import { verifyAgentToken } from "./token.js";
import type {
  BrokerPolicy,
  BrokeredRequest,
  BrokeredResponse,
  CredentialStore,
  FetchLike,
} from "./types.js";

const ALWAYS_STRIP = ["authorization", "proxy-authorization", "x-api-key", "api-key"];

export type BrokerOptions = {
  /** Key that verifies agent tokens (the orchestrator's public key). */
  tokenPublicKey: string;
  /** Key the broker signs its audit records with. */
  auditSigner: Signer;
  store: CredentialStore;
  policy: BrokerPolicy;
  fetch: FetchLike;
  now?: () => Date;
  /** Requests larger than this are refused outright. */
  maxBodyBytes?: number;
  /** Audit records already persisted by a previous process; verified and continued. */
  initialAuditLog?: readonly AuditEvent[];
  /** Called for each new audit record before it is returned to the caller. */
  onAuditEvent?: (event: AuditEvent) => void;
  /** Optional registry-backed effective service list for an already verified token. */
  resolveServices?: (token: string, payload: import("./types.js").AgentTokenPayload) => string[];
};

export class AgentBroker {
  private readonly options: BrokerOptions;
  private readonly auditChain: AuditEvent[] = [];

  constructor(options: BrokerOptions) {
    assertPolicyIsSane(options.policy);
    const initial = [...(options.initialAuditLog ?? [])];
    if (initial.length > 0) {
      const verdict = verifyAuditLog({ events: initial, allowedAuthors: [options.auditSigner.publicKey] });
      if (!verdict.ok) throw new Error(`initial audit log is invalid at index ${verdict.index}: ${verdict.reason}`);
    }
    this.auditChain.push(...initial);
    this.options = options;
  }

  /** The signed chain, oldest first. Verify it with `verifyAuditLog`. */
  get auditLog(): readonly AuditEvent[] {
    return this.auditChain;
  }

  async handle(request: BrokeredRequest): Promise<BrokeredResponse> {
    const now = this.options.now?.() ?? new Date();
    const method = (request.method ?? "GET").toUpperCase();
    const url = parseUrl(request.url);
    const host = url.hostname.toLowerCase();
    const path = url.pathname || "/";
    const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);

    if (request.body && request.body.length > (this.options.maxBodyBytes ?? 2_000_000)) {
      this.deny({ code: "E901", reason: "body too large", host, method, path });
    }

    let agentId = "unknown";
    try {
      const payload = verifyAgentToken({
        token: request.agentToken,
        brokerPublicKey: this.options.tokenPublicKey,
        now,
      });
      agentId = payload.agentId;
      let services: string[];
      try {
        services = this.options.resolveServices
          ? this.options.resolveServices(request.agentToken, payload)
          : payload.services;
      } catch (error) {
        const message = error instanceof Error ? error.message.replace(/^E904:\s*/, "") : "agent token is not valid";
        this.deny({ code: "E904", reason: message, host, method, path, agentId });
      }

      const service = findService(this.options.policy, host);
      if (!service) {
        this.deny({ code: "E902", reason: `no service rule for ${host}`, host, method, path, agentId });
      }
      if (!services.includes(service.id)) {
        this.deny({
          code: "E904",
          reason: `token is not scoped for ${service.id}`,
          host,
          method,
          path,
          agentId,
        });
      }

      try {
        assertAllowed({ service, method, pathname: path, port });
      } catch (error) {
        this.deny({
          code: (error as { code?: string }).code === "E903" ? "E903" : "E901",
          reason: `${method} ${path} is not allowed for ${service.id}`,
          host,
          method,
          path,
          agentId,
        });
      }

      let secret: string | undefined;
      if (service.secretId !== undefined) {
        try {
          secret = await this.options.store.resolve({
            vaultId: payload.vaultId,
            secretId: service.secretId,
            expectedScope: service.secretScope ?? "",
          });
        } catch {
          this.deny({
            code: "E906",
            reason: "credential unavailable",
            host,
            method,
            path,
            agentId,
          });
        }
      }

      const headers = { ...(request.headers ?? {}) };
      // Whatever placeholder the agent sent is not the credential; drop it and
      // write the real one. Everything else the agent asked for stays.
      for (const [name, value] of Object.entries(headers)) {
        if (service.placeholder && value === service.placeholder) delete headers[name];
      }
      if (secret !== undefined && service.injectHeader !== undefined) {
        headers[service.injectHeader] = `${service.injectPrefix ?? ""}${secret}`;
      }

      let upstream: Awaited<ReturnType<FetchLike>>;
      try {
        upstream = await this.options.fetch(url.toString(), {
          method,
          headers,
          ...(request.body !== undefined ? { body: request.body } : {}),
        });
      } catch {
        this.deny({ code: "E905", reason: "upstream request failed", host, method, path, agentId });
      }

      const strip = new Set(
        [...ALWAYS_STRIP, ...(service.stripResponseHeaders ?? [])].map((name) => name.toLowerCase()),
      );
      const responseHeaders: Record<string, string> = {};
      for (const [name, value] of Object.entries(upstream.headers)) {
        if (!strip.has(name.toLowerCase())) responseHeaders[name] = value;
      }

      const body = redact(upstream.text, secret ?? "", service.placeholder);

      const audit = this.record("secret.used", {
        agentId,
        serviceId: service.id,
        secretId: service.secretId ?? null,
        host,
        method,
        path,
        status: upstream.status,
      });

      return {
        status: upstream.status,
        headers: responseHeaders,
        body,
        decision: {
          allowed: true,
          serviceId: service.id,
          agentId,
          host,
          method,
          path,
          injected: secret !== undefined,
          auditHash: eventHash(audit),
        },
      };
    } catch (error) {
      if ((error as { code?: string }).code?.startsWith("E9")) throw error;
      throw error;
    }
  }

  /** Append a signed non-secret audit event to the same chain (e.g. access.requested). */
  recordEvent(type: string, data: Record<string, unknown>): AuditEvent {
    return this.record(type, data);
  }

  /** Append a denial to the audit chain, then throw the matching code. */
  private deny(params: {
    code: "E901" | "E902" | "E903" | "E904" | "E905" | "E906";
    reason: string;
    host: string;
    method: string;
    path: string;
    agentId?: string;
  }): never {
    this.record("secret.denied", {
      agentId: params.agentId ?? "unknown",
      code: params.code,
      reason: params.reason,
      host: params.host,
      method: params.method,
      path: params.path,
    });
    return fail(params.code, params.reason);
  }

  private record(type: string, data: Record<string, unknown>): AuditEvent {
    const previous = this.auditChain[this.auditChain.length - 1];
    const event = appendAuditEvent({
      ...(previous ? { prev: previous } : {}),
      type,
      data,
      signer: this.options.auditSigner,
    });
    this.options.onAuditEvent?.(event);
    this.auditChain.push(event);
    return event;
  }
}

function parseUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    fail("E901", "request url is not valid");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    fail("E901", "only http(s) requests can be brokered");
  }
  return url;
}

/** Never let a credential leave in a response, including one an upstream echoed. */
function redact(body: string, secret: string, placeholder?: string): string {
  let out = body;
  if (secret.length >= 8) out = out.split(secret).join("[redacted]");
  if (placeholder) out = out.split(placeholder).join("[redacted]");
  return out;
}
