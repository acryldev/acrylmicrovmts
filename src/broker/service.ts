/**
 * The loopback broker service: a small HTTP wrapper around AgentBroker.
 *
 * It binds 127.0.0.1 only. Agents post one BrokeredRequest to `/v1/call`; the
 * broker verifies the signed agent token, enforces the service policy, reads
 * and decrypts one vault item, forwards the call, and appends the signed audit
 * record. The response and error bodies never include a credential.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

import { AgentBroker } from "./broker.js";
import { E2EEError } from "../errors.js";
import {
  createRequest,
  effectiveAgentServices,
  findAgent,
  loadAgents,
} from "./agents.js";
import { describeService, plainServiceName, plainServiceVerb, serviceBaseUrl } from "./policy.js";
import {
  appendBrokerAudit,
  loadBrokerAudit,
  loadBrokerKeys,
  loadBrokerPolicy,
} from "./state.js";
import { verifyAgentToken } from "./token.js";
import type { BrokeredRequest, FetchLike } from "./types.js";
import { BitwardenVaultCredentialStore } from "./vault-store.js";

const MAX_REQUEST_BYTES = 4 * 1024 * 1024;

export type BrokerServiceOptions = {
  readonly stateDir: string;
  readonly vaultFile: string;
  readonly host?: string;
  readonly port?: number;
  /** Desktop microVM only: let the broker listen on 0.0.0.0 inside the guest, whose host publishes loopback ports only. */
  readonly allowNonLoopback?: boolean;
  readonly fetch?: FetchLike;
  readonly now?: () => Date;
};

export type RunningBrokerService = {
  readonly server: Server;
  readonly port: number;
  readonly url: string;
  readonly broker: AgentBroker;
  close(): Promise<void>;
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const failureStatus: Readonly<Record<string, number>> = {
  E901: 400,
  E902: 403,
  E903: 403,
  E904: 401,
  E905: 502,
  E906: 503,
};

const sendJson = (response: ServerResponse, status: number, body: unknown): void => {
  const text = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    "cache-control": "no-store",
  });
  response.end(text);
};

const readBody = (request: IncomingMessage): Promise<string> =>
  new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    request.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > MAX_REQUEST_BYTES) {
        reject(new Error("request body is too large"));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });

const brokeredRequest = (body: unknown): BrokeredRequest => {
  if (!isObject(body)) throw new E2EEError("E901", "request body must be a JSON object");
  if (typeof body.agentToken !== "string") throw new E2EEError("E901", "agentToken is required");
  if (typeof body.url !== "string") throw new E2EEError("E901", "url is required");
  if (body.method !== undefined && typeof body.method !== "string") throw new E2EEError("E901", "method must be a string");
  if (body.body !== undefined && typeof body.body !== "string") throw new E2EEError("E901", "body must be a string");
  let headers: Record<string, string> | undefined;
  if (body.headers !== undefined) {
    if (!isObject(body.headers)) throw new E2EEError("E901", "headers must be an object");
    headers = {};
    for (const [name, value] of Object.entries(body.headers)) {
      if (typeof value !== "string") throw new E2EEError("E901", `header ${name} must be a string`);
      headers[name] = value;
    }
  }
  return {
    agentToken: body.agentToken,
    url: body.url,
    ...(body.method === undefined ? {} : { method: body.method as BrokeredRequest["method"] }),
    ...(headers === undefined ? {} : { headers }),
    ...(body.body === undefined ? {} : { body: body.body }),
  };
};

const plainMessage = (code: string, message: string): string =>
  message.startsWith(`${code}: `) ? message.slice(code.length + 2) : message;

export async function startBrokerService(options: BrokerServiceOptions): Promise<RunningBrokerService> {
  const host = options.host ?? "127.0.0.1";
  const vmWildcard = options.allowNonLoopback === true && host === "0.0.0.0";
  if (host !== "127.0.0.1" && !vmWildcard) throw new Error("the broker binds 127.0.0.1 only");
  const keys = loadBrokerKeys(options.stateDir);
  const policy = loadBrokerPolicy(options.stateDir);
  const events = loadBrokerAudit(options.stateDir, keys);
  const store = new BitwardenVaultCredentialStore({
    vaultFile: options.vaultFile,
    brokerPrivateKey: keys.brokerEncryption.privateKey,
  });
  const fetchImpl: FetchLike =
    options.fetch ??
    (async (url, init) => {
      const response = await fetch(url, {
        method: init.method,
        headers: init.headers,
        ...(init.body === undefined ? {} : { body: init.body }),
        redirect: "error",
      });
      const headers: Record<string, string> = {};
      response.headers.forEach((value, name) => {
        headers[name] = value;
      });
      return { status: response.status, headers, text: await response.text() };
    });
  const broker = new AgentBroker({
    tokenPublicKey: keys.orchestrator.publicKey,
    auditSigner: keys.audit,
    store,
    policy,
    fetch: fetchImpl,
    initialAuditLog: events,
    onAuditEvent: (event) => appendBrokerAudit(options.stateDir, event),
    resolveServices: (token, payload) =>
      effectiveAgentServices({
        stateDir: options.stateDir,
        token,
        payload,
        ...(options.now === undefined ? {} : { now: options.now() }),
      }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });

  const now = () => options.now?.() ?? new Date();
  const sendError = (response: ServerResponse, error: unknown, fallbackStatus = 403): void => {
    if (error instanceof E2EEError) {
      sendJson(response, failureStatus[error.code] ?? fallbackStatus, {
        ok: false,
        code: error.code,
        message: plainMessage(error.code, error.message),
      });
      return;
    }
    sendJson(response, 500, { ok: false, code: "internal", message: "the broker could not handle the request" });
  };
  const bearerToken = (request: IncomingMessage): string => {
    const header = request.headers.authorization;
    if (typeof header !== "string" || !header.startsWith("Bearer ") || header.length <= 7) {
      throw new E2EEError("E904", "agent token is required");
    }
    return header.slice(7);
  };
  const verifyAgent = (token: string, requireRegistered = false) => {
    const payload = verifyAgentToken({ token, brokerPublicKey: keys.orchestrator.publicKey, now: now() });
    const services = effectiveAgentServices({ stateDir: options.stateDir, token, payload, now: now() });
    if (requireRegistered) {
      const record = findAgent(loadAgents(options.stateDir), payload.agentId);
      if (!record) throw new E2EEError("E904", "agent is not registered");
    }
    return { payload, services };
  };
  const readJsonBody = async (request: IncomingMessage): Promise<Record<string, unknown>> => {
    const text = await readBody(request);
    let parsed: unknown;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      throw new E2EEError("E901", "request body is not valid JSON");
    }
    if (!isObject(parsed)) throw new E2EEError("E901", "request body must be a JSON object");
    return parsed;
  };

  const server = createServer((request, response) => {
    void (async () => {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      if (request.method === "GET" && url.pathname === "/health") {
        sendJson(response, 200, { ok: true });
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/services") {
        try {
          const { payload, services } = verifyAgent(bearerToken(request));
          const allowed = policy.services
            .filter((service) => services.includes(service.id))
            .map((service) => ({
              id: service.id,
              plainName: plainServiceName(service),
              verb: plainServiceVerb(service),
              label: service.label,
              description: describeService(service),
              baseUrl: serviceBaseUrl(service),
              methods: service.methods ?? ["GET"],
              pathPrefixes: service.pathPrefixes ?? ["/"],
              placeholder: service.placeholder ?? null,
            }));
          sendJson(response, 200, { ok: true, agentId: payload.agentId, services: allowed });
        } catch (error) {
          sendError(response, error, 401);
        }
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/request") {
        try {
          const token = bearerToken(request);
          const { payload, services } = verifyAgent(token, true);
          const body = await readJsonBody(request);
          const serviceId = typeof body.serviceId === "string" ? body.serviceId.trim() : "";
          if (!serviceId || serviceId.length > 100) throw new E2EEError("E901", "serviceId is required");
          const reason = typeof body.reason === "string" ? body.reason.slice(0, 500) : null;
          const service = policy.services.find((entry) => entry.id === serviceId);
          if (!service) throw new E2EEError("E902", `no service rule for ${serviceId}`);
          if (services.includes(serviceId)) {
            sendJson(response, 200, { ok: true, status: "allowed" });
            return;
          }
          const record = createRequest(options.stateDir, {
            agentId: payload.agentId,
            vaultId: payload.vaultId,
            serviceId,
            reason,
            now: now(),
          });
          // Only append the signed event when this call created the request, not on a duplicate ask.
          const existing = broker.auditLog.some(
            (event) =>
              event.body.type === "access.requested" &&
              event.body.data.requestId === record.id,
          );
          if (!existing) {
            broker.recordEvent("access.requested", {
              agentId: payload.agentId,
              vaultId: payload.vaultId,
              serviceId,
              requestId: record.id,
              reason: record.reason,
            });
          }
          sendJson(response, 200, { ok: true, id: record.id, status: record.status });
        } catch (error) {
          sendError(response, error, 401);
        }
        return;
      }
      if (request.method !== "POST" || url.pathname !== "/v1/call") {
        sendJson(response, 404, { ok: false, code: "E901", message: "not found" });
        return;
      }
      let body: BrokeredRequest;
      try {
        const parsed = await readJsonBody(request);
        body = brokeredRequest(parsed);
      } catch (error) {
        const code = error instanceof E2EEError ? error.code : "E901";
        const message = error instanceof Error ? error.message : String(error);
        sendJson(response, failureStatus[code] ?? 400, { ok: false, code, message: plainMessage(code, message) });
        return;
      }
      try {
        const result = await broker.handle(body);
        sendJson(response, 200, { ok: true, ...result });
      } catch (error) {
        sendError(response, error, 403);
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 14322, host, () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : (options.port ?? 14322);
  return {
    server,
    port,
    url: `http://${host}:${port}`,
    broker,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
