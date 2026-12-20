/**
 * Stdio MCP server for agents: list the services an agent token may use and call
 * them through the broker without ever handling a raw credential.
 *
 * Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout, the MCP stdio
 * transport. Nothing is logged to stdout; diagnostics go to stderr.
 */

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

export interface McpOptions {
  brokerUrl: string;
  token: string;
  version: string;
  fetchImpl?: typeof fetch;
}

type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const textResult = (value: unknown, isError = false) => ({
  content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }],
  ...(isError ? { isError: true } : {}),
});

const TOOLS = [
  {
    name: "list_services",
    description: "List the broker services this agent token may use, with plain-language descriptions and base URLs.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "call_service",
    description:
      "Call an allowed broker service. The broker injects the real credential and never returns it. Pass serviceId and a path (for example /api/v1/applications); optional method, headers and body.",
    inputSchema: {
      type: "object",
      properties: {
        serviceId: { type: "string", description: "Service id from list_services." },
        path: { type: "string", description: "Request path (or URL path) on the service, for example /api/v1/applications." },
        method: { type: "string", description: "HTTP method, default GET.", enum: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] },
        headers: { type: "object", additionalProperties: { type: "string" }, description: "Optional request headers." },
        body: { type: "string", description: "Optional request body string." },
      },
      required: ["serviceId", "path"],
      additionalProperties: false,
    },
  },
  {
    name: "request_access",
    description: "Ask the vault owner for access to a broker service scope that this agent does not have yet.",
    inputSchema: {
      type: "object",
      properties: {
        serviceId: { type: "string" },
        reason: { type: "string", description: "Short reason the owner will see." },
      },
      required: ["serviceId"],
      additionalProperties: false,
    },
  },
];

async function brokerFetch(options: McpOptions, path: string, init: RequestInit = {}): Promise<{ status: number; json: Json }> {
  const doFetch = options.fetchImpl ?? fetch;
  const response = await doFetch(new URL(path, options.brokerUrl), init);
  const text = await response.text();
  let json: Json = {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (isObject(parsed)) json = parsed;
  } catch {
    json = { ok: false, message: text || `HTTP ${response.status}` };
  }
  return { status: response.status, json };
}

const authHeaders = (options: McpOptions) => ({ authorization: `Bearer ${options.token}` });

async function listServices(options: McpOptions): Promise<{ status: number; json: Json }> {
  return brokerFetch(options, "/v1/services", { method: "GET", headers: authHeaders(options) });
}

async function callTool(options: McpOptions, name: string, args: Json) {
  if (!options.token) return textResult("ACRYL_AGENT_TOKEN is not set.", true);
  if (name === "list_services") {
    const { status, json } = await listServices(options);
    return textResult(json, status >= 400 || json.ok === false);
  }
  if (name === "call_service") {
    const serviceId = typeof args.serviceId === "string" ? args.serviceId : "";
    const path = typeof args.path === "string" ? args.path : "";
    if (!serviceId || !path) return textResult("serviceId and path are required.", true);
    const listed = await listServices(options);
    if (listed.status >= 400 || listed.json.ok === false) return textResult(listed.json, true);
    const services = Array.isArray(listed.json.services) ? listed.json.services.filter(isObject) : [];
    const service = services.find((entry) => entry.id === serviceId);
    if (!service || typeof service.baseUrl !== "string") {
      return textResult(`Service ${serviceId} is not in this agent's allowed scopes. Use list_services.`, true);
    }
    const url = new URL(path, service.baseUrl).toString();
    const method = typeof args.method === "string" && args.method !== "" ? args.method.toUpperCase() : "GET";
    let headers: Record<string, string> | undefined;
    if (isObject(args.headers)) {
      headers = {};
      for (const [key, value] of Object.entries(args.headers)) {
        if (typeof value === "string") headers[key] = value;
      }
    }
    const body = typeof args.body === "string" ? args.body : undefined;
    const { status, json } = await brokerFetch(options, "/v1/call", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        agentToken: options.token,
        url,
        method,
        ...(headers === undefined ? {} : { headers }),
        ...(body === undefined ? {} : { body }),
      }),
    });
    return textResult(json, status >= 400 || json.ok === false);
  }
  if (name === "request_access") {
    const serviceId = typeof args.serviceId === "string" ? args.serviceId : "";
    if (!serviceId) return textResult("serviceId is required.", true);
    const reason = typeof args.reason === "string" ? args.reason : undefined;
    const { status, json } = await brokerFetch(options, "/v1/request", {
      method: "POST",
      headers: { "content-type": "application/json", ...authHeaders(options) },
      body: JSON.stringify({ serviceId, ...(reason === undefined ? {} : { reason }) }),
    });
    return textResult(json, status >= 400 || json.ok === false);
  }
  return textResult(`Unknown tool: ${name}`, true);
}

/** Handle one decoded JSON-RPC message; returns the response object or undefined for notifications. */
export async function handleMcpMessage(options: McpOptions, message: unknown): Promise<Json | undefined> {
  if (!isObject(message)) return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  const method = typeof message.method === "string" ? message.method : "";
  const id = message.id;
  const isNotification = !("id" in message);
  if (isNotification) return undefined;
  if (method === "initialize") {
    const params = isObject(message.params) ? message.params : {};
    const protocolVersion = typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-06-18";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "acrylmicrovmts", version: options.version },
        instructions:
          "Use list_services to see allowed services. Use call_service with serviceId and path to make a brokered call; the broker injects the credential. Use request_access if a scope is missing.",
      },
    };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  if (method === "tools/call") {
    const params = isObject(message.params) ? message.params : {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = isObject(params.arguments) ? params.arguments : {};
    try {
      const result = await callTool(options, name, args);
      return { jsonrpc: "2.0", id, result };
    } catch (error) {
      return {
        jsonrpc: "2.0",
        id,
        result: textResult(error instanceof Error ? error.message : String(error), true),
      };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export async function runMcpServer(options: McpOptions & { input?: Readable; output?: Writable }): Promise<void> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const rl = createInterface({ input, crlfDelay: Infinity });
  for await (const line of rl) {
    if (line.trim() === "") continue;
    let message: unknown;
    try {
      message = JSON.parse(line) as unknown;
    } catch {
      output.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`);
      continue;
    }
    const response = await handleMcpMessage(options, message);
    if (response !== undefined) output.write(`${JSON.stringify(response)}\n`);
  }
}
