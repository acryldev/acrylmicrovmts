/** Thin fetch wrapper for the vault server API. All calls are same-origin. */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Json = Record<string, unknown>;

async function request(path: string, options: { method?: string; body?: unknown; token?: string } = {}): Promise<Json> {
  const response = await fetch(path, {
    method: options.method ?? "GET",
    headers: {
      ...(options.body === undefined ? {} : { "content-type": "application/json" }),
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
    cache: "no-store",
  });
  const text = await response.text();
  let parsed: Json = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Json;
    } catch {
      parsed = { message: text };
    }
  }
  if (!response.ok) {
    const message =
      typeof parsed.message === "string"
        ? parsed.message
        : typeof parsed.error_description === "string"
          ? parsed.error_description
          : `Request failed (${response.status})`;
    throw new ApiError(response.status, message);
  }
  return parsed;
}

export const api = {
  setup: () => request("/api/setup"),
  prelogin: (email: string) => request("/identity/accounts/prelogin", { method: "POST", body: { email } }),
  login: (email: string, passwordHash: string) =>
    request("/identity/connect/token", {
      method: "POST",
      body: {
        grant_type: "password",
        username: email,
        password: passwordHash,
        scope: "api offline_access",
        client_id: "web",
        deviceType: 9,
        deviceName: "acrylmicrovmts web",
        deviceIdentifier: `web-${crypto.randomUUID()}`,
      },
    }),
  opaqueServerKey: () => request("/identity/opaque/server-key"),
  opaqueRegisterStart: (email: string, registrationRequest: string) =>
    request("/identity/opaque/register/start", { method: "POST", body: { email, registrationRequest } }),
  setupCreate: (body: Json) => request("/api/setup/create", { method: "POST", body }),
  setupClaimStart: (setupCode: string) => request("/api/setup/claim/start", { method: "POST", body: { setupCode } }),
  setupClaim: (body: Json) => request("/api/setup/claim", { method: "POST", body }),
  sync: (token: string) => request("/api/sync", { token }),
  getCipher: (token: string, id: string) => request(`/api/ciphers/${id}`, { token }),
  createCipher: (token: string, body: Json) => request("/api/ciphers", { method: "POST", body, token }),
  updateCipher: (token: string, id: string, body: Json) => request(`/api/ciphers/${id}`, { method: "PUT", body, token }),
  deleteCipher: (token: string, id: string) => request(`/api/ciphers/${id}`, { method: "DELETE", token }),
  createFolder: (token: string, name: string) => request("/api/folders", { method: "POST", body: { name }, token }),
  renameFolder: (token: string, id: string, name: string) =>
    request(`/api/folders/${id}`, { method: "PUT", body: { name }, token }),
  deleteFolder: (token: string, id: string) => request(`/api/folders/${id}`, { method: "DELETE", token }),
  changeMasterPassword: (token: string, body: Json) =>
    request("/api/accounts/opaque/password", { method: "POST", body, token }),
  agents: (token: string) => request("/api/admin/agents", { token }),
  createAgent: (token: string, body: Json) => request("/api/admin/agents", { method: "POST", body, token }),
  revokeAgent: (token: string, agentId: string) =>
    request(`/api/admin/agents/${encodeURIComponent(agentId)}/revoke`, { method: "POST", token }),
  approveRequest: (token: string, id: string) =>
    request(`/api/admin/requests/${id}/approve`, { method: "POST", token }),
  denyRequest: (token: string, id: string) =>
    request(`/api/admin/requests/${id}/deny`, { method: "POST", token }),
  activity: (token: string) => request("/api/admin/activity", { token }),
  backup: (token: string) => request("/api/admin/backup", { token }),
};
