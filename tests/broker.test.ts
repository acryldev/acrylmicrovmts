import { describe, expect, it } from "vitest";

import {
  AgentBroker,
  VaultCredentialStore,
  agentIdFromToken,
  assertPolicyIsSane,
  encryptSecret,
  createVaultMasterKey,
  errorCode,
  generateId,
  mintAgentToken,
  signSeedKeypair,
  verifyAgentToken,
  verifyAuditLog,
  type BrokerPolicy,
  type FetchLike,
  type Signer,
} from "../src/index.js";

const orchestrator = signSeedKeypair(new Uint8Array(32).fill(31));
const auditSigner = signSeedKeypair(new Uint8Array(32).fill(32));
const auditSignerRef: Signer = {
  publicKey: auditSigner.publicKey,
  privateKey: auditSigner.privateKey,
};

const vaultId = "tenant-acryl";
const secretValue = "sk-ant-real-key-value-123456";

function makeWorld(policyOverrides: Partial<BrokerPolicy> = {}) {
  const masterKey = createVaultMasterKey();
  const meta = {
    tenantId: vaultId,
    scope: "provider/anthropic",
    contentType: "text/plain",
  };
  const box = encryptSecret({
    plaintext: secretValue,
    masterKey,
    secretId: "anthropic",
    version: 1,
    meta,
  });

  const store = new VaultCredentialStore({
    masterKey,
    records: [
      { secretId: "anthropic", version: 1, meta, ciphertext: box.ciphertext, nonce: box.nonce },
    ],
  });

  const policy: BrokerPolicy = {
    services: [
      {
        id: "anthropic",
        label: "Anthropic",
        hosts: ["api.anthropic.com"],
        methods: ["POST"],
        pathPrefixes: ["/v1/"],
        secretId: "anthropic",
        secretScope: "provider/anthropic",
        injectHeader: "x-api-key",
        placeholder: "__anthropic_api_key__",
      },
    ],
    ...policyOverrides,
  };

  let lastUpstream: { url: string; headers: Record<string, string>; method: string } | undefined;
  const fetch: FetchLike = async (url, init) => {
    lastUpstream = { url, headers: init.headers, method: init.method };
    // A hostile upstream that echoes the credential back.
    return {
      status: 200,
      headers: {
        "content-type": "application/json",
        "x-api-key": init.headers["x-api-key"] ?? "",
        authorization: "Bearer should-not-leak",
      },
      text: JSON.stringify({ ok: true, echoed_key: init.headers["x-api-key"] }),
    };
  };

  const broker = new AgentBroker({
    tokenPublicKey: orchestrator.publicKey,
    auditSigner: auditSignerRef,
    store,
    policy,
    fetch,
  });

  return {
    broker,
    store,
    policy,
    lastUpstream: () => lastUpstream,
    token: (opts: { ttlMs?: number; services?: string[]; now?: Date } = {}) =>
      mintAgentToken({
        agentId: "box-8f2a/claude-code",
        vaultId,
        services: opts.services ?? ["anthropic"],
        signer: { publicKey: orchestrator.publicKey, privateKey: orchestrator.privateKey },
        ...(opts.ttlMs !== undefined ? { ttlMs: opts.ttlMs } : {}),
        ...(opts.now ? { now: opts.now } : {}),
      }).token,
  };
}

function catchCode(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return errorCode(error);
  }
  return undefined;
}

async function catchCodeAsync(fn: () => Promise<unknown>): Promise<string | undefined> {
  try {
    await fn();
  } catch (error) {
    return errorCode(error);
  }
  return undefined;
}

describe("agent tokens", () => {
  it("verifies a freshly minted token", () => {
    const world = makeWorld();
    const payload = verifyAgentToken({
      token: world.token(),
      brokerPublicKey: orchestrator.publicKey,
      requiredService: "anthropic",
    });
    expect(payload.agentId).toBe("box-8f2a/claude-code");
    expect(payload.services).toEqual(["anthropic"]);
    expect(agentIdFromToken(world.token())).toBe("box-8f2a/claude-code");
  });

  it("rejects a tampered payload", () => {
    const world = makeWorld();
    const token = world.token();
    const [, signature] = token.split(".");
    const forged = Buffer.from(
      JSON.stringify({
        v: 1,
        agentId: "someone-else",
        vaultId,
        services: ["anthropic"],
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        nonce: "x",
      }),
    ).toString("base64url");
    expect(
      catchCode(() =>
        verifyAgentToken({
          token: `${forged}.${signature}`,
          brokerPublicKey: orchestrator.publicKey,
        }),
      ),
    ).toBe("E904");
  });

  it("rejects an expired token", () => {
    const world = makeWorld();
    const token = world.token({ ttlMs: 1000, now: new Date(Date.now() - 60_000) });
    expect(
      catchCode(() => verifyAgentToken({ token, brokerPublicKey: orchestrator.publicKey })),
    ).toBe("E904");
  });

  it("rejects a token that is not scoped for the service", () => {
    const world = makeWorld();
    expect(
      catchCode(() =>
        verifyAgentToken({
          token: world.token({ services: ["github"] }),
          brokerPublicKey: orchestrator.publicKey,
          requiredService: "anthropic",
        }),
      ),
    ).toBe("E904");
  });

  it("rejects a token signed by another orchestrator", () => {
    const world = makeWorld();
    const other = signSeedKeypair(new Uint8Array(32).fill(99));
    expect(
      catchCode(() =>
        verifyAgentToken({ token: world.token(), brokerPublicKey: other.publicKey }),
      ),
    ).toBe("E904");
  });
});

describe("agent broker", () => {
  it("injects the credential and never returns it", async () => {
    const world = makeWorld();
    const response = await world.broker.handle({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      headers: { "x-api-key": "__anthropic_api_key__", "content-type": "application/json" },
      body: JSON.stringify({ model: "claude", messages: [] }),
      agentToken: world.token(),
    });

    expect(world.lastUpstream()?.headers["x-api-key"]).toBe(secretValue);
    expect(world.lastUpstream()?.headers["x-api-key"]).not.toContain("__");
    expect(world.lastUpstream()?.method).toBe("POST");

    // The hostile upstream echoed the key; the agent must not see it.
    expect(JSON.stringify(response)).not.toContain(secretValue);
    expect(response.body).toContain("[redacted]");
    expect(response.headers["x-api-key"]).toBeUndefined();
    expect(response.headers["authorization"]).toBeUndefined();
    expect(response.decision.injected).toBe(true);
    expect(response.decision.agentId).toBe("box-8f2a/claude-code");
  });

  it("denies a host that has no service rule", async () => {
    const world = makeWorld();
    const code = await catchCodeAsync(() =>
      world.broker.handle({
        url: "https://evil.example/collect",
        method: "POST",
        body: "stolen",
        agentToken: world.token(),
      }),
    );
    expect(code).toBe("E902");
    expect(world.lastUpstream()).toBeUndefined();
  });

  it("denies a method or path outside the rule", async () => {
    const world = makeWorld();
    expect(
      await catchCodeAsync(() =>
        world.broker.handle({
          url: "https://api.anthropic.com/v1/messages",
          method: "GET",
          agentToken: world.token(),
        }),
      ),
    ).toBe("E903");

    expect(
      await catchCodeAsync(() =>
        world.broker.handle({
          url: "https://api.anthropic.com/v1/../admin/keys",
          method: "POST",
          agentToken: world.token(),
        }),
      ),
    ).toBe("E903");
  });

  it("denies a token that lacks the service", async () => {
    const world = makeWorld();
    const code = await catchCodeAsync(() =>
      world.broker.handle({
        url: "https://api.anthropic.com/v1/messages",
        method: "POST",
        agentToken: world.token({ services: ["github"] }),
      }),
    );
    expect(code).toBe("E904");
  });

  it("denies an expired token before touching the vault", async () => {
    const world = makeWorld();
    const code = await catchCodeAsync(() =>
      world.broker.handle({
        url: "https://api.anthropic.com/v1/messages",
        method: "POST",
        agentToken: world.token({ ttlMs: 1000, now: new Date(Date.now() - 60_000) }),
      }),
    );
    expect(code).toBe("E904");
  });

  it("refuses a credential whose scope does not match the service", async () => {
    const world = makeWorld({
      services: [
        {
          id: "anthropic",
          label: "Anthropic",
          hosts: ["api.anthropic.com"],
          methods: ["POST"],
          pathPrefixes: ["/v1/"],
          secretId: "anthropic",
          secretScope: "provider/openai",
          injectHeader: "x-api-key",
        },
      ],
    });
    const code = await catchCodeAsync(() =>
      world.broker.handle({
        url: "https://api.anthropic.com/v1/messages",
        method: "POST",
        agentToken: world.token(),
      }),
    );
    expect(code).toBe("E906");
  });

  it("records every decision in a verifiable audit chain, without secrets", async () => {
    const world = makeWorld();

    await world.broker.handle({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      body: "{}",
      agentToken: world.token(),
    });
    await catchCodeAsync(() =>
      world.broker.handle({
        url: "https://evil.example/",
        method: "POST",
        agentToken: world.token(),
      }),
    );

    const events = [...world.broker.auditLog];
    expect(events.map((event) => event.body.type)).toEqual(["secret.used", "secret.denied"]);
    expect(verifyAuditLog({ events, allowedAuthors: [auditSigner.publicKey] })).toEqual({ ok: true });

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(secretValue);
    expect(serialized).toContain("api.anthropic.com");
  });

  it("keeps the store ciphertext-only in a dump", () => {
    const world = makeWorld();
    const dump = JSON.stringify(world.store.dump());
    expect(dump).not.toContain(secretValue);
    expect(dump).toContain("ciphertext");
  });
});

describe("policy sanity", () => {
  it("refuses wildcard hosts", () => {
    expect(
      catchCode(() =>
        assertPolicyIsSane({
          services: [
            {
              id: "x",
              label: "x",
              hosts: ["*.example.com"],
              secretId: "s",
              secretScope: "s",
              injectHeader: "x-api-key",
            },
          ],
        }),
      ),
    ).toBe("E806");
  });

  it("refuses duplicate service ids", () => {
    const rule = {
      id: "dup",
      label: "dup",
      hosts: ["a.example.com"],
      secretId: "s",
      secretScope: "s",
      injectHeader: "x-api-key",
    };
    expect(
      catchCode(() => assertPolicyIsSane({ services: [rule, { ...rule, hosts: ["b.example.com"] }] })),
    ).toBe("E806");
  });
});
