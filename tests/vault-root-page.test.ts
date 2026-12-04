import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { MemoryVaultStore, createVaultServer, newServerSecrets } from "../src/vault/index.js";

async function start(options: { allowRegistration?: boolean } = {}) {
  const server = createVaultServer({
    store: new MemoryVaultStore(),
    secrets: await newServerSecrets(),
    version: "9.9.9",
    ...options,
  });
  return new Promise<{ base: string; stop: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        base: `http://127.0.0.1:${port}`,
        stop: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

describe("the page at /", () => {
  let running: Awaited<ReturnType<typeof start>>;

  beforeAll(async () => {
    running = await start();
  });

  afterAll(async () => {
    await running.stop();
  });

  it("answers / and /index.html with the same small page, and nothing external", async () => {
    for (const path of ["/", "/index.html"]) {
      const response = await fetch(`${running.base}${path}`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/html");
      expect(response.headers.get("content-security-policy")).toBe("default-src 'none'; style-src 'unsafe-inline'");

      const html = await response.text();
      expect(html).toContain("acrylmicrovmts vault server 9.9.9");
      expect(html).toContain("works with the Bitwarden apps");
      expect(html).toContain("Registration is open");
      expect(html).toContain(`acrylmicrovmts register --server ${running.base}`);
      expect(html).toContain(`bw config server ${running.base}`);
      expect(html).toContain("self-hosted");
      expect(html).toContain("https://github.com/acryldev/acrylmicrovmts/blob/main/docs/vault-server.md");
      expect(html).toContain("prefers-color-scheme: dark");
      expect(html).not.toContain("<img");
      expect(html).not.toContain("src=");
    }
  });

  it("does not put a forged Host header into the page", async () => {
    const { request } = await import("node:http");
    const port = new URL(running.base).port;
    const html = await new Promise<string>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path: "/", headers: { host: '"><form action=//evil>x' } }, (res) => {
        let body = "";
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve(body));
      });
      req.on("error", reject);
      req.end();
    });
    expect(html).not.toContain("<form");
    expect(html).not.toContain("evil");
    expect(html).toContain("127.0.0.1:8087");
  });

  it("leaves the JSON API alone", async () => {
    const response = await fetch(`${running.base}/alive`);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(typeof (await response.json())).toBe("string");
  });
});

describe("the page when registration is closed", () => {
  it("says so and offers no register command", async () => {
    const running = await start({ allowRegistration: false });
    try {
      const html = await (await fetch(`${running.base}/`)).text();
      expect(html).toContain("Registration is closed");
      expect(html).not.toContain("acrylmicrovmts register --server");
    } finally {
      await running.stop();
    }
  });
});
