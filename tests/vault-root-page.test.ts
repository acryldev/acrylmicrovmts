import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { MemoryVaultStore, createVaultServer, newServerSecrets } from "../src/vault/index.js";

async function start(options: { allowRegistration?: boolean; webDir?: string } = {}) {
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

describe("the web client at /", () => {
  let running: Awaited<ReturnType<typeof start>>;
  let webDir: string;

  beforeAll(async () => {
    webDir = mkdtempSync(join(tmpdir(), "acrylmicrovmts-web-"));
    mkdirSync(join(webDir, "assets"));
    writeFileSync(
      join(webDir, "index.html"),
      '<!doctype html><html><head><title>acrylmicrovmts</title><link rel="stylesheet" href="/assets/app.css"></head><body><div id="app"></div><script type="module" src="/assets/app.js"></script></body></html>',
    );
    writeFileSync(join(webDir, "assets", "app.js"), "console.log('vault');\n");
    writeFileSync(join(webDir, "assets", "app.css"), "body { color: black; }\n");
    running = await start({ webDir });
  });

  afterAll(async () => {
    await running.stop();
    rmSync(webDir, { recursive: true, force: true });
  });

  it("serves the single-page app for / and client routes, with a CSP that allows OPAQUE WASM", async () => {
    for (const path of ["/", "/index.html", "/items", "/agents", "/activity", "/settings"]) {
      const response = await fetch(`${running.base}${path}`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/html");
      const csp = response.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("'wasm-unsafe-eval'");
      expect(csp).toContain("frame-ancestors 'none'");
      const html = await response.text();
      expect(html).toContain("<title>acrylmicrovmts</title>");
      expect(html).not.toContain("acrylmicrovmts register");
      expect(html).not.toContain("Prototype");
    }
  });

  it("serves built assets with the right content type and refuses traversal", async () => {
    const js = await fetch(`${running.base}/assets/app.js`);
    expect(js.status).toBe(200);
    expect(js.headers.get("content-type")).toContain("text/javascript");
    expect(await js.text()).toContain("vault");
    const css = await fetch(`${running.base}/assets/app.css`);
    expect(css.headers.get("content-type")).toContain("text/css");
    const missing = await fetch(`${running.base}/assets/missing.js`);
    expect(missing.status).toBe(404);
    const traversal = await fetch(`${running.base}/assets/%2e%2e/%2e%2e/package.json`);
    expect(traversal.status).toBe(404);
  });

  it("leaves the JSON API alone and keeps unknown API routes JSON 404", async () => {
    const alive = await fetch(`${running.base}/alive`);
    expect(alive.headers.get("content-type")).toContain("application/json");
    expect(typeof (await alive.json())).toBe("string");
    const missing = await fetch(`${running.base}/api/does-not-exist`);
    expect(missing.status).toBe(404);
    expect(missing.headers.get("content-type")).toContain("application/json");
  });
});

describe("the fallback when the web bundle is absent", () => {
  it("still calls itself acrylmicrovmts and has no operator commands", async () => {
    const running = await start({ allowRegistration: false, webDir: "/nonexistent-web-dir" });
    try {
      const html = await (await fetch(`${running.base}/`)).text();
      expect(html).toContain("acrylmicrovmts");
      expect(html).not.toContain("acrylmicrovmts register");
      expect(html).not.toContain("Prototype");
    } finally {
      await running.stop();
    }
  });
});
