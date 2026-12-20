import { describe, expect, it } from "vitest";

import { main, startupInstructions, usage } from "../src/cli.js";

function collect() {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (line: string) => out.push(line), err: (line: string) => err.push(line) } };
}

describe("the command line", () => {
  it("prints usage and exits 0 for --help and for -h", async () => {
    for (const flag of ["--help", "-h", "help"]) {
      const { out, err, io } = collect();
      expect(await main([flag], io)).toBe(0);
      expect(out.join("\n")).toBe(usage);
      expect(err).toHaveLength(0);
    }
  });

  it("prints the version and exits 0 for --version, -v and version", async () => {
    const { version } = (await import("../package.json", { with: { type: "json" } })).default as { version: string };
    for (const flag of ["--version", "-v", "version"]) {
      const { out, io } = collect();
      expect(await main([flag], io)).toBe(0);
      expect(out).toEqual([version]);
    }
  });

  it("lists every command in the help", () => {
    for (const command of ["up", "uninstall", "mcp", "serve", "register", "help", "version"]) {
      expect(usage).toMatch(new RegExp(`^  ${command} `, "m"));
    }
  });

  it("still exits 2 and prints usage to stderr with no command", async () => {
    const { out, err, io } = collect();
    expect(await main([], io)).toBe(2);
    expect(out).toHaveLength(0);
    expect(err.join("\n")).toBe(usage);
  });

  it("refuses register without its two arguments", async () => {
    const { io } = collect();
    await expect(main(["register", "--server", "https://localhost:8087"], io)).rejects.toThrow("--server and --email are required");
  });
});

describe("the startup block", () => {
  const base = { url: "https://127.0.0.1:8087", tls: true, registration: true, port: 8087, dataDir: "./vault-data" };

  it("says what it is, opens the page, and gives the next commands", () => {
    const text = startupInstructions(base).join("\n");
    expect(text).toContain("a vault server that works with the Bitwarden apps");
    expect(text).toContain("Prototype: use test entries only.");
    expect(text).toContain("Open https://127.0.0.1:8087 in a browser");
    expect(text).toContain("acrylmicrovmts register --server https://127.0.0.1:8087");
    expect(text).toContain("bw config server https://127.0.0.1:8087");
    expect(text).not.toContain("openssl");
    expect(startupInstructions(base).length).toBeLessThanOrEqual(12);
  });

  it("explains https and the certificate when serving without TLS", () => {
    const text = startupInstructions({
      url: "http://127.0.0.1:8087",
      tls: false,
      registration: true,
      port: 8087,
      dataDir: "./vault-data",
    }).join("\n");
    expect(text).toContain("need https, even on localhost");
    expect(text).toContain("openssl req -x509");
    expect(text).toContain("--tls-cert vault-cert.pem --tls-key vault-key.pem");
    expect(text).toContain("bw config server http://127.0.0.1:8087");
  });

  it("says registration is closed, and makes no account", () => {
    const text = startupInstructions({ ...base, registration: false }).join("\n");
    expect(text).toContain("Registration is closed (--no-registration)");
    expect(text).not.toContain("acrylmicrovmts register");
  });
});
