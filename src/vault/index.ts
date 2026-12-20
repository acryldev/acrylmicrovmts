/**
 * The vault server: a Bitwarden-compatible API for the official apps (spec 001).
 * Node only; the browser-safe core in `src/index.ts` does not import this.
 */

import type { Server } from "node:http";

import { createVaultServer, type VaultServerOptions } from "./server.js";
import { loadServerSecrets } from "./secrets.js";
import { FileVaultStore } from "./store.js";

export * from "./account-kit.js";
export * from "./broker-key.js";
export * from "./client.js";
export * from "./secrets.js";
export * from "./server.js";
export * from "./store.js";

export interface ServeOptions extends Partial<Pick<VaultServerOptions, "allowRegistration" | "tls" | "log" | "version">> {
  dataDir: string;
  port: number;
  host?: string;
}

/** A vault server with its data (users, items, secrets) under `dataDir`. */
export async function serveVault(options: ServeOptions): Promise<Server> {
  const server = createVaultServer({
    store: new FileVaultStore(options.dataDir),
    secrets: await loadServerSecrets(options.dataDir),
    allowRegistration: options.allowRegistration,
    tls: options.tls,
    log: options.log,
    version: options.version,
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, options.host ?? "127.0.0.1", resolve);
  });
  return server;
}
