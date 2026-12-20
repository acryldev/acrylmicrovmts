/**
 * The vault server: a Bitwarden-compatible API for the official apps (spec 001).
 * Node only; the browser-safe core in `src/index.ts` does not import this.
 */

import type { Server } from "node:http";

import { createVaultServer, type VaultServerOptions } from "./server.js";
import { loadServerSecrets } from "./secrets.js";
import { FileVaultStore } from "./store.js";

export * from "./account-kit.js";
export * from "./admin.js";
export * from "./broker-key.js";
export * from "./client.js";
export * from "./secrets.js";
export * from "./server.js";
export * from "./setup.js";
export * from "./store.js";

export interface ServeOptions
  extends Partial<
    Pick<
      VaultServerOptions,
      | "allowRegistration"
      | "tls"
      | "log"
      | "version"
      | "webDir"
      | "brokerStateDir"
      | "brokerUrl"
      | "setupFile"
      | "localFirstRun"
      | "pairingTokenFile"
      | "isolation"
      | "agentAccess"
      | "mcpCommand"
    >
  > {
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
    dataDir: options.dataDir,
    ...(options.webDir === undefined ? {} : { webDir: options.webDir }),
    ...(options.brokerStateDir === undefined ? {} : { brokerStateDir: options.brokerStateDir }),
    ...(options.brokerUrl === undefined ? {} : { brokerUrl: options.brokerUrl }),
    ...(options.setupFile === undefined ? {} : { setupFile: options.setupFile }),
    ...(options.localFirstRun === undefined ? {} : { localFirstRun: options.localFirstRun }),
    ...(options.pairingTokenFile === undefined ? {} : { pairingTokenFile: options.pairingTokenFile }),
    ...(options.isolation === undefined ? {} : { isolation: options.isolation }),
    ...(options.agentAccess === undefined ? {} : { agentAccess: options.agentAccess }),
    ...(options.mcpCommand === undefined ? {} : { mcpCommand: options.mcpCommand }),
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, options.host ?? "127.0.0.1", resolve);
  });
  return server;
}
