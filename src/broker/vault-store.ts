/**
 * The broker's view of the Bitwarden-compatible vault.
 *
 * The vault server writes `vault.json`; the owner edits items through the
 * standard Bitwarden clients. The broker reads the encrypted ciphers from that
 * file, unwraps the enrolled account's user key with the broker private key,
 * and decrypts only the login item the service rule names. Nothing is cached:
 * an edit made in a Bitwarden client is visible to the next brokered call.
 */

import { readFileSync } from "node:fs";

import { fail } from "../errors.js";
import { decryptCipherData } from "../vault/client.js";
import { unwrapUserKeyFromBroker } from "../vault/broker-key.js";
import type { CredentialStore } from "./types.js";

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export type BitwardenVaultStoreOptions = {
  /** Path of the vault server's `vault.json`. */
  readonly vaultFile: string;
  /** The broker RSA private key (PKCS8 DER, base64). */
  readonly brokerPrivateKey: string;
};

export class BitwardenVaultCredentialStore implements CredentialStore {
  constructor(private readonly options: BitwardenVaultStoreOptions) {}

  async resolve(params: {
    vaultId: string;
    secretId: string;
    expectedScope: string;
  }): Promise<string> {
    let snapshot: Json;
    try {
      const parsed = JSON.parse(readFileSync(this.options.vaultFile, "utf8")) as unknown;
      if (!isObject(parsed)) fail("E906", "vault file is unreadable");
      snapshot = parsed;
    } catch {
      fail("E906", "vault file is unavailable");
    }

    const users = Array.isArray(snapshot.users) ? snapshot.users.filter(isObject) : [];
    const user = users.find(
      (entry) =>
        entry.id === params.vaultId ||
        (typeof entry.email === "string" && entry.email.toLowerCase() === params.vaultId.toLowerCase()),
    );
    if (!user || typeof user.brokerKey !== "string") fail("E906", "credential unavailable");

    let userKey: Buffer;
    try {
      userKey = unwrapUserKeyFromBroker(user.brokerKey, this.options.brokerPrivateKey);
    } catch {
      fail("E906", "credential unavailable");
    }

    const ciphers = Array.isArray(snapshot.ciphers) ? snapshot.ciphers.filter(isObject) : [];
    let matched = false;
    for (const cipher of ciphers) {
      if (cipher.userId !== user.id || cipher.deletedDate != null || !isObject(cipher.data)) continue;
      let data: Json;
      try {
        data = decryptCipherData(cipher.data, userKey);
      } catch {
        continue;
      }
      if (data.name !== params.secretId) continue;
      matched = true;
      const fields = Array.isArray(data.fields) ? data.fields.filter(isObject) : [];
      const scopeField = fields.find((field) => field.name === "broker_scope");
      if (scopeField === undefined || scopeField.value !== params.expectedScope) {
        fail("E906", `credential scope does not match ${params.expectedScope}`);
      }
      const login = isObject(data.login) ? data.login : undefined;
      if (login === undefined || typeof login.password !== "string" || login.password.length === 0) {
        fail("E906", "credential item has no password");
      }
      return login.password;
    }
    fail("E906", matched ? "credential unavailable" : `no credential named ${params.secretId}`);
  }
}
