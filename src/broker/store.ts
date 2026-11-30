/**
 * The broker's view of the vault.
 *
 * This is the only object that can turn a secret id into plaintext, and it exists
 * only inside the broker process. The agent holds a placeholder; the vault holds
 * ciphertext; the broker holds the master key for the duration of a request.
 *
 * A production deployment keeps the master key in a KMS, unlocks it per request,
 * and never writes plaintext anywhere. The demo keeps it in memory and says so.
 */

import { decryptSecret } from "../keyring.js";
import { fail } from "../errors.js";
import type { CredentialStore, VaultRecord } from "./types.js";

export class VaultCredentialStore implements CredentialStore {
  private readonly masterKey: string;
  private readonly records = new Map<string, VaultRecord>();

  constructor(params: { masterKey: string; records?: VaultRecord[] }) {
    this.masterKey = params.masterKey;
    for (const record of params.records ?? []) this.records.set(record.secretId, record);
  }

  put(record: VaultRecord): void {
    this.records.set(record.secretId, record);
  }

  /** What an operator would see in a database dump: ciphertext only. */
  dump(): VaultRecord[] {
    return [...this.records.values()].map((record) => ({ ...record }));
  }

  async resolve(params: {
    vaultId: string;
    secretId: string;
    expectedScope: string;
  }): Promise<string> {
    const record = this.records.get(params.secretId);
    if (!record) fail("E906", `no credential named ${params.secretId}`);

    if (record.meta.tenantId !== params.vaultId) {
      fail("E906", "credential belongs to another tenant");
    }
    if (record.meta.scope !== params.expectedScope) {
      fail("E906", `credential scope ${record.meta.scope} does not match ${params.expectedScope}`);
    }

    return decryptSecret({
      box: { ciphertext: record.ciphertext, nonce: record.nonce },
      masterKey: this.masterKey,
      secretId: record.secretId,
      version: record.version,
      meta: record.meta,
    });
  }
}
