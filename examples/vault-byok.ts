/**
 * Bring-your-own-key vault: the model key the platform cannot read.
 *
 * Run with `npm run demo:vault`.
 *
 * The point of the demo is the third act: the "database dump" contains ciphertext,
 * and the secrets still open — on a second device, from the password alone.
 */

import {
  InMemoryControlPlane,
  createAccount,
  createDeviceWrapper,
  createRecoveryKey,
  createRecoveryLockbox,
  createVaultMasterKey,
  decryptSecret,
  deriveVaultKek,
  encryptSecret,
  loginAccount,
  openDeviceWrapper,
  openRecoveryLockbox,
  serverCreateSetup,
  serverGetPublicKey,
  randomBytes,
  toB64,
  unwrapMasterKey,
  wrapMasterKey,
} from "../src/index.js";

const line = (title: string) => console.log(`\n${"─".repeat(66)}\n${title}\n${"─".repeat(66)}`);

async function main() {
  const serverSetup = await serverCreateSetup();
  const pinnedServerKey = await serverGetPublicKey(serverSetup);
  const server = new InMemoryControlPlane({ serverSetup });

  line("1. Account");
  const alice = await createAccount({
    server,
    username: "alice@example.com",
    password: "correct horse battery staple",
    pinnedServerKey,
  });
  console.log(`exportKey (client only): ${alice.exportKey.slice(0, 16)}…`);

  line("2. Vault: a random master key, wrapped by a key derived from exportKey");
  const kek = deriveVaultKek(alice.exportKey);
  const masterKey = createVaultMasterKey();
  const wrappedMasterKey = wrapMasterKey({ masterKey, kek });
  console.log(`master key (client only): ${masterKey.slice(0, 16)}…`);
  console.log(`server row: vaults(wrapped_mk=${wrappedMasterKey.ciphertext.slice(0, 16)}…)`);

  line("3. Two secrets, each with its own derived key and bound metadata");
  const meta = (scope: string) => ({
    tenantId: "tenant-acryl",
    scope,
    contentType: "text/plain",
  });
  const openai = encryptSecret({
    plaintext: "sk-openai-REAL",
    masterKey,
    secretId: "secret-openai",
    version: 1,
    meta: meta("model-key/openai"),
  });
  const anthropic = encryptSecret({
    plaintext: "sk-ant-REAL",
    masterKey,
    secretId: "secret-anthropic",
    version: 1,
    meta: meta("model-key/anthropic"),
  });
  console.log(`openai ciphertext:    ${openai.ciphertext}`);
  console.log(`anthropic ciphertext: ${anthropic.ciphertext}`);

  line("4. What a database dump of the secrets table contains");
  console.log(
    JSON.stringify(
      [
        { id: "secret-openai", version: 1, ...openai },
        { id: "secret-anthropic", version: 1, ...anthropic },
      ],
      null,
      2,
    ),
  );

  line("5. Same password, second device: unwrap and read");
  const secondDevice = await loginAccount({ server, account: alice, pinnedServerKey });
  const kek2 = deriveVaultKek(secondDevice.exportKey);
  const masterKey2 = unwrapMasterKey({ box: wrappedMasterKey, kek: kek2 });
  console.log(`master key recovered: ${masterKey2 === masterKey ? "yes" : "no"}`);
  console.log(
    `openai:    ${decryptSecret({ box: openai, masterKey: masterKey2, secretId: "secret-openai", version: 1, meta: meta("model-key/openai") })}`,
  );
  console.log(
    `anthropic: ${decryptSecret({ box: anthropic, masterKey: masterKey2, secretId: "secret-anthropic", version: 1, meta: meta("model-key/anthropic") })}`,
  );

  line("6. Password change: re-wrap 32 bytes, touch no secret");
  // A re-registration produces a new exportKey; the master key does not move.
  const newExportKey = toB64(randomBytes(32));
  const newKek = deriveVaultKek(newExportKey);
  const rewrapped = wrapMasterKey({ masterKey, kek: newKek });
  console.log(`ciphertext changed? ${rewrapped.ciphertext !== wrappedMasterKey.ciphertext}`);
  console.log(`secrets table changed? no (${openai.ciphertext.slice(0, 12)}… still current)`);
  console.log(
    `master key still the same after unwrap: ${
      unwrapMasterKey({ box: rewrapped, kek: newKek }) === masterKey ? "yes" : "no"
    }`,
  );

  line("7. Recovery: a key shown once, wrapped separately");
  const recoveryKey = createRecoveryKey();
  const lockbox = createRecoveryLockbox({ masterKey, recoveryKey });
  console.log(`recovery key (shown once): ${recoveryKey.slice(0, 16)}…`);
  console.log(`lockbox: ${lockbox.ciphertext.slice(0, 16)}…`);
  console.log(
    `recovered without the password: ${
      openRecoveryLockbox({ box: lockbox, recoveryKey }) === masterKey ? "yes" : "no"
    }`,
  );

  line("8. Device wrapper: survive a browser reload without re-entering the password");
  const wrapper = createDeviceWrapper({
    masterKey,
    deviceEncryptionPublicKey: alice.mainDevice.encryptionPublicKey,
    deviceEncryptionPrivateKey: alice.mainDevice.encryptionPrivateKey,
  });
  console.log(
    `unwrapped from the device wrapper: ${
      openDeviceWrapper({
        box: wrapper,
        deviceEncryptionPublicKey: alice.mainDevice.encryptionPublicKey,
        deviceEncryptionPrivateKey: alice.mainDevice.encryptionPrivateKey,
      }) === masterKey
        ? "yes"
        : "no"
    }`,
  );

  line("9. The operator's view");
  console.log(
    JSON.stringify(
      {
        accounts: [...server.users.keys()],
        registrationRecords: 1,
        wrappedMasterKeys: 1,
        secretRows: 2,
        plaintextSecrets: 0,
        passwords: 0,
      },
      null,
      2,
    ),
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
