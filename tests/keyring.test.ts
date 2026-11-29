import { describe, expect, it } from "vitest";

import {
  boxEncrypt,
  buildTrace,
  createAndEncryptMainDevice,
  createAndEncryptWorkspaceKeyForDevice,
  createDevice,
  createDeviceWrapper,
  createRecoveryKey,
  createRecoveryLockbox,
  createVaultMasterKey,
  decryptMainDevice,
  decryptSecret,
  decryptSnapshotKey,
  decryptWorkspaceKey,
  deriveKeysFromKeyDerivationTrace,
  deriveNext,
  deriveVaultKek,
  encryptSecret,
  encryptSnapshotKeyForDevice,
  encryptWorkspaceKeyForDevice,
  errorCode,
  fromB64,
  generateId,
  openDeviceWrapper,
  openRecoveryLockbox,
  toB64,
  unwrapMasterKey,
  verifyDevice,
  wrapMasterKey,
} from "../src/index.js";

function catchCode(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return errorCode(error);
  }
  return undefined;
}

describe("devices", () => {
  it("creates a bound signing + encryption key pair and verifies it", () => {
    const device = createDevice("user");
    expect(() =>
      verifyDevice({
        kind: "user",
        signingPublicKey: device.signingPublicKey,
        encryptionPublicKey: device.encryptionPublicKey,
        encryptionPublicKeySignature: device.encryptionPublicKeySignature,
      }),
    ).not.toThrow();
  });

  it("rejects a substituted encryption key", () => {
    const device = createDevice("user");
    const other = createDevice("user");
    expect(() =>
      verifyDevice({
        kind: "user",
        signingPublicKey: device.signingPublicKey,
        encryptionPublicKey: other.encryptionPublicKey,
        encryptionPublicKeySignature: device.encryptionPublicKeySignature,
      }),
    ).toThrow();
  });

  it("rejects a signature made for another device kind", () => {
    const device = createDevice("share-document");
    expect(() =>
      verifyDevice({
        kind: "user",
        signingPublicKey: device.signingPublicKey,
        encryptionPublicKey: device.encryptionPublicKey,
        encryptionPublicKeySignature: device.encryptionPublicKeySignature,
      }),
    ).toThrow();
  });
});

describe("main device envelope", () => {
  it("round-trips with the same exportKey", () => {
    const exportKey = toB64(new Uint8Array(32).fill(11));
    const encrypted = createAndEncryptMainDevice(exportKey);
    const decrypted = decryptMainDevice({
      ciphertext: encrypted.ciphertext,
      nonce: encrypted.nonce,
      exportKey,
    });
    expect(decrypted.signingPublicKey).toBe(encrypted.device.signingPublicKey);
    expect(decrypted.encryptionPrivateKey).toBe(encrypted.device.encryptionPrivateKey);
    expect(decrypted.kind).toBe("user");
  });

  it("fails closed with another exportKey", () => {
    const encrypted = createAndEncryptMainDevice(toB64(new Uint8Array(32).fill(1)));
    expect(
      catchCode(() =>
        decryptMainDevice({
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          exportKey: toB64(new Uint8Array(32).fill(2)),
        }),
      ),
    ).toBe("E702");
  });
});

describe("workspace key boxes", () => {
  const creator = createDevice("user");
  const receiver = createDevice("user");
  const workspaceId = generateId();
  const workspaceKeyId = generateId();

  it("round-trips the 82-byte layout", () => {
    const box = createAndEncryptWorkspaceKeyForDevice({
      workspaceId,
      workspaceKeyId,
      receiverEncryptionPublicKey: receiver.encryptionPublicKey,
      senderEncryptionPrivateKey: creator.encryptionPrivateKey,
    });
    const key = decryptWorkspaceKey({
      box: { ciphertext: box.ciphertext, nonce: box.nonce },
      workspaceId,
      workspaceKeyId,
      senderEncryptionPublicKey: creator.encryptionPublicKey,
      receiverEncryptionPrivateKey: receiver.encryptionPrivateKey,
    });
    expect(key).toBe(box.workspaceKey);
  });

  it("refuses a box minted for another workspace", () => {
    const box = createAndEncryptWorkspaceKeyForDevice({
      workspaceId,
      workspaceKeyId,
      receiverEncryptionPublicKey: receiver.encryptionPublicKey,
      senderEncryptionPrivateKey: creator.encryptionPrivateKey,
    });
    expect(
      catchCode(() =>
        decryptWorkspaceKey({
          box: { ciphertext: box.ciphertext, nonce: box.nonce },
          workspaceId: generateId(),
          workspaceKeyId,
          senderEncryptionPublicKey: creator.encryptionPublicKey,
          receiverEncryptionPrivateKey: receiver.encryptionPrivateKey,
        }),
      ),
    ).toBe("E503");
  });

  it("refuses a box minted for another rotation", () => {
    const box = createAndEncryptWorkspaceKeyForDevice({
      workspaceId,
      workspaceKeyId,
      receiverEncryptionPublicKey: receiver.encryptionPublicKey,
      senderEncryptionPrivateKey: creator.encryptionPrivateKey,
    });
    expect(
      catchCode(() =>
        decryptWorkspaceKey({
          box: { ciphertext: box.ciphertext, nonce: box.nonce },
          workspaceId,
          workspaceKeyId: generateId(),
          senderEncryptionPublicKey: creator.encryptionPublicKey,
          receiverEncryptionPrivateKey: receiver.encryptionPrivateKey,
        }),
      ),
    ).toBe("E504");
  });

  it("refuses a tampered ciphertext", () => {
    const box = createAndEncryptWorkspaceKeyForDevice({
      workspaceId,
      workspaceKeyId,
      receiverEncryptionPublicKey: receiver.encryptionPublicKey,
      senderEncryptionPrivateKey: creator.encryptionPrivateKey,
    });
    const bytes = fromB64(box.ciphertext);
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    expect(
      catchCode(() =>
        decryptWorkspaceKey({
          box: { ciphertext: toB64(bytes), nonce: box.nonce },
          workspaceId,
          workspaceKeyId,
          senderEncryptionPublicKey: creator.encryptionPublicKey,
          receiverEncryptionPrivateKey: receiver.encryptionPrivateKey,
        }),
      ),
    ).toBe("E505");
  });
});

describe("snapshot key boxes", () => {
  const creator = createDevice("user");
  const shareDevice = createDevice("share-document");
  const documentId = generateId();
  const snapshotId = generateId();

  it("round-trips and refuses another document", () => {
    const snapshotKey = toB64(new Uint8Array(32).fill(21));
    const box = encryptSnapshotKeyForDevice({
      snapshotKey,
      documentId,
      snapshotId,
      receiverEncryptionPublicKey: shareDevice.encryptionPublicKey,
      senderEncryptionPrivateKey: creator.encryptionPrivateKey,
    });

    expect(
      decryptSnapshotKey({
        box,
        documentId,
        snapshotId,
        senderEncryptionPublicKey: creator.encryptionPublicKey,
        receiverEncryptionPrivateKey: shareDevice.encryptionPrivateKey,
      }),
    ).toBe(snapshotKey);

    expect(
      catchCode(() =>
        decryptSnapshotKey({
          box,
          documentId: generateId(),
          snapshotId,
          senderEncryptionPublicKey: creator.encryptionPublicKey,
          receiverEncryptionPrivateKey: shareDevice.encryptionPrivateKey,
        }),
      ),
    ).toBe("E505");
  });
});

describe("derivation trace", () => {
  const creator = createDevice("user");
  const receiver = createDevice("user");
  const workspaceId = generateId();
  const workspaceKeyId = generateId();
  const workspaceKey = toB64(new Uint8Array(32).fill(31));

  const box = encryptWorkspaceKeyForDevice({
    workspaceKey,
    workspaceId,
    workspaceKeyId,
    receiverEncryptionPublicKey: receiver.encryptionPublicKey,
    senderEncryptionPrivateKey: creator.encryptionPrivateKey,
  });

  it("replays folder -> snapshot -> title to the same keys", () => {
    const built = buildTrace({
      workspaceKeyId,
      workspaceKey,
      steps: [{ context: "folder__" }, { context: "snapshot" }, { context: "doctitle" }],
    });

    const resolved = deriveKeysFromKeyDerivationTrace({
      trace: built.trace,
      workspaceId,
      workspaceKeyBox: { ...box, creatorEncryptionPublicKey: creator.encryptionPublicKey },
      activeDevice: receiver,
    });

    expect(resolved.trace).toHaveLength(3);
    expect(resolved.trace[2]?.key).toBe(built.key);
    expect(new Set(resolved.trace.map((entry) => entry.key)).size).toBe(3);
  });

  it("resolves by parentId links, not by array adjacency", () => {
    // folder ├── snapshot
    //        └── doctitle      <- sibling of snapshot, not its child
    const folder = deriveNext(workspaceKey, "folder__", "f1", null);
    const snapshot = deriveNext(folder.key, "snapshot", "s1", "f1");
    const title = deriveNext(folder.key, "doctitle", "t1", "f1");

    const resolved = deriveKeysFromKeyDerivationTrace({
      trace: {
        workspaceKeyId,
        trace: [folder.entry, snapshot.entry, title.entry],
      },
      workspaceId,
      workspaceKeyBox: { ...box, creatorEncryptionPublicKey: creator.encryptionPublicKey },
      activeDevice: receiver,
    });

    const byId = new Map(resolved.trace.map((entry) => [entry.entryId, entry.key]));
    expect(byId.get("s1")).toBe(snapshot.key);
    expect(byId.get("t1")).toBe(title.key);
    expect(byId.get("t1")).not.toBe(byId.get("s1"));
  });

  it("fails when a parent is missing", () => {
    expect(
      catchCode(() =>
        deriveKeysFromKeyDerivationTrace({
          trace: {
            workspaceKeyId,
            trace: [{ entryId: "x", subkeyId: "y", parentId: "missing", context: "folder__" }],
          },
          workspaceId,
          workspaceKeyBox: { ...box, creatorEncryptionPublicKey: creator.encryptionPublicKey },
          activeDevice: receiver,
        }),
      ),
    ).toBe("E506");
  });
});

describe("vault", () => {
  const exportKey = toB64(new Uint8Array(32).fill(41));
  const masterKey = createVaultMasterKey();
  const meta = { tenantId: "t1", scope: "model-key", contentType: "text/plain" };
  const secretId = generateId();

  it("unwraps the master key with a KEK derived from exportKey", () => {
    const kek = deriveVaultKek(exportKey);
    const wrapped = wrapMasterKey({ masterKey, kek });
    expect(unwrapMasterKey({ box: wrapped, kek })).toBe(masterKey);
  });

  it("does not unwrap with another password", () => {
    const kek = deriveVaultKek(exportKey);
    const wrapped = wrapMasterKey({ masterKey, kek });
    expect(
      catchCode(() => unwrapMasterKey({ box: wrapped, kek: deriveVaultKek(toB64(new Uint8Array(32).fill(42))) })),
    ).toBe("E702");
  });

  it("encrypts and decrypts a secret with an AAD bound to its identity and version", () => {
    const box = encryptSecret({
      plaintext: "sk-live-123",
      masterKey,
      secretId,
      version: 1,
      meta,
    });
    expect(decryptSecret({ box, masterKey, secretId, version: 1, meta })).toBe("sk-live-123");
  });

  it("rejects a rolled-back version and a changed scope", () => {
    const box = encryptSecret({
      plaintext: "sk-live-123",
      masterKey,
      secretId,
      version: 2,
      meta,
    });
    expect(catchCode(() => decryptSecret({ box, masterKey, secretId, version: 1, meta }))).toBe(
      "E702",
    );
    expect(
      catchCode(() =>
        decryptSecret({
          box,
          masterKey,
          secretId,
          version: 2,
          meta: { ...meta, scope: "other" },
        }),
      ),
    ).toBe("E702");
  });

  it("recovers the master key from a recovery key", () => {
    const recoveryKey = createRecoveryKey();
    const lockbox = createRecoveryLockbox({ masterKey, recoveryKey });
    expect(openRecoveryLockbox({ box: lockbox, recoveryKey })).toBe(masterKey);
    expect(
      catchCode(() =>
        openRecoveryLockbox({ box: lockbox, recoveryKey: createRecoveryKey() }),
      ),
    ).toBe("E702");
  });

  it("wraps the master key to a device for a password-less reload", () => {
    const device = createDevice("user");
    const wrapper = createDeviceWrapper({
      masterKey,
      deviceEncryptionPublicKey: device.encryptionPublicKey,
      deviceEncryptionPrivateKey: device.encryptionPrivateKey,
    });
    expect(
      openDeviceWrapper({
        box: wrapper,
        deviceEncryptionPublicKey: device.encryptionPublicKey,
        deviceEncryptionPrivateKey: device.encryptionPrivateKey,
      }),
    ).toBe(masterKey);
  });

  it("cannot use a box from another sender/receiver pair", () => {
    const a = createDevice("user");
    const b = createDevice("user");
    const c = createDevice("user");
    const box = boxEncrypt(fromB64(masterKey), b.encryptionPublicKey, a.encryptionPrivateKey);
    expect(
      catchCode(() =>
        openDeviceWrapper({
          box,
          deviceEncryptionPublicKey: c.encryptionPublicKey,
          deviceEncryptionPrivateKey: c.encryptionPrivateKey,
        }),
      ),
    ).toBe("E505");
  });
});
