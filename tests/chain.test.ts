import { describe, expect, it } from "vitest";

import {
  acceptInvitation,
  addDevice,
  addInvitation,
  addMember,
  addShareDocumentDevice,
  createDevice,
  createDeviceSigningKeyProof,
  createDocumentChain,
  createUserChain,
  createWorkspaceChain,
  documentChain,
  errorCode,
  generateId,
  removeDevice,
  removeMember,
  removeShareDocumentDevice,
  resolveDocumentChainState,
  resolveUserChainState,
  resolveWorkspaceChainState,
  updateMember,
  userChain,
  workspaceChain,
  type ChainEvent,
  type DocumentTransaction,
  type Signer,
  type UserTransaction,
  type WorkspaceTransaction,
} from "../src/index.js";

function signerOf(device: ReturnType<typeof createDevice>): Signer {
  return { publicKey: device.signingPublicKey, privateKey: device.signingPrivateKey };
}

function catchCode(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return errorCode(error);
  }
  return undefined;
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

// ---------------------------------------------------------------------------
// user chain
// ---------------------------------------------------------------------------

describe("user chain", () => {
  const alice = createDevice("user");
  const aliceSigner = signerOf(alice);

  function createEvent() {
    return createUserChain({
      signer: aliceSigner,
      id: generateId(),
      email: "alice@example.com",
      encryptionPublicKey: alice.encryptionPublicKey,
      encryptionPublicKeySignature: alice.encryptionPublicKeySignature,
    });
  }

  it("creates a chain whose main device is the author", () => {
    const { currentState } = resolveUserChainState({ events: [createEvent()] });
    expect(currentState.mainDeviceSigningPublicKey).toBe(alice.signingPublicKey);
    expect(Object.keys(currentState.devices)).toEqual([alice.signingPublicKey]);
    expect(currentState.email).toBe("alice@example.com");
  });

  it("adds a device only with a proof from that device", () => {
    const create = createEvent();
    const first = resolveUserChainState({ events: [create] }).currentState;

    const bob = createDevice("user");
    const proof = createDeviceSigningKeyProof({
      newSigningPrivateKey: bob.signingPrivateKey,
      prevEventHash: first.eventHash,
    });
    const add = addDevice({
      signers: [aliceSigner],
      prevEventHash: first.eventHash,
      newDevice: {
        signingPublicKey: bob.signingPublicKey,
        encryptionPublicKey: bob.encryptionPublicKey,
        encryptionPublicKeySignature: bob.encryptionPublicKeySignature,
        deviceSigningKeyProof: proof,
      },
    });

    const resolved = resolveUserChainState({ events: [create, add] });
    expect(Object.keys(resolved.currentState.devices)).toHaveLength(2);
    expect(Object.keys(resolved.statePerEvent)).toHaveLength(2);
  });

  it("rejects a device added without its own proof", () => {
    const create = createEvent();
    const first = resolveUserChainState({ events: [create] }).currentState;
    const bob = createDevice("user");

    const add = addDevice({
      signers: [aliceSigner],
      prevEventHash: first.eventHash,
      newDevice: {
        signingPublicKey: bob.signingPublicKey,
        encryptionPublicKey: bob.encryptionPublicKey,
        encryptionPublicKeySignature: bob.encryptionPublicKeySignature,
        deviceSigningKeyProof: "AAAA",
      },
    });

    expect(catchCode(() => resolveUserChainState({ events: [create, add] }))).toBe("E404");
  });

  it("rejects a device added by a key that is not a current device", () => {
    const create = createEvent();
    const first = resolveUserChainState({ events: [create] }).currentState;
    const mallory = createDevice("user");
    const bob = createDevice("user");

    const add = addDevice({
      signers: [signerOf(mallory)],
      prevEventHash: first.eventHash,
      newDevice: {
        signingPublicKey: bob.signingPublicKey,
        encryptionPublicKey: bob.encryptionPublicKey,
        encryptionPublicKeySignature: bob.encryptionPublicKeySignature,
        deviceSigningKeyProof: createDeviceSigningKeyProof({
          newSigningPrivateKey: bob.signingPrivateKey,
          prevEventHash: first.eventHash,
        }),
      },
    });

    expect(catchCode(() => resolveUserChainState({ events: [create, add] }))).toBe("E404");
  });

  it("refuses to remove the main device", () => {
    const create = createEvent();
    const first = resolveUserChainState({ events: [create] }).currentState;
    const remove = removeDevice({
      signers: [aliceSigner],
      prevEventHash: first.eventHash,
      signingPublicKey: alice.signingPublicKey,
    });
    expect(catchCode(() => resolveUserChainState({ events: [create, remove] }))).toBe("E406");
  });

  it("detects reordering through prevEventHash", () => {
    const create = createEvent();
    const s1 = resolveUserChainState({ events: [create] }).currentState;

    const d1 = createDevice("user");
    const firstAdd = addDevice({
      signers: [aliceSigner],
      prevEventHash: s1.eventHash,
      newDevice: {
        signingPublicKey: d1.signingPublicKey,
        encryptionPublicKey: d1.encryptionPublicKey,
        encryptionPublicKeySignature: d1.encryptionPublicKeySignature,
        deviceSigningKeyProof: createDeviceSigningKeyProof({
          newSigningPrivateKey: d1.signingPrivateKey,
          prevEventHash: s1.eventHash,
        }),
      },
    });

    const s2 = resolveUserChainState({ events: [create, firstAdd] }).currentState;
    const d2 = createDevice("user");
    const secondAdd = addDevice({
      signers: [aliceSigner],
      prevEventHash: s2.eventHash,
      newDevice: {
        signingPublicKey: d2.signingPublicKey,
        encryptionPublicKey: d2.encryptionPublicKey,
        encryptionPublicKeySignature: d2.encryptionPublicKeySignature,
        deviceSigningKeyProof: createDeviceSigningKeyProof({
          newSigningPrivateKey: d2.signingPrivateKey,
          prevEventHash: s2.eventHash,
        }),
      },
    });

    expect(catchCode(() => resolveUserChainState({ events: [create, secondAdd, firstAdd] }))).toBe(
      "E405",
    );
  });

  it("rejects a tampered signature", () => {
    const create = createEvent();
    const tampered = clone(create) as ChainEvent<UserTransaction>;
    tampered.authors[0] = { ...tampered.authors[0]!, signature: "AAAA" };
    expect(catchCode(() => resolveUserChainState({ events: [tampered] }))).toBe("E404");
  });

  it("refuses an event from a newer protocol version", () => {
    const create = createEvent();
    expect(catchCode(() => resolveUserChainState({ events: [create], knownVersion: -1 }))).toBe(
      "E402",
    );
  });

  it("exposes statePerEvent keyed by event hash", () => {
    const create = createEvent();
    const resolved = resolveUserChainState({ events: [create] });
    expect(Object.keys(resolved.statePerEvent)).toEqual([resolved.currentState.eventHash]);
  });

  it("keeps the chain engine version in the signed payload", () => {
    const create = createEvent();
    expect(create.transaction.version).toBe(userChain.version);
  });
});

// ---------------------------------------------------------------------------
// workspace chain
// ---------------------------------------------------------------------------

describe("workspace chain", () => {
  const admin = createDevice("user");
  const adminSigner = signerOf(admin);
  const workspaceId = generateId();

  function createEvent() {
    return createWorkspaceChain({ signer: adminSigner, workspaceId });
  }

  function adminState(events: unknown[]) {
    return resolveWorkspaceChainState({ events }).currentState;
  }

  it("creates a workspace with the author as admin", () => {
    const state = adminState([createEvent()]);
    expect(state.members[admin.signingPublicKey]?.role).toBe("ADMIN");
    expect(state.id).toBe(workspaceId);
  });

  it("runs invitation -> accept, and the invitee cannot elevate the role", () => {
    const create = createEvent();
    const s1 = adminState([create]);
    const invitation = addInvitation({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      workspaceId,
      role: "VIEWER",
      expiresAt: new Date(Date.now() + 60_000),
      invitationId: generateId(),
    });

    const s2 = adminState([create, invitation.event]);
    const invitee = createDevice("user");
    const invite = s2.invitations[invitation.invitationId];
    expect(invite).toBeDefined();

    const accept = acceptInvitation({
      signer: signerOf(invitee),
      prevEventHash: s2.eventHash,
      invitationId: invitation.invitationId,
      workspaceId,
      role: "VIEWER",
      expiresAt: invite!.expiresAt,
      invitationSigningPublicKey: invite!.invitationSigningPublicKey,
      invitationSigningKeyPairSeed: invitation.invitationSigningKeyPairSeed,
    });
    const s3 = adminState([create, invitation.event, accept]);
    expect(s3.members[invitee.signingPublicKey]?.role).toBe("VIEWER");

    // Same invitation, role swapped: the signature covers the role.
    const replay = acceptInvitation({
      signer: signerOf(createDevice("user")),
      prevEventHash: s2.eventHash,
      invitationId: invitation.invitationId,
      workspaceId,
      role: "ADMIN",
      expiresAt: invite!.expiresAt,
      invitationSigningPublicKey: invite!.invitationSigningPublicKey,
      invitationSigningKeyPairSeed: invitation.invitationSigningKeyPairSeed,
    });
    expect(catchCode(() => adminState([create, invitation.event, replay]))).toBe("E415");
  });

  it("refuses an expired invitation at acceptance time", () => {
    const create = createEvent();
    const s1 = adminState([create]);
    const invitation = addInvitation({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      workspaceId,
      role: "VIEWER",
      expiresAt: new Date(Date.now() - 1000),
      invitationId: generateId(),
    });
    const s2 = adminState([create, invitation.event]);
    const invite = s2.invitations[invitation.invitationId]!;

    expect(
      catchCode(() =>
        acceptInvitation({
          signer: signerOf(createDevice("user")),
          prevEventHash: s2.eventHash,
          invitationId: invitation.invitationId,
          workspaceId,
          role: "VIEWER",
          expiresAt: invite.expiresAt,
          invitationSigningPublicKey: invite.invitationSigningPublicKey,
          invitationSigningKeyPairSeed: invitation.invitationSigningKeyPairSeed,
        }),
      ),
    ).toBe("E415");
  });

  it("rejects membership changes signed by a non-admin", () => {
    const create = createEvent();
    const s1 = adminState([create]);
    const viewer = createDevice("user");
    const addViewer = addMember({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      memberMainDeviceSigningPublicKey: viewer.signingPublicKey,
      role: "VIEWER",
    });
    const s2 = adminState([create, addViewer]);

    const escalate = updateMember({
      signers: [signerOf(viewer)],
      prevEventHash: s2.eventHash,
      memberMainDeviceSigningPublicKey: viewer.signingPublicKey,
      role: "ADMIN",
    });
    expect(catchCode(() => adminState([create, addViewer, escalate]))).toBe("E414");
  });

  it("protects the last admin, the last member and no-op role changes", () => {
    const create = createEvent();
    const s1 = adminState([create]);

    const demoteSelf = updateMember({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      memberMainDeviceSigningPublicKey: admin.signingPublicKey,
      role: "EDITOR",
    });
    expect(catchCode(() => adminState([create, demoteSelf]))).toBe("E412");

    const removeSelf = removeMember({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      memberMainDeviceSigningPublicKey: admin.signingPublicKey,
    });
    expect(catchCode(() => adminState([create, removeSelf]))).toBe("E411");

    const noop = updateMember({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      memberMainDeviceSigningPublicKey: admin.signingPublicKey,
      role: "ADMIN",
    });
    expect(catchCode(() => adminState([create, noop]))).toBe("E418");
  });

  it("rejects a tampered membership event", () => {
    const create = createEvent();
    const s1 = adminState([create]);
    const remove = removeMember({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      memberMainDeviceSigningPublicKey: "someone",
    });
    const tampered = clone(remove) as ChainEvent<WorkspaceTransaction>;
    tampered.transaction = { ...tampered.transaction, memberMainDeviceSigningPublicKey: "else" } as never;
    expect(catchCode(() => adminState([create, tampered]))).toBe("E404");
  });

  it("reports two authors on an accept event as invalid", () => {
    const create = createEvent();
    const s1 = adminState([create]);
    const invitation = addInvitation({
      signers: [adminSigner],
      prevEventHash: s1.eventHash,
      workspaceId,
      role: "VIEWER",
      expiresAt: new Date(Date.now() + 60_000),
      invitationId: generateId(),
    });
    const s2 = adminState([create, invitation.event]);
    const invite = s2.invitations[invitation.invitationId]!;
    const invitee = createDevice("user");
    const accept = acceptInvitation({
      signer: signerOf(invitee),
      prevEventHash: s2.eventHash,
      invitationId: invitation.invitationId,
      workspaceId,
      role: "VIEWER",
      expiresAt: invite.expiresAt,
      invitationSigningPublicKey: invite.invitationSigningPublicKey,
      invitationSigningKeyPairSeed: invitation.invitationSigningKeyPairSeed,
    });

    // Add a second author signature from the admin: the reducer allows exactly one.
    const doubled = workspaceChain.makeEvent(
      accept.transaction,
      [signerOf(invitee), adminSigner],
    );
    expect(catchCode(() => adminState([create, invitation.event, doubled]))).toBe("E401");
  });
});

// ---------------------------------------------------------------------------
// document chain
// ---------------------------------------------------------------------------

describe("document chain", () => {
  const owner = createDevice("user");
  const ownerSigner = signerOf(owner);
  const documentId = generateId();

  it("adds and removes a share device", () => {
    const create = createDocumentChain({ signer: ownerSigner, documentId });
    const s1 = resolveDocumentChainState({ events: [create] }).currentState;
    expect(Object.keys(s1.devices)).toHaveLength(0);

    const shareDevice = createDevice("share-document");
    const add = addShareDocumentDevice({
      signers: [ownerSigner],
      prevEventHash: s1.eventHash,
      role: "VIEWER",
      device: {
        signingPublicKey: shareDevice.signingPublicKey,
        encryptionPublicKey: shareDevice.encryptionPublicKey,
        encryptionPublicKeySignature: shareDevice.encryptionPublicKeySignature,
      },
    });

    const s2 = resolveDocumentChainState({ events: [create, add] }).currentState;
    expect(s2.devices[shareDevice.signingPublicKey]?.role).toBe("VIEWER");

    const remove = removeShareDocumentDevice({
      signers: [ownerSigner],
      prevEventHash: s2.eventHash,
      signingPublicKey: shareDevice.signingPublicKey,
    });
    const s3 = resolveDocumentChainState({ events: [create, add, remove] }).currentState;
    expect(Object.keys(s3.devices)).toHaveLength(0);
    expect(Object.keys(s3.removedDevices)).toHaveLength(1);
    expect(documentChain.version).toBe(0);
  });

  it("rejects a share device whose encryption key is not bound", () => {
    const create = createDocumentChain({ signer: ownerSigner, documentId });
    const s1 = resolveDocumentChainState({ events: [create] }).currentState;
    const shareDevice = createDevice("share-document");
    const other = createDevice("share-document");

    const add = addShareDocumentDevice({
      signers: [ownerSigner],
      prevEventHash: s1.eventHash,
      role: "VIEWER",
      device: {
        signingPublicKey: shareDevice.signingPublicKey,
        encryptionPublicKey: other.encryptionPublicKey,
        encryptionPublicKeySignature: shareDevice.encryptionPublicKeySignature,
      },
    });

    expect(catchCode(() => resolveDocumentChainState({ events: [create, add] }))).toBe("E505");
  });

  it("types the chain event as a document transaction", () => {
    const create = createDocumentChain({ signer: ownerSigner, documentId });
    const typed: ChainEvent<DocumentTransaction> = create;
    expect(typed.transaction.type).toBe("create");
  });
});
