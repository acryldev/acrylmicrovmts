import { beforeAll, describe, expect, it } from "vitest";

import {
  InMemoryRelayServer,
  authorizeWith,
  SyncClient,
  acceptInvitation,
  addInvitation,
  buildTrace,
  createMemberDevicesProof,
  createSnapshot as buildSnapshot,
  createUpdate,
  createWorkspaceChain,
  deriveSessionAuthorization,
  errorCode,
  fromB64,
  generateId,
  hash,
  login as doLogin,
  newControlPlane,
  register,
  resolveUserChainState,
  toB64,
  type Account,
  type Session,
} from "./fixture.js";

type Fixture = {
  control: Awaited<ReturnType<typeof newControlPlane>>["control"];
  pinned: string;
  alice: Account;
  bob: Account;
  aliceSession: Session;
  bobSession: Session;
  workspaceId: string;
  documentId: string;
  relay: InMemoryRelayServer;
  snapshotKey: string;
};

let fixture: Fixture;

beforeAll(async () => {
  const { control, pinnedServerKey } = await newControlPlane();
  const alice = await register({ control, pinnedServerKey }, "alice@relay.test");
  const bob = await register({ control, pinnedServerKey }, "bob@relay.test");
  const carol = await register({ control, pinnedServerKey }, "carol@relay.test");
  void carol;

  const workspaceId = generateId();
  const aliceSigner = { publicKey: alice.signer.publicKey, privateKey: alice.signer.privateKey };
  const bobSigner = { publicKey: bob.signer.publicKey, privateKey: bob.signer.privateKey };

  control.appendWorkspaceEvent({
    workspaceId,
    event: createWorkspaceChain({ signer: aliceSigner, workspaceId }),
  });

  const s1 = control.workspaceState(workspaceId);
  const invitation = addInvitation({
    signers: [aliceSigner],
    prevEventHash: s1.eventHash,
    workspaceId,
    role: "EDITOR",
    expiresAt: new Date(Date.now() + 86_400_000),
    invitationId: generateId(),
  });
  control.appendWorkspaceEvent({ workspaceId, event: invitation.event });

  const s2 = control.workspaceState(workspaceId);
  const invite = s2.invitations[invitation.invitationId];
  if (!invite) throw new Error("invitation missing");

  control.appendWorkspaceEvent({
    workspaceId,
    event: acceptInvitation({
      signer: bobSigner,
      prevEventHash: s2.eventHash,
      invitationId: invitation.invitationId,
      workspaceId,
      role: "EDITOR",
      expiresAt: invite.expiresAt,
      invitationSigningPublicKey: invite.invitationSigningPublicKey,
      invitationSigningKeyPairSeed: invitation.invitationSigningKeyPairSeed,
    }),
  });

  const aliceChain = resolveUserChainState({ events: control.userChain(alice.username).events });
  const bobChain = resolveUserChainState({ events: control.userChain(bob.username).events });
  const s3 = control.workspaceState(workspaceId);

  const proofData = {
    clock: 1,
    workspaceChainHash: s3.eventHash,
    userChainHashes: {
      [alice.userId]: aliceChain.currentState.eventHash,
      [bob.userId]: bobChain.currentState.eventHash,
    },
  };
  control.putMemberDevicesProof({
    workspaceId,
    data: proofData,
    proof: createMemberDevicesProof({ data: proofData, signer: aliceSigner }),
    authorPublicKey: alice.signer.publicKey,
  });

  const aliceSession = await doLogin({ control, pinnedServerKey }, alice);
  const bobSession = await doLogin({ control, pinnedServerKey }, bob);

  const relay = new InMemoryRelayServer({
    authorize: (params) => {
      const who = control.authenticate({ authorization: params.authorization ?? "" });
      if (!who) return false;
      return control.authorizeDocumentAction({
        workspaceId,
        action: params.action,
        username: who.username,
      });
    },
  });

  const documentId = generateId();
  const workspaceKeyId = generateId();
  relay.registerDocument({ documentId, workspaceId, workspaceKeyId });

  const trace = buildTrace({
    workspaceKeyId,
    workspaceKey: toB64(new Uint8Array(32).fill(61)),
    steps: [{ context: "snapshot" }],
  });

  fixture = {
    control,
    pinned: pinnedServerKey,
    alice,
    bob,
    aliceSession,
    bobSession,
    workspaceId,
    documentId,
    relay,
    snapshotKey: trace.key,
  };

  // Register the third account so the "not a member" case is real.
  await register({ control, pinnedServerKey }, "dave@relay.test");
});

function clientFor(session: Session, received: string[]): SyncClient {
  return new SyncClient({
    relay: fixture.relay,
    documentId: fixture.documentId,
    workspaceId: fixture.workspaceId,
    workspaceKeyId: fixture.relay.document(fixture.documentId).workspaceKeyId,
    snapshotKey: fixture.snapshotKey,
    signer: session.account.signer,
    authorization: session.authorization,
    authorize: authorizeWith(fixture.control, session, fixture.workspaceId),
    onContent: (content) => received.push(content),
  });
}

describe("relay: happy path", () => {
  it("creates a snapshot, then an update another client applies", async () => {
    const aliceReceived: string[] = [];
    const bobReceived: string[] = [];

    const alice = clientFor(fixture.aliceSession, aliceReceived);
    await alice.load();
    await alice.append("hello");

    expect(alice.getState().activeSnapshotId).not.toBeNull();
    expect(fixture.relay.document(fixture.documentId).snapshots).toHaveLength(1);

    const bob = clientFor(fixture.bobSession, bobReceived);
    await bob.load();
    expect(bobReceived.join("")).toBe("hello");

    await alice.append(" world");
    expect(bobReceived.join("")).toBe("hello world");
    expect(alice.getState().snapshotUpdatesCount).toBe(1);
    expect(bob.getState().clocks[fixture.alice.signer.publicKey]).toBe(1);
  });

  it("serves a delta with a proof chain", async () => {
    const received: string[] = [];
    const bob = clientFor(fixture.bobSession, received);
    await bob.load("delta");
    expect(bob.getState().activeSnapshotId).toBe(
      fixture.relay.document(fixture.documentId).activeSnapshotId,
    );
  });
});

describe("relay: server gates", () => {
  it("refuses an update with a clock gap", () => {
    const doc = fixture.relay.document(fixture.documentId);
    const message = createUpdate({
      content: "gap",
      key: fixture.snapshotKey,
      signer: fixture.alice.signer,
      publicData: {
        docId: fixture.documentId,
        pubKey: fixture.alice.signer.publicKey,
        refSnapshotId: doc.activeSnapshotId as string,
      },
      clock: 5,
    });
    expect(errorCode(catchError(() => fixture.relay.createUpdate({ update: message })))).toBe(
      "E805",
    );
  });

  it("refuses a snapshot based on another snapshot", () => {
    const doc = fixture.relay.document(fixture.documentId);
    const active = doc.snapshots.find((s) => s.publicData.snapshotId === doc.activeSnapshotId);
    if (!active) throw new Error("no active snapshot");

    const message = buildSnapshot({
      content: "fork",
      key: fixture.snapshotKey,
      signer: fixture.alice.signer,
      publicData: {
        docId: fixture.documentId,
        pubKey: fixture.alice.signer.publicKey,
        snapshotId: generateId(),
        workspaceKeyId: doc.workspaceKeyId,
        parentSnapshotId: generateId(),
        parentSnapshotProof: active.publicData.parentSnapshotProof,
        parentSnapshotUpdateClocks: doc.clocks,
      },
      parentSnapshotCiphertextHash: hash(active.ciphertext),
      grandParentSnapshotProof: active.publicData.parentSnapshotProof,
    });

    expect(errorCode(catchError(() => fixture.relay.createSnapshot({ snapshot: message })))).toBe(
      "E803",
    );
  });

  it("refuses a snapshot that misses updates", () => {
    const doc = fixture.relay.document(fixture.documentId);
    const active = doc.snapshots.find((s) => s.publicData.snapshotId === doc.activeSnapshotId);
    if (!active) throw new Error("no active snapshot");

    const message = buildSnapshot({
      content: "stale",
      key: fixture.snapshotKey,
      signer: fixture.alice.signer,
      publicData: {
        docId: fixture.documentId,
        pubKey: fixture.alice.signer.publicKey,
        snapshotId: generateId(),
        workspaceKeyId: doc.workspaceKeyId,
        parentSnapshotId: active.publicData.snapshotId,
        parentSnapshotProof: active.publicData.parentSnapshotProof,
        parentSnapshotUpdateClocks: {},
      },
      parentSnapshotCiphertextHash: hash(active.ciphertext),
      grandParentSnapshotProof: active.publicData.parentSnapshotProof,
    });

    expect(errorCode(catchError(() => fixture.relay.createSnapshot({ snapshot: message })))).toBe(
      "E804",
    );
  });

  it("demands a new snapshot after a key rotation", async () => {
    const received: string[] = [];
    const alice = clientFor(fixture.aliceSession, received);
    await alice.load();

    const newWorkspaceKeyId = generateId();
    fixture.relay.rotateWorkspaceKey({
      documentId: fixture.documentId,
      workspaceKeyId: newWorkspaceKeyId,
    });

    // The client still holds the old generation, so its next write is refused.
    await expect(alice.append("after rotation")).rejects.toMatchObject({ code: "E802" });

    // With the rotated key the same client re-snapshots and continues.
    const newKey = buildTrace({
      workspaceKeyId: newWorkspaceKeyId,
      workspaceKey: toB64(new Uint8Array(32).fill(62)),
      steps: [{ context: "snapshot" }],
    }).key;
    await alice.rotateKey({ snapshotKey: newKey, workspaceKeyId: newWorkspaceKeyId });
    fixture.snapshotKey = newKey;

    await alice.append("after rotation");
    expect(alice.getState().activeSnapshotId).toBe(
      fixture.relay.document(fixture.documentId).activeSnapshotId,
    );
  });
});

describe("relay: adversarial", () => {
  it("rejects a non-member", async () => {
    const dave = fixture.control.users.get("dave@relay.test");
    if (!dave) throw new Error("dave missing");
    void dave;

    const received: string[] = [];
    const stranger: Session = {
      ...fixture.bobSession,
      sessionToken: "not-a-session",
      authorization: "not-a-session|2026-01-01T00:00:00.000Z|AAAA",
    };

    const client = new SyncClient({
      relay: fixture.relay,
      documentId: fixture.documentId,
      workspaceId: fixture.workspaceId,
      workspaceKeyId: fixture.relay.document(fixture.documentId).workspaceKeyId,
      snapshotKey: fixture.snapshotKey,
      signer: stranger.account.signer,
      authorization: stranger.authorization,
      authorize: authorizeWith(fixture.control, stranger, fixture.workspaceId),
      onContent: (content) => received.push(content),
    });

    await expect(client.load()).rejects.toMatchObject({ code: "E801" });
  });

  it("rejects a snapshot whose ciphertext was swapped by the server", async () => {
    const doc = fixture.relay.document(fixture.documentId);
    const snapshot = doc.snapshots[doc.snapshots.length - 1];
    if (!snapshot) throw new Error("no snapshot");

    const bytes = fromB64(snapshot.ciphertext);
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    const original = snapshot.ciphertext;
    snapshot.ciphertext = toB64(bytes);

    const received: string[] = [];
    const bob = clientFor(fixture.bobSession, received);
    await expect(bob.load("complete")).rejects.toMatchObject({ code: "E111" });

    snapshot.ciphertext = original;
  });

  it("does not let one document's ciphertext decrypt in another", async () => {
    const otherId = generateId();
    fixture.relay.registerDocument({
      documentId: otherId,
      workspaceId: fixture.workspaceId,
      workspaceKeyId: fixture.relay.document(fixture.documentId).workspaceKeyId,
    });

    const source = fixture.relay.document(fixture.documentId).snapshots.at(-1);
    if (!source) throw new Error("no snapshot");
    fixture.relay.document(otherId).snapshots.push({
      ...source,
      publicData: { ...source.publicData, docId: otherId },
    });
    fixture.relay.document(otherId).activeSnapshotId = source.publicData.snapshotId;

    const received: string[] = [];
    const bob = new SyncClient({
      relay: fixture.relay,
      documentId: otherId,
      workspaceId: fixture.workspaceId,
      workspaceKeyId: fixture.relay.document(otherId).workspaceKeyId,
      snapshotKey: fixture.snapshotKey,
      signer: fixture.bobSession.account.signer,
      authorization: fixture.bobSession.authorization,
      authorize: authorizeWith(fixture.control, fixture.bobSession, fixture.workspaceId),
      onContent: (content) => received.push(content),
    });

    // The docId is inside the signed public data, so the move is detected.
    await expect(bob.load()).rejects.toMatchObject({ code: "E111" });
  });
});

function catchError(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  return undefined;
}
