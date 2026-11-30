import { beforeAll, describe, expect, it } from "vitest";

import { buildScene, makeClient, type Scene } from "./scene.js";
import {
  SyncClient,
  buildTrace,
  createSnapshot as buildSnapshot,
  createUpdate,
  fromB64,
  generateId,
  hash,
  toB64,
} from "./fixture.js";

let scene: Scene;

beforeAll(async () => {
  scene = await buildScene();
});

const auth = () => scene.aliceSession.authorization;

describe("relay: happy path", () => {
  it("creates a snapshot, then an update another client applies", async () => {
    const aliceReceived: string[] = [];
    const bobReceived: string[] = [];

    const alice = makeClient(scene, scene.aliceSession, aliceReceived);
    await alice.load();
    await alice.append("hello");

    expect(alice.getState().activeSnapshotId).not.toBeNull();
    expect(scene.relay.document(scene.documentId).snapshots).toHaveLength(1);

    const bob = makeClient(scene, scene.bobSession, bobReceived);
    await bob.load();
    expect(bobReceived.join("")).toBe("hello");

    await alice.append(" world");
    expect(bobReceived.join("")).toBe("hello world");
    expect(alice.getState().snapshotUpdatesCount).toBe(1);
    expect(bob.getState().clocks[scene.alice.signer.publicKey]).toBe(1);
  });

  it("serves a delta for a client that already knows the document", async () => {
    const received: string[] = [];
    const bob = makeClient(scene, scene.bobSession, received);
    await bob.load("delta");
    expect(bob.getState().activeSnapshotId).toBe(
      scene.relay.document(scene.documentId).activeSnapshotId,
    );
  });
});

describe("relay: server gates", () => {
  it("refuses an update with a clock gap", async () => {
    const doc = scene.relay.document(scene.documentId);
    const message = createUpdate({
      content: "gap",
      key: scene.snapshotKey,
      signer: scene.alice.signer,
      publicData: {
        docId: scene.documentId,
        pubKey: scene.alice.signer.publicKey,
        refSnapshotId: doc.activeSnapshotId as string,
      },
      clock: 5,
    });

    await expect(
      scene.relay.createUpdate({ update: message, authorization: auth() }),
    ).rejects.toMatchObject({ code: "E805" });
  });

  it("refuses a snapshot based on another snapshot", async () => {
    const doc = scene.relay.document(scene.documentId);
    const active = doc.snapshots.find((s) => s.publicData.snapshotId === doc.activeSnapshotId);
    if (!active) throw new Error("no active snapshot");

    const message = buildSnapshot({
      content: "fork",
      key: scene.snapshotKey,
      signer: scene.alice.signer,
      publicData: {
        docId: scene.documentId,
        pubKey: scene.alice.signer.publicKey,
        snapshotId: generateId(),
        workspaceKeyId: doc.workspaceKeyId,
        parentSnapshotId: generateId(),
        parentSnapshotProof: active.publicData.parentSnapshotProof,
        parentSnapshotUpdateClocks: doc.clocks,
      },
      parentSnapshotCiphertextHash: hash(active.ciphertext),
      grandParentSnapshotProof: active.publicData.parentSnapshotProof,
    });

    await expect(
      scene.relay.createSnapshot({ snapshot: message, authorization: auth() }),
    ).rejects.toMatchObject({ code: "E803" });
  });

  it("refuses a snapshot that misses updates", async () => {
    const doc = scene.relay.document(scene.documentId);
    const active = doc.snapshots.find((s) => s.publicData.snapshotId === doc.activeSnapshotId);
    if (!active) throw new Error("no active snapshot");

    const message = buildSnapshot({
      content: "stale",
      key: scene.snapshotKey,
      signer: scene.alice.signer,
      publicData: {
        docId: scene.documentId,
        pubKey: scene.alice.signer.publicKey,
        snapshotId: generateId(),
        workspaceKeyId: doc.workspaceKeyId,
        parentSnapshotId: active.publicData.snapshotId,
        parentSnapshotProof: active.publicData.parentSnapshotProof,
        parentSnapshotUpdateClocks: {},
      },
      parentSnapshotCiphertextHash: hash(active.ciphertext),
      grandParentSnapshotProof: active.publicData.parentSnapshotProof,
    });

    await expect(
      scene.relay.createSnapshot({ snapshot: message, authorization: auth() }),
    ).rejects.toMatchObject({ code: "E804" });
  });

  it("demands a new snapshot after a key rotation", async () => {
    const received: string[] = [];
    const alice = makeClient(scene, scene.aliceSession, received);
    await alice.load();

    const newWorkspaceKeyId = generateId();
    scene.relay.rotateWorkspaceKey({
      documentId: scene.documentId,
      workspaceKeyId: newWorkspaceKeyId,
    });

    await expect(alice.append("after rotation")).rejects.toMatchObject({ code: "E802" });

    const newKey = buildTrace({
      workspaceKeyId: newWorkspaceKeyId,
      workspaceKey: toB64(new Uint8Array(32).fill(62)),
      steps: [{ context: "snapshot" }],
    }).key;
    await alice.rotateKey({ snapshotKey: newKey, workspaceKeyId: newWorkspaceKeyId });
    scene.snapshotKey = newKey;

    await alice.append("after rotation");
    expect(alice.getState().activeSnapshotId).toBe(
      scene.relay.document(scene.documentId).activeSnapshotId,
    );
  });
});

describe("relay: adversarial", () => {
  it("refuses a member of no workspace", async () => {
    const received: string[] = [];
    const stranger = makeClient(scene, scene.daveSession, received);
    await expect(stranger.load()).rejects.toMatchObject({ code: "E801" });
  });

  it("rejects a snapshot whose ciphertext was swapped by the server", async () => {
    const doc = scene.relay.document(scene.documentId);
    const snapshot = doc.snapshots.at(-1);
    if (!snapshot) throw new Error("no snapshot");

    const bytes = fromB64(snapshot.ciphertext);
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    const original = snapshot.ciphertext;
    snapshot.ciphertext = toB64(bytes);

    const received: string[] = [];
    const bob = makeClient(scene, scene.bobSession, received);
    await expect(bob.load("complete")).rejects.toMatchObject({ code: "E111" });

    snapshot.ciphertext = original;
  });

  it("does not let one document's snapshot be replayed into another", async () => {
    const otherId = generateId();
    scene.relay.registerDocument({
      documentId: otherId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.relay.document(scene.documentId).workspaceKeyId,
    });

    const source = scene.relay.document(scene.documentId).snapshots.at(-1);
    if (!source) throw new Error("no snapshot");
    scene.relay.document(otherId).snapshots.push({
      ...source,
      publicData: { ...source.publicData, docId: otherId },
    });
    scene.relay.document(otherId).activeSnapshotId = source.publicData.snapshotId;

    const received: string[] = [];
    // The docId is inside the signed public data, so the move is detected.
    const client = new SyncClient({
      relay: scene.relay,
      documentId: otherId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.relay.document(otherId).workspaceKeyId as string,
      snapshotKey: scene.snapshotKey,
      signer: scene.bobSession.account.signer,
      authorization: scene.bobSession.authorization,
      onContent: (content) => received.push(content),
    });

    await expect(client.load()).rejects.toMatchObject({ code: "E111" });
  });
});
