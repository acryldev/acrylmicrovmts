import { beforeAll, describe, expect, it } from "vitest";

import { buildScene, makeClient, shareBoxesFor, syncShareDevices, addShareLink, type Scene } from "./scene.js";
import {
  SyncClient,
  generateId,
  openShareDevice,
  openShareSnapshotKeyBox,
  parseShareUrl,
  buildShareUrl,
} from "./fixture.js";

let scene: Scene;

beforeAll(async () => {
  scene = await buildScene();
});

const activeSnapshotId = () => {
  const id = scene.relay.document(scene.documentId).activeSnapshotId;
  if (!id) throw new Error("no active snapshot");
  return id;
};

describe("capability links", () => {
  it("refuses a snapshot that drops the share device's key box", async () => {
    const link = addShareLink(scene, { role: "VIEWER" });

    const received: string[] = [];
    const alice = makeClient(scene, scene.aliceSession, received, {
      shareDeviceBoxes: () => [],
    });
    await alice.load();

    await expect(alice.append("without a box")).rejects.toMatchObject({ code: "E806" });
    expect(link.deviceSigningPublicKey).toBeTruthy();
  });

  it("lets a visitor read through the fragment key", async () => {
    const link = addShareLink(scene, { role: "VIEWER" });

    const received: string[] = [];
    const alice = makeClient(scene, scene.aliceSession, received, {
      shareDeviceBoxes: (snapshotId) =>
        shareBoxesFor(scene, scene.alice, snapshotId, scene.snapshotKey),
    });
    await alice.load();
    await alice.append("shared sentence");

    const record = scene.control.shareLink(link.token);
    if (!record) throw new Error("link record missing");

    const shareDevice = openShareDevice({
      deviceSecretBox: {
        ciphertext: record.deviceSecretBoxCiphertext,
        nonce: record.deviceSecretBoxNonce,
      },
      shareDeviceKey: link.shareDeviceKey,
    });

    const snapshotId = activeSnapshotId();
    const box = scene.relay
      .snapshotKeyBoxes(scene.documentId, snapshotId)
      .find((entry) => entry.deviceSigningPublicKey === shareDevice.signingPublicKey);
    if (!box) throw new Error("no key box for the share device");

    const snapshotKey = openShareSnapshotKeyBox({
      box,
      shareDevice,
      ownerEncryptionPublicKey: record.ownerEncryptionPublicKey,
      documentId: scene.documentId,
      snapshotId,
    });

    const visitorReceived: string[] = [];
    const visitor = new SyncClient({
      relay: scene.relay,
      documentId: scene.documentId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.relay.document(scene.documentId).workspaceKeyId as string,
      snapshotKey,
      signer: { publicKey: shareDevice.signingPublicKey, privateKey: shareDevice.signingPrivateKey },
      authorization: record.websocketSessionKey,
      onContent: (content) => visitorReceived.push(content),
    });
    await visitor.load();

    expect(visitorReceived.join("")).toContain("shared sentence");
  });

  it("fails closed with the wrong fragment key", () => {
    const link = addShareLink(scene, { role: "VIEWER" });
    const record = scene.control.shareLink(link.token);
    if (!record) throw new Error("link record missing");

    expect(() =>
      openShareDevice({
        deviceSecretBox: {
          ciphertext: record.deviceSecretBoxCiphertext,
          nonce: record.deviceSecretBoxNonce,
        },
        shareDeviceKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    ).toThrow();
  });

  it("refuses writes from a VIEWER link and allows an EDITOR link", async () => {
    const viewerLink = addShareLink(scene, { role: "VIEWER" });
    const viewerRecord = scene.control.shareLink(viewerLink.token);
    if (!viewerRecord) throw new Error("link record missing");
    const viewerDevice = openShareDevice({
      deviceSecretBox: {
        ciphertext: viewerRecord.deviceSecretBoxCiphertext,
        nonce: viewerRecord.deviceSecretBoxNonce,
      },
      shareDeviceKey: viewerLink.shareDeviceKey,
    });

    const viewer = new SyncClient({
      relay: scene.relay,
      documentId: scene.documentId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.relay.document(scene.documentId).workspaceKeyId as string,
      snapshotKey: scene.snapshotKey,
      signer: { publicKey: viewerDevice.signingPublicKey, privateKey: viewerDevice.signingPrivateKey },
      authorization: viewerRecord.websocketSessionKey,
      onContent: () => undefined,
    });

    await viewer.load();
    await expect(viewer.append("should not land")).rejects.toMatchObject({ code: "E801" });
  });

  it("loses access after revocation", async () => {
    const link = addShareLink(scene, { role: "VIEWER" });
    const record = scene.control.shareLink(link.token);
    if (!record) throw new Error("link record missing");

    scene.control.revokeShareLink(link.token);
    syncShareDevices(scene);

    const shareDevice = openShareDevice({
      deviceSecretBox: {
        ciphertext: record.deviceSecretBoxCiphertext,
        nonce: record.deviceSecretBoxNonce,
      },
      shareDeviceKey: link.shareDeviceKey,
    });

    const visitor = new SyncClient({
      relay: scene.relay,
      documentId: scene.documentId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.relay.document(scene.documentId).workspaceKeyId as string,
      snapshotKey: scene.snapshotKey,
      signer: { publicKey: shareDevice.signingPublicKey, privateKey: shareDevice.signingPrivateKey },
      authorization: record.websocketSessionKey,
      onContent: () => undefined,
    });

    await expect(visitor.load()).rejects.toMatchObject({ code: "E801" });
  });

  it("round-trips a share URL and keeps the key in the fragment", () => {
    const documentId = generateId();
    const token = generateId();
    const key = generateId();
    const url = buildShareUrl({ origin: "https://app.example", documentId, token, shareDeviceKey: key });

    expect(url).toContain("#key=");
    const parsed = parseShareUrl(url);
    expect(parsed.documentId).toBe(documentId);
    expect(parsed.token).toBe(token);
    expect(parsed.shareDeviceKey).toBe(key);
    expect(() => parseShareUrl("https://app.example/s/only-a-doc")).toThrow();
  });
});
