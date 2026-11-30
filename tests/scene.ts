/**
 * A full scene: two accounts, a workspace, a proof, a relay and a document.
 *
 * One place to build the world, so each test file starts from the same state and
 * the differences between tests are about the thing under test.
 */

import {
  InMemoryRelayServer,
  SyncClient,
  acceptInvitation,
  addInvitation,
  addShareDocumentDevice,
  buildTrace,
  createDocumentChain,
  createMemberDevicesProof,
  createShareDevice,
  createShareSnapshotKeyBox,
  createWorkspaceChain,
  generateId,
  login,
  newControlPlane,
  register,
  resolveDocumentChainState,
  resolveUserChainState,
  toB64,
  type Account,
  type InMemoryControlPlane,
  type Session,
  type ShareDeviceBox,
  type ShareRole,
} from "./fixture.js";

export type Scene = {
  control: InMemoryControlPlane;
  pinnedServerKey: string;
  alice: Account;
  bob: Account;
  dave: Account;
  aliceSession: Session;
  bobSession: Session;
  daveSession: Session;
  workspaceId: string;
  workspaceKeyId: string;
  documentId: string;
  documentChain: unknown[];
  relay: InMemoryRelayServer;
  snapshotKey: string;
};

const aliceSigner = (scene: Scene) => ({
  publicKey: scene.alice.signer.publicKey,
  privateKey: scene.alice.signer.privateKey,
});

export async function buildScene(): Promise<Scene> {
  const { control, pinnedServerKey } = await newControlPlane();
  const alice = await register({ control, pinnedServerKey }, "alice@relay.test");
  const bob = await register({ control, pinnedServerKey }, "bob@relay.test");
  const dave = await register({ control, pinnedServerKey }, "dave@relay.test");

  const workspaceId = generateId();
  const aliceSignerValue = { publicKey: alice.signer.publicKey, privateKey: alice.signer.privateKey };
  const bobSigner = { publicKey: bob.signer.publicKey, privateKey: bob.signer.privateKey };

  control.appendWorkspaceEvent({
    workspaceId,
    event: createWorkspaceChain({ signer: aliceSignerValue, workspaceId }),
  });

  const s1 = control.workspaceState(workspaceId);
  const invitation = addInvitation({
    signers: [aliceSignerValue],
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
    proof: createMemberDevicesProof({ data: proofData, signer: aliceSignerValue }),
    authorPublicKey: alice.signer.publicKey,
  });

  const aliceSession = await login({ control, pinnedServerKey }, alice);
  const bobSession = await login({ control, pinnedServerKey }, bob);
  const daveSession = await login({ control, pinnedServerKey }, dave);

  const relay = new InMemoryRelayServer({
    authorize: (params) => {
      const authorization = params.authorization ?? "";
      const who = control.authenticate({ authorization });
      if (who) {
        return control.authorizeDocumentAction({
          workspaceId,
          action: params.action,
          username: who.username,
        });
      }
      return control.authorizeShareSession({
        authorization,
        documentId: params.documentId,
        action: params.action,
      });
    },
  });

  const documentId = generateId();
  const workspaceKeyId = generateId();
  relay.registerDocument({ documentId, workspaceId, workspaceKeyId });

  const snapshotKey = buildTrace({
    workspaceKeyId,
    workspaceKey: toB64(new Uint8Array(32).fill(61)),
    steps: [{ context: "snapshot" }],
  }).key;

  return {
    control,
    pinnedServerKey,
    alice,
    bob,
    dave,
    aliceSession,
    bobSession,
    daveSession,
    workspaceId,
    workspaceKeyId,
    documentId,
    documentChain: [],
    relay,
    snapshotKey,
  };
}

export type ClientExtras = {
  onError?: (error: { code: string; message: string }) => void;
  onEphemeral?: (params: { content: string; authorPublicKey: string; sessionId: string }) => void;
  shareDeviceBoxes?: (snapshotId: string) => ShareDeviceBox[];
  onStatus?: (status: string) => void;
};

export function makeClient(
  scene: Scene,
  session: Session,
  received: string[],
  extras: ClientExtras = {},
): SyncClient {
  return new SyncClient({
    relay: scene.relay,
    documentId: scene.documentId,
    workspaceId: scene.workspaceId,
    workspaceKeyId: scene.relay.document(scene.documentId).workspaceKeyId,
    snapshotKey: scene.snapshotKey,
    signer: session.account.signer,
    authorization: session.authorization,
    onContent: (content) => received.push(content),
    ...extras,
  });
}

/** Keep the relay's expectation in sync with the control plane's live links. */
export function syncShareDevices(scene: Scene): void {
  scene.relay.setShareDevices(
    scene.documentId,
    scene.control
      .shareLinksForDocument(scene.documentId)
      .map((link) => link.deviceSigningPublicKey),
  );
}

/** Owner-side key boxes for the current share links, passed when snapshotting. */
export function shareBoxesFor(
  scene: Scene,
  owner: Account,
  snapshotId: string,
  snapshotKey: string,
): ShareDeviceBox[] {
  return scene.control.shareLinksForDocument(scene.documentId).map((link) =>
    createShareSnapshotKeyBox({
      shareDevice: {
        signingPublicKey: link.deviceSigningPublicKey,
        encryptionPublicKey: link.deviceEncryptionPublicKey,
      },
      ownerDevice: owner.mainDevice,
      documentId: scene.documentId,
      snapshotId,
      snapshotKey,
    }),
  );
}

/**
 * Mint a capability link: a virtual device on the document chain, plus the token
 * and the fragment key the visitor receives.
 */
export function addShareLink(
  scene: Scene,
  params: { role: ShareRole },
): {
  token: string;
  shareDeviceKey: string;
  deviceSecretBox: { ciphertext: string; nonce: string };
  deviceSigningPublicKey: string;
  deviceEncryptionPublicKey: string;
} {
  const created = createShareDevice({ role: params.role });

  if (scene.documentChain.length === 0) {
    scene.documentChain.push(
      createDocumentChain({ signer: aliceSigner(scene), documentId: scene.documentId }),
    );
  }
  const state = resolveDocumentChainState({ events: scene.documentChain }).currentState;
  scene.documentChain.push(
    addShareDocumentDevice({
      signers: [aliceSigner(scene)],
      prevEventHash: state.eventHash,
      role: params.role,
      device: {
        signingPublicKey: created.shareDevice.signingPublicKey,
        encryptionPublicKey: created.shareDevice.encryptionPublicKey,
        encryptionPublicKeySignature: created.shareDevice.encryptionPublicKeySignature,
      },
    }),
  );

  const token = generateId();
  scene.control.addShareLink({
    token,
    documentId: scene.documentId,
    workspaceId: scene.workspaceId,
    role: params.role,
    deviceSigningPublicKey: created.shareDevice.signingPublicKey,
    deviceEncryptionPublicKey: created.shareDevice.encryptionPublicKey,
    ownerEncryptionPublicKey: scene.alice.mainDevice.encryptionPublicKey,
    deviceSecretBoxCiphertext: created.deviceSecretBox.ciphertext,
    deviceSecretBoxNonce: created.deviceSecretBox.nonce,
    websocketSessionKey: `share-${token}`,
  });
  syncShareDevices(scene);

  return {
    token,
    shareDeviceKey: created.shareDeviceKey,
    deviceSecretBox: created.deviceSecretBox,
    deviceSigningPublicKey: created.shareDevice.signingPublicKey,
    deviceEncryptionPublicKey: created.shareDevice.encryptionPublicKey,
  };
}
