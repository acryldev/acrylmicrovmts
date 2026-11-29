/**
 * End-to-end walkthrough: two people, one document, one key rotation, one
 * tampered server.
 *
 * Run with `npm run demo`.
 *
 * Nothing here reaches into server storage: the control plane holds ciphertext,
 * signed events and proofs; the relay verifies what it can and refuses the rest.
 */

import {
  InMemoryControlPlane,
  InMemoryRelayServer,
  SyncClient,
  acceptInvitation,
  addInvitation,
  buildTrace,
  createMemberDevicesProof,
  createWorkspaceChain,
  deriveSessionAuthorization,
  errorCode,
  generateId,
  loginAccount,
  createAccount,
  resolveUserChainState,
  serverCreateSetup,
  serverGetPublicKey,
  toB64,
  type Session,
} from "../src/index.js";

const line = (title: string) => console.log(`\n${"─".repeat(66)}\n${title}\n${"─".repeat(66)}`);

async function main() {
  line("1. Server setup: one string, kept in a KMS");
  const serverSetup = await serverCreateSetup();
  const pinnedServerKey = await serverGetPublicKey(serverSetup);
  const control = new InMemoryControlPlane({ serverSetup });
  console.log(`server setup: ${serverSetup.slice(0, 16)}… (${serverSetup.length} chars)`);
  console.log(`pinned static key (compiled into the client): ${pinnedServerKey.slice(0, 16)}…`);

  line("2. Two accounts");
  const alice = await createAccount({ server: control, username: "alice@example.com", password: "correct horse battery staple", pinnedServerKey });
  const bob = await createAccount({ server: control, username: "bob@example.com", password: "correct horse battery staple", pinnedServerKey });
  console.log(`alice exportKey: ${alice.exportKey.slice(0, 12)}… (never sent to the server)`);
  console.log(`server holds: registration record, encrypted main device, signed chain event`);

  line("3. Workspace: create, invite, accept");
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
    expiresAt: new Date(Date.now() + 84_600_000),
    invitationId: generateId(),
  });
  control.appendWorkspaceEvent({ workspaceId, event: invitation.event });
  console.log(`invitation seed: ${invitation.invitationSigningKeyPairSeed.slice(0, 12)}… (out of band)`);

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
  for (const [device, props] of Object.entries(control.workspaceState(workspaceId).members)) {
    console.log(`member ${device.slice(0, 10)}… role=${props.role}`);
  }

  line("4. Member-devices proof: one signed object joining independent chains");
  const aliceChain = resolveUserChainState({ events: control.userChain(alice.username).events });
  const bobChain = resolveUserChainState({ events: control.userChain(bob.username).events });
  const workspaceState = control.workspaceState(workspaceId);
  const proofData = {
    clock: 1,
    workspaceChainHash: workspaceState.eventHash,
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
  console.log("server re-validated it and cannot mint one");

  line("5. Login on a new device");
  const aliceSession = await loginAccount({ server: control, account: alice, pinnedServerKey });
  const bobSession = await loginAccount({ server: control, account: bob, pinnedServerKey });
  const aliceAuth = deriveSessionAuthorization({ sessionKey: aliceSession.sessionKey });
  console.log(`session token: ${aliceAuth.sessionToken.slice(0, 12)}…`);
  console.log(`request credential: ${aliceAuth.authorization.slice(0, 44)}…`);

  line("6. Document and snapshot key");
  const relay = new InMemoryRelayServer({
    authorize: (params) => {
      const who = control.authenticate({ authorization: params.authorization ?? "" });
      return who
        ? control.authorizeDocumentAction({
            workspaceId,
            action: params.action,
            username: who.username,
          })
        : false;
    },
  });
  const documentId = generateId();
  const workspaceKeyId = generateId();
  relay.registerDocument({ documentId, workspaceId, workspaceKeyId });
  let snapshotKey = buildTrace({
    workspaceKeyId,
    workspaceKey: toB64(new Uint8Array(32).fill(0x61)),
    steps: [{ context: "snapshot" }],
  }).key;
  console.log(`documentId=${documentId.slice(0, 10)}… workspaceKeyId=${workspaceKeyId.slice(0, 10)}…`);

  const makeClient = (session: Session, received: string[]) =>
    new SyncClient({
      relay,
      documentId,
      workspaceId,
      workspaceKeyId: relay.document(documentId).workspaceKeyId,
      snapshotKey,
      signer: session.account.signer,
      authorization: session.authorization,
      authorize: (params) => {
        const who = control.authenticate({ authorization: params.authorization ?? "" });
        return who
          ? control.authorizeDocumentAction({
              workspaceId,
              action: params.action,
              username: who.username,
            })
          : false;
      },
      onContent: (content) => received.push(content),
    });

  line("7. alice writes, bob reads live");
  const aliceReceived: string[] = [];
  const bobReceived: string[] = [];
  const aliceClient = makeClient(aliceSession, aliceReceived);
  await aliceClient.load();
  await aliceClient.append("Hello from alice.\n");
  console.log(`snapshot: ${aliceClient.getState().activeSnapshotId?.slice(0, 12)}…`);

  const bobClient = makeClient(bobSession, bobReceived);
  await bobClient.load();
  console.log(`bob sees: ${JSON.stringify(bobReceived.join(""))}`);

  await aliceClient.append("Second line, sent as a clocked update.");
  console.log(`bob sees: ${JSON.stringify(bobReceived.join(""))}`);

  line("8. Key rotation refuses writes under the old generation");
  relay.rotateWorkspaceKey({ documentId, workspaceKeyId: generateId() });
  try {
    await aliceClient.append("stale write");
  } catch (error) {
    console.log(`refused: ${errorCode(error)}`);
  }

  snapshotKey = buildTrace({
    workspaceKeyId: relay.document(documentId).workspaceKeyId,
    workspaceKey: toB64(new Uint8Array(32).fill(0x62)),
    steps: [{ context: "snapshot" }],
  }).key;
  await aliceClient.rotateKey({
    snapshotKey,
    workspaceKeyId: relay.document(documentId).workspaceKeyId,
  });
  await aliceClient.append("written under the new generation");
  console.log(`new snapshot: ${relay.document(documentId).activeSnapshotId?.slice(0, 12)}…`);

  line("9. A tampering server is detected");
  const doc = relay.document(documentId);
  const active = doc.snapshots.at(-1);
  if (active) {
    const original = active.ciphertext;
    active.ciphertext = toB64(new Uint8Array(active.ciphertext.length));
    try {
      await makeClient(bobSession, []).load();
    } catch (error) {
      console.log(`tampered snapshot rejected: ${errorCode(error)} (fatal for the document)`);
    }
    active.ciphertext = original;
  }

  line("10. What the server holds");
  console.log(
    JSON.stringify(
      {
        users: [...control.users.keys()],
        sessions: control.sessions.size,
        workspaceChainEvents: control.workspaceChain(workspaceId).length,
        proofClock: control.latestMemberDevicesProof(workspaceId)?.proof.clock,
        snapshots: relay.document(documentId).snapshots.length,
        updates: relay.document(documentId).updates.length,
        plaintext: 0,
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
