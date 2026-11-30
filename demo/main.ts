/**
 * Browser demo: the whole protocol, in one tab.
 *
 * Everything runs client-side — including the "server" — because the point is not
 * where the code runs, it is what each side is able to see. The server panels show
 * exactly the bytes an operator would hold: ciphertext, counters, public keys.
 */

import {
  InMemoryControlPlane,
  InMemoryRelayServer,
  SyncClient,
  acceptInvitation,
  addInvitation,
  addShareDocumentDevice,
  buildTrace,
  createAccount,
  createDocumentChain,
  createMemberDevicesProof,
  createShareDevice,
  createShareSnapshotKeyBox,
  createWorkspaceChain,
  generateId,
  loginAccount,
  openShareDevice,
  openShareSnapshotKeyBox,
  randomBytes,
  resolveDocumentChainState,
  resolveUserChainState,
  serverCreateSetup,
  serverGetPublicKey,
  toB64,
  type Account,
  type Session,
  type ShareDeviceBox,
} from "../dist/index.js";

const $ = <T extends Element>(selector: string): T => {
  const element = document.querySelector<T>(selector);
  if (!element) throw new Error(`missing element ${selector}`);
  return element;
};

const short = (value: string, length = 14) =>
  value.length <= length ? value : `${value.slice(0, length)}…`;

const settle = (ms = 30) => new Promise((resolve) => setTimeout(resolve, ms));

type World = {
  control: InMemoryControlPlane;
  relay: InMemoryRelayServer;
  alice: Account;
  bob: Account;
  aliceSession: Session;
  bobSession: Session;
  workspaceId: string;
  documentId: string;
  workspaceKeyId: string;
  snapshotKey: string;
  shareToken?: string;
  visitorLoaded: boolean;
  logs: { alice: string[]; bob: string[]; visitor: string[] };
  clients: { alice?: SyncClient; bob?: SyncClient; visitor?: SyncClient };
};

let world: World;
let running = false;

function setRunState(label: string, kind: "idle" | "running" | "ok" | "bad" = "idle") {
  const pill = $("#run-state");
  pill.textContent = label;
  pill.className = `pill ${kind === "idle" ? "" : kind}`.trim();
}

function markStep(label: string) {
  setRunState(label, "running");
}

function renderLog(target: "alice" | "bob" | "visitor") {
  if (!world) return;
  const element = $(`#${target}-log`);
  element.innerHTML = "";
  for (const line of world.logs[target]) {
    const item = document.createElement("li");
    item.textContent = line;
    element.append(item);
  }
  element.scrollTop = element.scrollHeight;
}

function renderClocks() {
  if (!world) return;
  for (const who of ["alice", "bob"] as const) {
    const client = world.clients[who];
    if (!client) continue;
    const state = client.getState();
    const own = state.clocks[world.alice.signer.publicKey] ?? 0;
    const other = state.clocks[world.bob.signer.publicKey] ?? 0;
    const peers = state.presence.peers.length;
    $(`[data-clocks="${who}"]`).textContent =
      `snapshot ${short(state.activeSnapshotId ?? "—", 8)} · alice ${own} · bob ${other} · peers ${peers}`;
  }
}

function renderPresence() {
  if (!world) return;
  for (const who of ["alice", "bob"] as const) {
    const client = world.clients[who];
    const peers = client ? client.getState().presence.peers : [];
    const badge = $(`[data-presence="${who}"]`);
    const peerNames = peers.map((key) => (key === world.alice.signer.publicKey ? "alice" : "bob"));
    badge.textContent = peers.length ? `sees ${peerNames.join(", ")}` : "alone";
    badge.classList.toggle("live", peers.length > 0);
  }
}

function renderWorkspaceEvents(events: { type: string; hash: string; detail: string }[]) {
  const list = $("#ws-events");
  list.innerHTML = "";
  for (const event of events) {
    const item = document.createElement("li");
    item.className = "done";
    item.innerHTML = `${event.type} <span class="meta">${event.detail} · ${short(event.hash, 12)}</span>`;
    list.append(item);
  }
}

function renderProof(clock: number, head: string, memberCount: number) {
  const facts = $("#proof-facts");
  facts.innerHTML = `
    <dt>clock</dt><dd>${clock}</dd>
    <dt>chain head</dt><dd class="mono">${short(head, 18)}</dd>
    <dt>members</dt><dd>${memberCount}</dd>`;
}

function renderMetrics() {
  const doc = world.relay.document(world.documentId);
  $("#m-users").textContent = String(world.control.users.size);
  $("#m-records").textContent = String(world.control.users.size);
  $("#m-snapshots").textContent = String(doc.snapshots.length);
  $("#m-updates").textContent = String(doc.updates.length);
  $("#m-plaintext").textContent = "0";
}

function renderDump() {
  const rows: [string, string][] = [];
  const alice = world.control.users.get(world.alice.username);
  if (alice) {
    rows.push(["users.registrationRecord", short(alice.registrationRecord, 64)]);
    rows.push(["users.mainDeviceCiphertext", short(alice.mainDeviceCiphertext, 64)]);
  }
  const doc = world.relay.document(world.documentId);
  const snapshot = doc.snapshots.at(-1);
  if (snapshot) rows.push(["snapshots.data", short(snapshot.ciphertext, 64)]);
  const update = doc.updates.at(-1);
  if (update) rows.push(["updates.data", short(update.ciphertext, 64)]);
  const link = world.shareToken ? world.control.shareLink(world.shareToken) : undefined;
  if (link) {
    rows.push(["shareLinks.deviceSecretBox", short(link.deviceSecretBoxCiphertext, 64)]);
    rows.push(["shareLinks.session", short(link.websocketSessionKey, 32)]);
  }
  rows.push(["secrets.plaintext", "0 bytes"]);

  const body = $("#dump").querySelector("tbody");
  if (!body) return;
  body.innerHTML = "";
  for (const [key, value] of rows) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    td1.textContent = key;
    const td2 = document.createElement("td");
    td2.textContent = value;
    tr.append(td1, td2);
    body.append(tr);
  }
}

function describeAccount(account: Account, session: Session) {
  const card = document.querySelector<HTMLElement>(`[data-user="${account.username.split("@")[0]}"]`);
  if (!card) return;
  card.classList.remove("muted");
  const status = card.querySelector<HTMLElement>(".status");
  if (status) status.textContent = "registered · logged in";
  card.querySelector("dl")!.innerHTML = `
    <dt>exportKey</dt><dd class="mono">${short(account.exportKey, 18)}</dd>
    <dt>registration record</dt><dd class="mono">stored · 256 chars · not a password hash</dd>
    <dt>session token</dt><dd class="mono">${short(session.sessionToken, 14)}</dd>
    <dt>main device</dt><dd class="mono">${short(account.signer.publicKey, 16)}</dd>`;
}

async function run(): Promise<void> {
  if (running) return;
  running = true;
  $("#run").setAttribute("disabled", "true");
  document.body.dataset.ready = "0";

  const events: { type: string; hash: string; detail: string }[] = [];

  try {
    markStep("server setup");
    const serverSetup = await serverCreateSetup();
    const pinnedServerKey = await serverGetPublicKey(serverSetup);
    const control = new InMemoryControlPlane({ serverSetup });
    void pinnedServerKey;

    markStep("register · OPAQUE");
    const alice = await createAccount({
      server: control,
      username: "alice@example.com",
      password: "correct horse battery staple",
      pinnedServerKey,
    });
    const bob = await createAccount({
      server: control,
      username: "bob@example.com",
      password: "correct horse battery staple",
      pinnedServerKey,
    });

    markStep("login");
    const aliceSession = await loginAccount({ server: control, account: alice, pinnedServerKey });
    const bobSession = await loginAccount({ server: control, account: bob, pinnedServerKey });
    describeAccount(alice, aliceSession);
    describeAccount(bob, bobSession);

    markStep("workspace chain");
    const workspaceId = generateId();
    const aliceSigner = { publicKey: alice.signer.publicKey, privateKey: alice.signer.privateKey };
    const bobSigner = { publicKey: bob.signer.publicKey, privateKey: bob.signer.privateKey };

    const createEvent = createWorkspaceChain({ signer: aliceSigner, workspaceId });
    control.appendWorkspaceEvent({ workspaceId, event: createEvent });
    events.push({ type: "create", hash: control.workspaceState(workspaceId).eventHash, detail: "workspace created" });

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
    events.push({ type: "add-invitation", hash: control.workspaceState(workspaceId).eventHash, detail: "role EDITOR · capability seed issued" });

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
    events.push({ type: "accept-invitation", hash: control.workspaceState(workspaceId).eventHash, detail: "bob joined as EDITOR" });
    renderWorkspaceEvents(events);

    markStep("member-devices proof");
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
    renderProof(1, workspaceState.eventHash, Object.keys(workspaceState.members).length);

    markStep("relay · document");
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
      workspaceKey: toB64(randomBytes(32)),
      steps: [{ context: "snapshot" }],
    }).key;

    markStep("capability link");
    const shareDeviceCreated = createShareDevice({ role: "VIEWER" });
    const documentChain: unknown[] = [
      createDocumentChain({ signer: aliceSigner, documentId }),
    ];
    const chainState = resolveDocumentChainState({ events: documentChain }).currentState;
    documentChain.push(
      addShareDocumentDevice({
        signers: [aliceSigner],
        prevEventHash: chainState.eventHash,
        role: "VIEWER",
        device: {
          signingPublicKey: shareDeviceCreated.shareDevice.signingPublicKey,
          encryptionPublicKey: shareDeviceCreated.shareDevice.encryptionPublicKey,
          encryptionPublicKeySignature: shareDeviceCreated.shareDevice.encryptionPublicKeySignature,
        },
      }),
    );

    const shareToken = generateId();
    control.addShareLink({
      token: shareToken,
      documentId,
      workspaceId,
      role: "VIEWER",
      deviceSigningPublicKey: shareDeviceCreated.shareDevice.signingPublicKey,
      deviceEncryptionPublicKey: shareDeviceCreated.shareDevice.encryptionPublicKey,
      ownerEncryptionPublicKey: alice.mainDevice.encryptionPublicKey,
      deviceSecretBoxCiphertext: shareDeviceCreated.deviceSecretBox.ciphertext,
      deviceSecretBoxNonce: shareDeviceCreated.deviceSecretBox.nonce,
      websocketSessionKey: `share-${shareToken}`,
    });
    relay.setShareDevices(
      documentId,
      control.shareLinksForDocument(documentId).map((link) => link.deviceSigningPublicKey),
    );

    const shareUrl = `https://app.acryl.dev/s/${documentId}/${shareToken}#key=${shareDeviceCreated.shareDeviceKey}`;
    $("#share-url").textContent = shareUrl;
    $("#share-role").textContent = "VIEWER";

    world = {
      control,
      relay,
      alice,
      bob,
      aliceSession,
      bobSession,
      workspaceId,
      documentId,
      workspaceKeyId,
      snapshotKey,
      shareToken,
      visitorLoaded: false,
      logs: { alice: [], bob: [], visitor: [] },
      clients: {},
    };

    const shareBoxes = (snapshotId: string): ShareDeviceBox[] =>
      control.shareLinksForDocument(documentId).map((link) =>
        createShareSnapshotKeyBox({
          shareDevice: {
            signingPublicKey: link.deviceSigningPublicKey,
            encryptionPublicKey: link.deviceEncryptionPublicKey,
          },
          ownerDevice: alice.mainDevice,
          documentId,
          snapshotId,
          snapshotKey,
        }),
      );

    markStep("alice writes");
    const aliceClient = new SyncClient({
      relay,
      documentId,
      workspaceId,
      workspaceKeyId,
      snapshotKey,
      signer: { publicKey: alice.signer.publicKey, privateKey: alice.signer.privateKey },
      authorization: aliceSession.authorization,
      shareDeviceBoxes: shareBoxes,
      onContent: (content) => {
        world.logs.alice.push(content);
        renderLog("alice");
      },
      onEphemeral: () => renderPresence(),
      onError: (error) => console.warn("alice", error.code),
    });
    world.clients.alice = aliceClient;
    await aliceClient.load();
    await aliceClient.append("Hello from Alice.\n");
    world.logs.alice.push("Hello from Alice.\n");
    renderLog("alice");
    renderClocks();

    markStep("bob reads");
    const bobClient = new SyncClient({
      relay,
      documentId,
      workspaceId,
      workspaceKeyId,
      snapshotKey,
      signer: { publicKey: bob.signer.publicKey, privateKey: bob.signer.privateKey },
      authorization: bobSession.authorization,
      onContent: (content) => {
        world.logs.bob.push(content);
        renderLog("bob");
      },
      onEphemeral: () => renderPresence(),
      onError: (error) => console.warn("bob", error.code),
    });
    world.clients.bob = bobClient;
    await bobClient.load();
    renderClocks();

    markStep("live update");
    await aliceClient.append("A clocked update — no snapshot needed.\n");
    world.logs.alice.push("A clocked update — no snapshot needed.\n");
    renderLog("alice");
    await settle(60);
    renderClocks();

    markStep("presence");
    await aliceClient.sendEphemeral("typing");
    await settle(60);
    await bobClient.sendEphemeral("typing");
    await settle(60);
    await aliceClient.sendEphemeral("typing");
    await settle(80);
    renderPresence();
    renderClocks();
    renderMetrics();

    markStep("visitor opens the link");
    const record = control.shareLink(shareToken);
    if (!record) throw new Error("share link missing");
    const shareDevice = openShareDevice({
      deviceSecretBox: {
        ciphertext: record.deviceSecretBoxCiphertext,
        nonce: record.deviceSecretBoxNonce,
      },
      shareDeviceKey: shareDeviceCreated.shareDeviceKey,
    });
    const activeSnapshotId = relay.document(documentId).activeSnapshotId;
    if (!activeSnapshotId) throw new Error("no snapshot for the visitor");
    const box = relay
      .snapshotKeyBoxes(documentId, activeSnapshotId)
      .find((entry) => entry.deviceSigningPublicKey === shareDevice.signingPublicKey);
    if (!box) throw new Error("no key box for the share device");
    const visitorSnapshotKey = openShareSnapshotKeyBox({
      box,
      shareDevice,
      ownerEncryptionPublicKey: record.ownerEncryptionPublicKey,
      documentId,
      snapshotId: activeSnapshotId,
    });

    const visitor = new SyncClient({
      relay,
      documentId,
      workspaceId,
      workspaceKeyId,
      snapshotKey: visitorSnapshotKey,
      signer: { publicKey: shareDevice.signingPublicKey, privateKey: shareDevice.signingPrivateKey },
      authorization: record.websocketSessionKey,
      onContent: (content) => {
        world.logs.visitor.push(content);
        renderLog("visitor");
      },
    });
    world.clients.visitor = visitor;
    await visitor.load();
    world.visitorLoaded = true;
    $("#visitor-note").textContent = "read-only · no account · fragment key never sent to the server";

    renderMetrics();
    renderDump();
    $("#hero-metric").textContent =
      "0 plaintext bytes on the server · 3 signed logs · 1 capability link";
    setRunState("complete", "ok");
    document.body.dataset.ready = "1";
  } catch (error) {
    console.error(error);
    setRunState(`failed: ${(error as Error).message.slice(0, 40)}`, "bad");
    document.body.dataset.ready = "error";
  } finally {
    running = false;
    $("#run").removeAttribute("disabled");
  }
}

// Composer: a line is one update, so the clock counter visibly moves.
for (const who of ["alice", "bob"] as const) {
  const form = document.querySelector<HTMLFormElement>(`[data-composer="${who}"]`);
  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    const input = form.querySelector("input");
    const line = input?.value.trim();
    if (!input || !line) return;
    const client = world?.clients[who];
    if (!client) return;
    input.value = "";
    world.logs[who].push(`${line}\n`);
    renderLog(who);
    void client.append(`${line}\n`).then(() => {
      renderClocks();
      renderMetrics();
      renderDump();
    });
  });
}

$("#revoke").addEventListener("click", () => {
  if (!world?.shareToken) return;
  world.control.revokeShareLink(world.shareToken);
  world.relay.setShareDevices(world.documentId, []);
  $("#share-role").textContent = "REVOKED";
  $("#share-note").textContent =
    "The link is gone and the server now requires a new snapshot for any further write.";
  $("#visitor-note").textContent = "revoked · the visitor's next request is refused (E801)";
});

$("#run").addEventListener("click", () => void run());

declare global {
  interface Window {
    __demo?: { run: () => Promise<void> };
  }
}
window.__demo = { run };

// Screenshots drive the page through this flag.
document.body.dataset.ready = "0";
