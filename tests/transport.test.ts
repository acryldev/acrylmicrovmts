import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildScene, type Scene } from "./scene.js";
import { SyncClient, WsRelayPort, startRelayServer, type RelayServerHandle } from "./fixture.js";

let scene: Scene;
let server: RelayServerHandle;

const settle = (ms = 40) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(check: () => boolean, timeoutMs = 4000): Promise<void> {
  const started = Date.now();
  while (!check()) {
    if (Date.now() - started > timeoutMs) throw new Error("condition not met in time");
    await settle(25);
  }
}

function clientOver(
  session: Scene["aliceSession"],
  received: string[],
  statuses: string[] = [],
): { client: SyncClient; port: WsRelayPort } {
  const port = new WsRelayPort({
    url: server.url,
    documentId: scene.documentId,
    authorization: session.authorization,
  });
  const client = new SyncClient({
    relay: port,
    documentId: scene.documentId,
    workspaceId: scene.workspaceId,
    workspaceKeyId: scene.workspaceKeyId,
    snapshotKey: scene.snapshotKey,
    signer: session.account.signer,
    authorization: session.authorization,
    onContent: (content) => received.push(content),
    onStatus: (status) => statuses.push(status),
  });
  return { client, port };
}

beforeAll(async () => {
  scene = await buildScene();
  server = await startRelayServer({ relay: scene.relay, port: 0 });
});

afterAll(async () => {
  await server.close();
});

describe("websocket transport", () => {
  it("carries snapshot, delta load and live updates between two clients", async () => {
    const aliceReceived: string[] = [];
    const bobReceived: string[] = [];

    const alice = clientOver(scene.aliceSession, aliceReceived);
    await alice.client.load();
    await alice.client.append("over websocket");
    expect(alice.client.getState().activeSnapshotId).not.toBeNull();

    const bob = clientOver(scene.bobSession, bobReceived);
    await bob.client.load();
    expect(bobReceived.join("")).toBe("over websocket");

    await alice.client.append(" and a live update");
    await waitFor(() => bobReceived.join("").includes("live update"));

    expect(bob.client.getState().clocks[scene.alice.signer.publicKey]).toBe(1);
    alice.client.close();
    bob.client.close();
  });

  it("surfaces a server refusal as a coded error", async () => {
    const port = new WsRelayPort({
      url: server.url,
      documentId: scene.documentId,
      authorization: scene.daveSession.authorization,
    });
    const dave = new SyncClient({
      relay: port,
      documentId: scene.documentId,
      workspaceId: scene.workspaceId,
      workspaceKeyId: scene.workspaceKeyId,
      snapshotKey: scene.snapshotKey,
      signer: scene.daveSession.account.signer,
      authorization: scene.daveSession.authorization,
      onContent: () => undefined,
    });

    await expect(dave.load()).rejects.toMatchObject({ code: "E801" });
    dave.close();
  });

  it("reconnects after the relay restarts and can still read", async () => {
    const port = new WsRelayPort({
      url: server.url,
      documentId: scene.documentId,
      authorization: scene.aliceSession.authorization,
      reconnectBaseMs: 50,
    });
    const statuses: string[] = [];
    port.onStatus((status) => statuses.push(status));

    const first = await port.getDocument({ documentId: scene.documentId });
    expect(first.snapshot).toBeDefined();

    const portNumber = server.port;
    await server.close();
    await waitFor(() => statuses.includes("reconnecting"));

    server = await startRelayServer({ relay: scene.relay, port: portNumber });
    await waitFor(() => statuses.filter((status) => status === "connected").length >= 2);

    const again = await port.getDocument({ documentId: scene.documentId });
    expect(again.snapshot).toBeDefined();
    port.close();
  });
});
