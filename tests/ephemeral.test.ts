import { beforeAll, describe, expect, it } from "vitest";

import { buildScene, makeClient, type Scene } from "./scene.js";
import {
  createEphemeralMessage,
  createEphemeralSession,
  generateId,
  verifyAndDecryptEphemeralMessage,
  type EphemeralMessage,
} from "./fixture.js";

let scene: Scene;
const settle = (ms = 30) => new Promise((resolve) => setTimeout(resolve, ms));

beforeAll(async () => {
  scene = await buildScene();
});

describe("presence", () => {
  it("establishes a session through the proof handshake, then delivers", async () => {
    const aliceReceived: string[] = [];
    const bobReceived: string[] = [];
    const bobPresence: string[] = [];
    const bobErrors: string[] = [];

    const alice = makeClient(scene, scene.aliceSession, aliceReceived);
    await alice.load();
    await alice.append("hello");

    const bob = makeClient(scene, scene.bobSession, bobReceived, {
      onEphemeral: (params) => bobPresence.push(params.content),
    });
    await bob.load();

    // First message from an unknown session is dropped after triggering the proof
    // exchange, so it must not surface as content.
    await alice.sendEphemeral("cursor:1");
    await settle();
    expect(bobPresence).toEqual([]);

    // By now both sides have exchanged proofs; the next message is delivered.
    await alice.sendEphemeral("cursor:2");
    await settle();
    expect(bobPresence).toContain("cursor:2");
    expect(bob.getState().presence.peers).toContain(scene.alice.signer.publicKey);
  });

  it("rejects a replayed presence message", async () => {
    const captured: EphemeralMessage[] = [];
    const unsubscribe = scene.relay.subscribe(scene.documentId, (event) => {
      if (event.type === "ephemeral") captured.push(event.message);
    });

    const bobPresence: string[] = [];
    const bobErrors: string[] = [];
    const alice = makeClient(scene, scene.aliceSession, []);
    await alice.load();
    const bob = makeClient(scene, scene.bobSession, [], {
      onEphemeral: (params) => bobPresence.push(params.content),
      onError: (error) => bobErrors.push(error.code),
    });
    await bob.load();

    await alice.sendEphemeral("first");
    await settle();
    await alice.sendEphemeral("second");
    await settle();

    const delivered = captured.at(-1);
    if (!delivered) throw new Error("nothing captured");
    expect(bobPresence).toContain("second");

    // Replaying the exact same frame must be refused by the counter.
    await scene.relay.sendEphemeral({
      message: delivered,
      authorization: scene.aliceSession.authorization,
    });
    await settle();
    expect(bobPresence.filter((entry) => entry === "second")).toHaveLength(1);
    expect(bobErrors).toContain("E303");

    unsubscribe();
  });

  it("ignores a message addressed to another document", () => {
    const session = createEphemeralSession();
    const signer = {
      publicKey: scene.alice.signer.publicKey,
      privateKey: scene.alice.signer.privateKey,
    };
    const key = scene.snapshotKey;
    const message = createEphemeralMessage({
      content: "elsewhere",
      type: "message",
      publicData: { docId: generateId(), pubKey: signer.publicKey },
      key,
      signer,
      sessionId: session.id,
      sessionCounter: 1,
    });

    const result = verifyAndDecryptEphemeralMessage({
      message,
      key,
      docId: scene.documentId,
      session,
      signer,
    });
    expect(result.error).toBe("E306");
    expect(result.content).toBeUndefined();
  });
});
