import { describe, expect, it } from "vitest";

import {
  advanceProof,
  computeProofHash,
  createMemberDevicesProof,
  generateId,
  hashObject,
  isValidMemberDevicesProof,
  signSeedKeypair,
  type MemberDevicesProof,
  type MemberDevicesProofData,
} from "../src/index.js";

const signer = signSeedKeypair(new Uint8Array(32).fill(51));

function data(clock = 1): MemberDevicesProofData {
  return {
    clock,
    workspaceChainHash: generateId(),
    userChainHashes: { u1: generateId(), u2: generateId() },
  };
}

describe("member devices proof", () => {
  it("verifies when the data, the hash and the signature agree", () => {
    const payload = data();
    const proof = createMemberDevicesProof({ data: payload, signer });
    expect(
      isValidMemberDevicesProof({ proof, data: payload, authorPublicKey: signer.publicKey }),
    ).toBe(true);
  });

  it("rejects a changed user chain hash", () => {
    const payload = data();
    const proof = createMemberDevicesProof({ data: payload, signer });
    const changed = { ...payload, userChainHashes: { ...payload.userChainHashes, u1: generateId() } };
    expect(
      isValidMemberDevicesProof({ proof, data: changed, authorPublicKey: signer.publicKey }),
    ).toBe(false);
  });

  it("rejects a proof from a newer client version", () => {
    const payload = data();
    const proof: MemberDevicesProof = {
      ...createMemberDevicesProof({ data: payload, signer }),
      version: 99,
    };
    expect(
      isValidMemberDevicesProof({ proof, data: payload, authorPublicKey: signer.publicKey }),
    ).toBe(false);
  });

  it("rejects a version regression against a past proof", () => {
    const payload = data(2);
    const proof = createMemberDevicesProof({ data: payload, signer });
    const past: MemberDevicesProof = { ...proof, version: 1, clock: 1 };
    expect(
      isValidMemberDevicesProof({
        proof,
        data: payload,
        authorPublicKey: signer.publicKey,
        pastProof: past,
      }),
    ).toBe(false);
  });

  it("rejects a clock that did not advance", () => {
    const payload = data(2);
    const proof = createMemberDevicesProof({ data: payload, signer });
    const past = createMemberDevicesProof({ data: data(2), signer });
    expect(
      isValidMemberDevicesProof({
        proof,
        data: payload,
        authorPublicKey: signer.publicKey,
        pastProof: { ...past, clock: 2 },
      }),
    ).toBe(false);
  });

  it("rejects a hash that does not match the data", () => {
    const payload = data();
    const proof = createMemberDevicesProof({ data: payload, signer });
    const wrong: MemberDevicesProof = { ...proof, hash: hashObject({ nope: true }) };
    expect(
      isValidMemberDevicesProof({ proof: wrong, data: payload, authorPublicKey: signer.publicKey }),
    ).toBe(false);
  });

  it("advances the clock and folds in the caller's chain", () => {
    const past = data(4);
    const next = advanceProof({
      past,
      signer,
      workspaceChainHash: generateId(),
      userId: "u3",
      userChainHash: generateId(),
    });
    expect(next.data.clock).toBe(5);
    expect(next.data.userChainHashes.u3).toBeDefined();
    expect(next.data.userChainHashes.u1).toBe(past.userChainHashes.u1);
    expect(computeProofHash(next.data)).toBe(next.proof.hash);
  });

  it("never throws on garbage input", () => {
    const payload = data();
    const proof = createMemberDevicesProof({ data: payload, signer });
    const broken = { ...proof, hashSignature: "not base64!" } as MemberDevicesProof;
    expect(
      isValidMemberDevicesProof({ proof: broken, data: payload, authorPublicKey: signer.publicKey }),
    ).toBe(false);
  });
});
