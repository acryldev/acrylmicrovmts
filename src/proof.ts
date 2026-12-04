/**
 * The member-devices proof: one small signed object that joins independent logs.
 *
 *   { clock, workspaceChainHash, userChainHashes: { userId -> hash } }
 *
 * Why it exists: membership lives in the workspace chain, device lists live in
 * per-user chains, and content lives in the relay. Without a signed commitment
 * over all of them at one logical instant, a verifier has no way to say "at this
 * point in time, these devices were allowed". The proof is that statement, and it
 * is cheap: one hash and one signature.
 *
 * Clocks advance on the client, not the server. A client re-signs the proof at
 * `clock + 1` when it logs in (adding its fresh device to its own user chain), and
 * the server re-validates before persisting. The server can refuse a proof; it
 * cannot mint one.
 */

import { hashObject, signEnvelope, verifyEnvelope, type Signer } from "./crypto.js";
import { fail } from "./errors.js";
import { z } from "zod";

export const PROOF_VERSION = 0;

export const MemberDevicesProofData = z.object({
  clock: z.number().int().nonnegative(),
  workspaceChainHash: z.string(),
  userChainHashes: z.record(z.string(), z.string()),
});

export type MemberDevicesProofData = z.infer<typeof MemberDevicesProofData>;

export const MemberDevicesProof = z.object({
  hash: z.string(),
  hashSignature: z.string(),
  version: z.number().int().nonnegative(),
  clock: z.number().int().nonnegative(),
});

export type MemberDevicesProof = z.infer<typeof MemberDevicesProof>;


function proofPayload(data: MemberDevicesProofData) {
  return {
    clock: data.clock,
    workspaceChainHash: data.workspaceChainHash,
    userChainHashes: data.userChainHashes,
    version: PROOF_VERSION,
  };
}

export function computeProofHash(data: MemberDevicesProofData): string {
  return hashObject(proofPayload(data));
}

export function createMemberDevicesProof(params: {
  data: MemberDevicesProofData;
  signer: Signer;
}): MemberDevicesProof {
  const hash = computeProofHash(params.data);
  const hashSignature = signEnvelope("proof/member-devices", { hash }, params.signer.privateKey);
  return { hash, hashSignature, version: PROOF_VERSION, clock: params.data.clock };
}

/**
 * Verify a proof. Returns `false` (never throws) so callers can treat a bad proof
 * as "no access" rather than as a crash.
 *
 * The three monotonicity checks are the whole point:
 *   1. the proof must not come from a newer client version than we know
 *   2. it must not be older than a proof we already accepted
 *   3. its clock must strictly increase
 *
 * Without (2) and (3) a server could replay an old membership state and make a
 * removed member look active again.
 */
export function isValidMemberDevicesProof(params: {
  proof: MemberDevicesProof;
  data: MemberDevicesProofData;
  authorPublicKey: string;
  pastProof?: MemberDevicesProof;
  knownVersion?: number;
}): boolean {
  try {
    const knownVersion = params.knownVersion ?? PROOF_VERSION;
    if (params.proof.version > knownVersion) return false;
    if (params.pastProof && params.proof.version < params.pastProof.version) return false;
    if (params.pastProof && params.proof.clock <= params.pastProof.clock) return false;
    if (computeProofHash(params.data) !== params.proof.hash) return false;
    if (params.proof.clock !== params.data.clock) return false;
    return verifyEnvelope(
      "proof/member-devices",
      { hash: params.proof.hash },
      params.proof.hashSignature,
      params.authorPublicKey,
    );
  } catch {
    return false;
  }
}

/** Client side: take the last proof and advance it by one, folding in your chain. */
export function advanceProof(params: {
  past: MemberDevicesProofData;
  signer: Signer;
  workspaceChainHash: string;
  userId: string;
  userChainHash: string;
}): { data: MemberDevicesProofData; proof: MemberDevicesProof } {
  const data: MemberDevicesProofData = {
    clock: params.past.clock + 1,
    workspaceChainHash: params.workspaceChainHash,
    userChainHashes: { ...params.past.userChainHashes, [params.userId]: params.userChainHash },
  };
  return { data, proof: createMemberDevicesProof({ data, signer: params.signer }) };
}

/** Convenience for tests and the demo server: validate or throw E42x. */
export function assertMemberDevicesProof(params: {
  proof: MemberDevicesProof;
  data: MemberDevicesProofData;
  authorPublicKey: string;
  pastProof?: MemberDevicesProof;
}): void {
  if (!isValidMemberDevicesProof(params)) {
    fail("E424", "member devices proof is invalid", true);
  }
}
