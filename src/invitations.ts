/**
 * Invitation delivery.
 *
 * The workspace chain accepts an invitation only if the caller holds the
 * invitation keypair's seed. Getting that seed to the invitee — before they have
 * an account, so before any shared workspace key exists — is this module.
 *
 * The trick is that OPAQUE already gave the invitee a key the server has never
 * seen: `exportKey` is stable for the life of their password, so an inviter who
 * knows the invitee's *public* identity can wrap the seed to it. In practice the
 * invitee publishes a public key derived from `exportKey` at signup, or the seed is
 * delivered through a channel that proves possession (an email link with the seed
 * in the fragment).
 *
 * What this module guarantees: the seed never travels in a form the server can
 * open, and it is bound to the workspace and invitation id it was minted for.
 */

import { decryptAead, encryptAead, kdf } from "./crypto.js";
import { fail } from "./errors.js";

export type SealedInvitation = {
  /** HKDF salt; public, safe to store with the invitation. */
  subkeyId: string;
  ciphertext: string;
  nonce: string;
  /** Bind to the invitation so a sealed seed cannot be moved to another one. */
  workspaceId: string;
  invitationId: string;
};

/**
 * Wrap the invitation seed to a key derived from the invitee's `exportKey`.
 *
 * The AAD includes workspace and invitation ids: a server that swaps one sealed
 * invitation for another gets an AEAD failure, not a wrong member.
 */
export function sealInvitationSeed(params: {
  invitationSigningKeyPairSeed: string;
  inviteeExportKey: string;
  workspaceId: string;
  invitationId: string;
}): SealedInvitation {
  const { key, subkeyId } = kdf(params.inviteeExportKey, "wsinvite");
  const aad = aadFor(params.workspaceId, params.invitationId);
  const box = encryptAead(params.invitationSigningKeyPairSeed, aad, key);
  return {
    subkeyId,
    ciphertext: box.ciphertext,
    nonce: box.nonce,
    workspaceId: params.workspaceId,
    invitationId: params.invitationId,
  };
}

export function openInvitationSeed(params: {
  sealed: SealedInvitation;
  inviteeExportKey: string;
}): string {
  if (
    params.sealed.workspaceId === undefined ||
    params.sealed.invitationId === undefined
  ) {
    fail("E415", "sealed invitation is missing its binding", true);
  }
  const { key } = kdf(params.inviteeExportKey, "wsinvite", params.sealed.subkeyId);
  const bytes = decryptAead(
    { ciphertext: params.sealed.ciphertext, nonce: params.sealed.nonce },
    aadFor(params.sealed.workspaceId, params.sealed.invitationId),
    key,
  );
  return new TextDecoder().decode(bytes);
}

function aadFor(workspaceId: string, invitationId: string): string {
  return `wsinvite/v1|${workspaceId}|${invitationId}`;
}
