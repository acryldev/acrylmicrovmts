/**
 * Workspace chain: membership, roles and invitations.
 *
 * Two things make this more than a role table:
 *
 *   - **Every event carries its authors' signatures over its own position**, so a
 *     member list is auditable offline and cannot be rewritten server-side.
 *   - **An invitation is a capability.** It has its own Ed25519 keypair; the
 *     invitee receives the seed out of band, proves possession by signing the
 *     acceptance, and cannot change the role or the workspace it was minted for.
 *
 * Multi-signature policy is N-of-N: every author must currently be an ADMIN. The
 * envelope holds an array, so moving to a threshold later is a policy change in
 * `isValidAdminDecision`, not a protocol change.
 */

import { z } from "zod";

import { fromB64, signEnvelope, signSeed, signSeedKeypair, toB64, verifyEnvelope } from "../crypto.js";
import { fail } from "../errors.js";
import { createChainEngine, type ChainEvent, type ChainState, type Signer } from "../chain.js";

export const WORKSPACE_CHAIN_VERSION = 0;

export const Role = z.enum(["ADMIN", "EDITOR", "COMMENTER", "VIEWER"]);
export type Role = z.infer<typeof Role>;

const Version = z.number().int().nonnegative();

export const CreateWorkspaceTransaction = z.object({
  type: z.literal("create"),
  id: z.string(),
  prevEventHash: z.null(),
  version: Version,
});

export const AddInvitationTransaction = z.object({
  type: z.literal("add-invitation"),
  workspaceId: z.string(),
  invitationId: z.string(),
  role: Role,
  expiresAt: z.string().datetime(),
  invitationSigningPublicKey: z.string(),
  invitationDataSignature: z.string(),
  prevEventHash: z.string(),
  version: Version,
});

export const AcceptInvitationTransaction = z.object({
  type: z.literal("accept-invitation"),
  workspaceId: z.string(),
  invitationId: z.string(),
  role: Role,
  expiresAt: z.string().datetime(),
  invitationSigningPublicKey: z.string(),
  acceptInvitationSignature: z.string(),
  prevEventHash: z.string(),
  version: Version,
});

export const AddMemberTransaction = z.object({
  type: z.literal("add-member"),
  memberMainDeviceSigningPublicKey: z.string(),
  role: Role,
  prevEventHash: z.string(),
  version: Version,
});

export const UpdateMemberTransaction = z.object({
  type: z.literal("update-member"),
  memberMainDeviceSigningPublicKey: z.string(),
  role: Role,
  prevEventHash: z.string(),
  version: Version,
});

export const RemoveMemberTransaction = z.object({
  type: z.literal("remove-member"),
  memberMainDeviceSigningPublicKey: z.string(),
  prevEventHash: z.string(),
  version: Version,
});

export const RemoveInvitationsTransaction = z.object({
  type: z.literal("remove-invitations"),
  invitationIds: z.array(z.string()).min(1),
  prevEventHash: z.string(),
  version: Version,
});

export const WorkspaceTransaction = z.discriminatedUnion("type", [
  CreateWorkspaceTransaction,
  AddInvitationTransaction,
  AcceptInvitationTransaction,
  AddMemberTransaction,
  UpdateMemberTransaction,
  RemoveMemberTransaction,
  RemoveInvitationsTransaction,
]);

export type WorkspaceTransaction = z.infer<typeof WorkspaceTransaction>;

export type Invitation = {
  role: Role;
  expiresAt: string;
  invitationSigningPublicKey: string;
  invitationDataSignature: string;
  addedBy: string[];
};

export type MemberProperties = { role: Role; addedBy: string[] };

export type WorkspaceChainState = ChainState & {
  id: string;
  members: Record<string, MemberProperties>;
  invitations: Record<string, Invitation>;
};

/** Admin decision: at least one author, and every author is currently an ADMIN. */
export function isValidAdminDecision(
  state: WorkspaceChainState | undefined,
  authors: string[],
): boolean {
  if (!state || authors.length === 0) return false;
  return authors.every((author) => state.members[author]?.role === "ADMIN");
}

export function getAdminCount(state: WorkspaceChainState): number {
  return Object.values(state.members).filter((member) => member.role === "ADMIN").length;
}

export function getRole(state: WorkspaceChainState, publicKey: string): Role | undefined {
  return state.members[publicKey]?.role;
}

type InvitationData = {
  purpose: "invitation" | "accept";
  workspaceId: string;
  invitationId: string;
  invitationSigningPublicKey: string;
  role: Role;
  expiresAt: string;
};

function invitationPayload(data: InvitationData): Record<string, unknown> {
  return {
    purpose: data.purpose,
    workspaceId: data.workspaceId,
    invitationId: data.invitationId,
    invitationSigningPublicKey: data.invitationSigningPublicKey,
    role: data.role,
    expiresAt: data.expiresAt,
  };
}

export const workspaceChain = createChainEngine<WorkspaceTransaction, WorkspaceChainState>({
  ctx: "chain/workspace",
  version: WORKSPACE_CHAIN_VERSION,
  transaction: WorkspaceTransaction,
  isCreate: (tx) => tx.type === "create",

  assert: (tx, state, authors) => {
    if (tx.type === "create") {
      if (authors.length !== 1) fail("E401", "create must be signed by exactly one device");
      return;
    }
    if (state === undefined) fail("E401", "update event without a create event");

    if (tx.type === "accept-invitation") {
      if (authors.length !== 1) {
        fail("E401", "accept-invitation must be signed by exactly one author");
      }
      const invitation = state.invitations[tx.invitationId];
      if (!invitation) fail("E415", "invitation does not exist");
      if (
        invitation.invitationSigningPublicKey !== tx.invitationSigningPublicKey ||
        invitation.role !== tx.role ||
        invitation.expiresAt !== tx.expiresAt
      ) {
        fail("E415", "invitation does not match the invitation that was issued");
      }
      const signatureOk = verifyEnvelope(
        "chain/invitation",
        invitationPayload({
          purpose: "accept",
          workspaceId: tx.workspaceId,
          invitationId: tx.invitationId,
          invitationSigningPublicKey: tx.invitationSigningPublicKey,
          role: tx.role,
          expiresAt: tx.expiresAt,
        }),
        tx.acceptInvitationSignature,
        tx.invitationSigningPublicKey,
      );
      if (!signatureOk) fail("E415", "accept invitation signature is invalid");
      const author = authors[0] as string;
      if (author in state.members) fail("E415", "author is already a member");
      return;
    }

    if (!isValidAdminDecision(state, authors)) {
      fail("E414", "only current admins may change membership", true);
    }

    if (tx.type === "add-invitation") {
      if (tx.invitationId in state.invitations) fail("E415", "invitation already exists");
      if (tx.workspaceId !== state.id) fail("E415", "invitation is for another workspace");
      const signatureOk = verifyEnvelope(
        "chain/invitation",
        invitationPayload({
          purpose: "invitation",
          workspaceId: tx.workspaceId,
          invitationId: tx.invitationId,
          invitationSigningPublicKey: tx.invitationSigningPublicKey,
          role: tx.role,
          expiresAt: tx.expiresAt,
        }),
        tx.invitationDataSignature,
        tx.invitationSigningPublicKey,
      );
      if (!signatureOk) fail("E415", "invitation data signature is invalid");
      return;
    }

    if (tx.type === "add-member") {
      if (tx.memberMainDeviceSigningPublicKey in state.members) fail("E416", "member already exists");
      return;
    }

    if (tx.type === "update-member") {
      const member = state.members[tx.memberMainDeviceSigningPublicKey];
      if (!member) fail("E417", "cannot update a non-existing member");
      if (member.role === tx.role) fail("E418", "role change is a no-op");
      if (member.role === "ADMIN" && tx.role !== "ADMIN" && getAdminCount(state) <= 1) {
        fail("E412", "cannot demote the last admin");
      }
      return;
    }

    if (tx.type === "remove-member") {
      const member = state.members[tx.memberMainDeviceSigningPublicKey];
      if (!member) fail("E417", "cannot remove a non-existing member");
      if (Object.keys(state.members).length <= 1) fail("E411", "cannot remove the last member");
      if (member.role === "ADMIN" && getAdminCount(state) <= 1) {
        fail("E412", "cannot remove the last admin");
      }
      return;
    }

    for (const invitationId of tx.invitationIds) {
      if (!(invitationId in state.invitations)) fail("E415", "invitation does not exist");
    }
  },

  apply: (tx, state, authors) => {
    if (tx.type === "create") {
      const creator = authors[0] as string;
      return {
        id: tx.id,
        members: { [creator]: { role: "ADMIN", addedBy: [creator] } },
        invitations: {},
      };
    }

    if (state === undefined) fail("E401", "update event without a create event");
    const next: Omit<WorkspaceChainState, keyof ChainState> = {
      ...state,
      members: { ...state.members },
      invitations: { ...state.invitations },
    };

    switch (tx.type) {
      case "add-invitation":
        next.invitations[tx.invitationId] = {
          role: tx.role,
          expiresAt: tx.expiresAt,
          invitationSigningPublicKey: tx.invitationSigningPublicKey,
          invitationDataSignature: tx.invitationDataSignature,
          addedBy: authors,
        };
        break;
      case "accept-invitation": {
        const invitation = next.invitations[tx.invitationId];
        if (!invitation) fail("E415", "invitation does not exist");
        next.members[authors[0] as string] = { role: tx.role, addedBy: invitation.addedBy };
        delete next.invitations[tx.invitationId];
        break;
      }
      case "add-member":
        next.members[tx.memberMainDeviceSigningPublicKey] = { role: tx.role, addedBy: authors };
        break;
      case "update-member":
        next.members[tx.memberMainDeviceSigningPublicKey] = {
          role: tx.role,
          addedBy: next.members[tx.memberMainDeviceSigningPublicKey]?.addedBy ?? authors,
        };
        break;
      case "remove-member":
        delete next.members[tx.memberMainDeviceSigningPublicKey];
        break;
      case "remove-invitations":
        for (const invitationId of tx.invitationIds) delete next.invitations[invitationId];
        break;
      default: {
        const exhaustive: never = tx;
        return fail("E401", `unhandled transaction ${JSON.stringify(exhaustive)}`);
      }
    }

    return next;
  },
});

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

export function createWorkspaceChain(params: {
  signer: Signer;
  workspaceId: string;
}): ChainEvent<WorkspaceTransaction> {
  return workspaceChain.makeEvent(
    { type: "create", id: params.workspaceId, prevEventHash: null, version: WORKSPACE_CHAIN_VERSION },
    [params.signer],
  );
}

export type NewInvitation = {
  event: ChainEvent<WorkspaceTransaction>;
  /** Deliver out of band, encrypted to the invitee. Never store next to the event. */
  invitationSigningKeyPairSeed: string;
  invitationSigningPublicKey: string;
  invitationId: string;
};

export function addInvitation(params: {
  signers: Signer[];
  prevEventHash: string;
  workspaceId: string;
  role: Role;
  expiresAt: Date;
  invitationId: string;
}): NewInvitation {
  const seed = signSeed();
  const invitationKeys = signSeedKeypair(seed);
  const expiresAt = params.expiresAt.toISOString();

  const invitationDataSignature = signEnvelope(
    "chain/invitation",
    invitationPayload({
      purpose: "invitation",
      workspaceId: params.workspaceId,
      invitationId: params.invitationId,
      invitationSigningPublicKey: invitationKeys.publicKey,
      role: params.role,
      expiresAt,
    }),
    invitationKeys.privateKey,
  );

  const event = workspaceChain.makeEvent(
    {
      type: "add-invitation",
      workspaceId: params.workspaceId,
      invitationId: params.invitationId,
      role: params.role,
      expiresAt,
      invitationSigningPublicKey: invitationKeys.publicKey,
      invitationDataSignature,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    params.signers,
  );

  return {
    event,
    invitationSigningKeyPairSeed: toB64(seed),
    invitationSigningPublicKey: invitationKeys.publicKey,
    invitationId: params.invitationId,
  };
}

export function acceptInvitation(params: {
  signer: Signer;
  prevEventHash: string;
  invitationId: string;
  workspaceId: string;
  role: Role;
  expiresAt: string;
  invitationSigningPublicKey: string;
  invitationSigningKeyPairSeed: string;
  now?: Date;
}): ChainEvent<WorkspaceTransaction> {
  const keys = signSeedKeypair(fromB64(params.invitationSigningKeyPairSeed));
  if (keys.publicKey !== params.invitationSigningPublicKey) {
    fail("E415", "invitation seed does not match the invitation public key");
  }
  if ((params.now ?? new Date()) >= new Date(params.expiresAt)) {
    fail("E415", "invitation has expired");
  }

  const acceptInvitationSignature = signEnvelope(
    "chain/invitation",
    invitationPayload({
      purpose: "accept",
      workspaceId: params.workspaceId,
      invitationId: params.invitationId,
      invitationSigningPublicKey: params.invitationSigningPublicKey,
      role: params.role,
      expiresAt: params.expiresAt,
    }),
    keys.privateKey,
  );

  return workspaceChain.makeEvent(
    {
      type: "accept-invitation",
      workspaceId: params.workspaceId,
      invitationId: params.invitationId,
      role: params.role,
      expiresAt: params.expiresAt,
      invitationSigningPublicKey: params.invitationSigningPublicKey,
      acceptInvitationSignature,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    [params.signer],
  );
}

export function addMember(params: {
  signers: Signer[];
  prevEventHash: string;
  memberMainDeviceSigningPublicKey: string;
  role: Role;
}): ChainEvent<WorkspaceTransaction> {
  return workspaceChain.makeEvent(
    {
      type: "add-member",
      memberMainDeviceSigningPublicKey: params.memberMainDeviceSigningPublicKey,
      role: params.role,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function updateMember(params: {
  signers: Signer[];
  prevEventHash: string;
  memberMainDeviceSigningPublicKey: string;
  role: Role;
}): ChainEvent<WorkspaceTransaction> {
  return workspaceChain.makeEvent(
    {
      type: "update-member",
      memberMainDeviceSigningPublicKey: params.memberMainDeviceSigningPublicKey,
      role: params.role,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function removeMember(params: {
  signers: Signer[];
  prevEventHash: string;
  memberMainDeviceSigningPublicKey: string;
}): ChainEvent<WorkspaceTransaction> {
  return workspaceChain.makeEvent(
    {
      type: "remove-member",
      memberMainDeviceSigningPublicKey: params.memberMainDeviceSigningPublicKey,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function removeInvitations(params: {
  signers: Signer[];
  prevEventHash: string;
  invitationIds: string[];
}): ChainEvent<WorkspaceTransaction> {
  return workspaceChain.makeEvent(
    {
      type: "remove-invitations",
      invitationIds: params.invitationIds,
      prevEventHash: params.prevEventHash,
      version: WORKSPACE_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function resolveWorkspaceChainState(params: {
  events: unknown[];
  knownVersion?: number;
}): { currentState: WorkspaceChainState; statePerEvent: Record<string, WorkspaceChainState> } {
  return workspaceChain.resolveState({
    rawEvents: params.events,
    ...(params.knownVersion !== undefined ? { knownVersion: params.knownVersion } : {}),
  });
}
