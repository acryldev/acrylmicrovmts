/**
 * In-memory control plane: everything the server side of the protocol needs, and
 * nothing it is allowed to read.
 *
 * It stores registration records, encrypted main devices, signed chain events,
 * proofs, sessions and — for the relay — ciphertext. It never stores a password,
 * an `exportKey`, a workspace key, a snapshot key or any plaintext.
 *
 * A production deployment replaces the Maps with Postgres and keeps the shape:
 * every write re-validates a signature or a proof before persisting.
 */

import {
  issueSession,
  serverCreateRegistrationResponse,
  serverFinishLogin,
  serverStartLogin,
  verifySessionAuthorization,
} from "../opaque.js";
import { fail } from "../errors.js";
import { resolveUserChainState, type UserChainState } from "../chains/user.js";
import { resolveWorkspaceChainState } from "../chains/workspace.js";
import {
  assertMemberDevicesProof,
  type MemberDevicesProof,
  type MemberDevicesProofData,
} from "../proof.js";
import type { ShareLinkRecord } from "../share.js";

export type UserRecord = {
  userId: string;
  username: string;
  registrationRecord: string;
  mainDeviceCiphertext: string;
  mainDeviceNonce: string;
  mainDeviceSigningPublicKey: string;
  userChainEvents: unknown[];
};

export type SessionRecord = {
  username: string;
  /** Known to the server by design. Used only to verify request credentials. */
  sessionKey: string;
  expiresAt: string;
  deviceSigningPublicKey?: string;
};

export type LoginAttempt = {
  username: string;
  /** Single use, short lived: it contains the pending session key. */
  serverLoginState: string;
  expiresAt: number;
};

export type ShareLinkEntry = ShareLinkRecord & {
  workspaceId: string;
  /** Snapshot key boxes minted for this link, by snapshot id. */
  snapshotKeyBoxes: Map<string, { ciphertext: string; nonce: string }>;
};

export class InMemoryControlPlane {
  readonly serverSetup: string;
  readonly users = new Map<string, UserRecord>();
  readonly loginAttempts = new Map<string, LoginAttempt>();
  readonly sessions = new Map<string, SessionRecord>();
  readonly workspaces = new Map<string, { events: unknown[] }>();
  readonly proofs = new Map<string, { data: MemberDevicesProofData; proof: MemberDevicesProof }[]>();
  /** Capability links by token, and by their server-side session credential. */
  readonly shareLinks = new Map<string, ShareLinkEntry>();
  readonly shareSessions = new Map<string, ShareLinkEntry>();

  constructor(params: { serverSetup: string }) {
    this.serverSetup = params.serverSetup;
  }

  // -- registration -------------------------------------------------------

  async startRegistration(params: {
    username: string;
    registrationRequest: string;
  }): Promise<{ registrationResponse: string }> {
    return serverCreateRegistrationResponse({
      serverSetup: this.serverSetup,
      userIdentifier: params.username,
      registrationRequest: params.registrationRequest,
    });
  }

  /**
   * Persisting the record is the one place a client can write unauthenticated
   * data, so the user chain is replayed here before it is stored. A client that
   * sends a broken create event gets nothing.
   */
  finishRegistration(params: {
    username: string;
    userId: string;
    registrationRecord: string;
    mainDevice: { ciphertext: string; nonce: string };
    userChainEvent: unknown;
  }): { userId: string } {
    if (this.users.has(params.username)) fail("E806", "user already exists");

    const { currentState } = resolveUserChainState({ events: [params.userChainEvent] });

    this.users.set(params.username, {
      userId: params.userId,
      username: params.username,
      registrationRecord: params.registrationRecord,
      mainDeviceCiphertext: params.mainDevice.ciphertext,
      mainDeviceNonce: params.mainDevice.nonce,
      mainDeviceSigningPublicKey: currentState.mainDeviceSigningPublicKey,
      userChainEvents: [params.userChainEvent],
    });

    return { userId: params.userId };
  }

  // -- login --------------------------------------------------------------

  /**
   * Unknown user -> dummy response. The shape and timing are the same, and the
   * returned `loginId` is a throwaway that `finishLogin` cannot resolve.
   */
  async startLogin(params: {
    username: string;
    startLoginRequest: string;
  }): Promise<{ loginId: string; loginResponse: string }> {
    const user = this.users.get(params.username);

    if (!user) {
      const dummy = await serverStartLogin({
        serverSetup: this.serverSetup,
        registrationRecord: null,
        startLoginRequest: params.startLoginRequest,
        userIdentifier: params.username,
      });
      return { loginId: `dummy-${crypto.randomUUID()}`, loginResponse: dummy.loginResponse };
    }

    try {
      const started = await serverStartLogin({
        serverSetup: this.serverSetup,
        registrationRecord: user.registrationRecord,
        startLoginRequest: params.startLoginRequest,
        userIdentifier: params.username,
      });
      const loginId = crypto.randomUUID();
      this.loginAttempts.set(loginId, {
        username: params.username,
        serverLoginState: started.serverLoginState,
        expiresAt: Date.now() + 10_000,
      });
      return { loginId, loginResponse: started.loginResponse };
    } catch {
      // A malformed request must not distinguish "user exists" from "user does not".
      const dummy = await serverStartLogin({
        serverSetup: this.serverSetup,
        registrationRecord: null,
        startLoginRequest: params.startLoginRequest,
        userIdentifier: params.username,
      });
      return { loginId: `dummy-${crypto.randomUUID()}`, loginResponse: dummy.loginResponse };
    }
  }

  async finishLogin(params: {
    loginId: string;
    finishLoginRequest: string;
    deviceSigningPublicKey?: string;
  }): Promise<{
    sessionToken: string;
    expiresAt: string;
    userChain: { userId: string; events: unknown[] };
    mainDevice: { ciphertext: string; nonce: string };
    proofs: { workspaceId: string; data: MemberDevicesProofData; proof: MemberDevicesProof }[];
  }> {
    const attempt = this.loginAttempts.get(params.loginId);
    if (!attempt) fail("E602", "login attempt not found or already used");
    this.loginAttempts.delete(params.loginId);
    if (attempt.expiresAt < Date.now()) fail("E602", "login attempt expired");

    const user = this.users.get(attempt.username);
    if (!user) fail("E602", "login attempt has no user");

    const { sessionKey } = await serverFinishLogin({
      serverLoginState: attempt.serverLoginState,
      finishLoginRequest: params.finishLoginRequest,
    });

    const issued = issueSession({ sessionKey });
    this.sessions.set(issued.sessionToken, {
      username: user.username,
      sessionKey,
      expiresAt: issued.expiresAt,
      ...(params.deviceSigningPublicKey
        ? { deviceSigningPublicKey: params.deviceSigningPublicKey }
        : {}),
    });

    const proofs = [...this.proofs.entries()].flatMap(([workspaceId, list]) => {
      const latest = list[list.length - 1];
      return latest ? [{ workspaceId, data: latest.data, proof: latest.proof }] : [];
    });

    return {
      sessionToken: issued.sessionToken,
      expiresAt: issued.expiresAt,
      userChain: { userId: user.userId, events: user.userChainEvents },
      mainDevice: { ciphertext: user.mainDeviceCiphertext, nonce: user.mainDeviceNonce },
      proofs,
    };
  }

  /** Verify a derived session credential. Returns `null` for any failure. */
  authenticate(params: { authorization: string; now?: Date }): { username: string } | null {
    const sessionToken = params.authorization.split("|")[0];
    if (!sessionToken) return null;
    const session = this.sessions.get(sessionToken);
    if (!session) return null;
    if (Date.parse(session.expiresAt) <= (params.now ?? new Date()).getTime()) return null;
    try {
      verifySessionAuthorization({
        authorization: params.authorization,
        sessionKey: session.sessionKey,
        ...(params.now ? { now: params.now } : {}),
      });
      return { username: session.username };
    } catch {
      return null;
    }
  }

  // -- user chain ---------------------------------------------------------

  appendUserChainEvent(params: { username: string; event: unknown }): UserChainState {
    const user = this.users.get(params.username);
    if (!user) fail("E806", "unknown user");
    // Replay the whole chain so an invalid event never becomes stored state.
    const { currentState } = resolveUserChainState({
      events: [...user.userChainEvents, params.event],
    });
    user.userChainEvents.push(params.event);
    return currentState;
  }

  userChain(username: string): { userId: string; events: unknown[] } {
    const user = this.users.get(username);
    if (!user) fail("E806", "unknown user");
    return { userId: user.userId, events: user.userChainEvents };
  }

  // -- workspace chain + proofs -------------------------------------------

  appendWorkspaceEvent(params: { workspaceId: string; event: unknown }): void {
    const record = this.workspaces.get(params.workspaceId) ?? { events: [] };
    this.workspaces.set(params.workspaceId, record);
    resolveWorkspaceChainState({ events: [...record.events, params.event] });
    record.events.push(params.event);
  }

  workspaceChain(workspaceId: string): unknown[] {
    return this.workspaces.get(workspaceId)?.events ?? [];
  }

  workspaceState(workspaceId: string) {
    return resolveWorkspaceChainState({ events: this.workspaceChain(workspaceId) }).currentState;
  }

  /**
   * Store a proof after re-validating it against the server's own view of the
   * chains. The server can refuse a proof; it cannot mint one.
   */
  putMemberDevicesProof(params: {
    workspaceId: string;
    data: MemberDevicesProofData;
    proof: MemberDevicesProof;
    authorPublicKey: string;
  }): void {
    const state = this.workspaceState(params.workspaceId);
    if (state.eventHash !== params.data.workspaceChainHash) {
      fail("E424", "proof does not pin the current workspace chain head");
    }

    const list = this.proofs.get(params.workspaceId) ?? [];
    const latest = list[list.length - 1];
    assertMemberDevicesProof({
      proof: params.proof,
      data: params.data,
      authorPublicKey: params.authorPublicKey,
      ...(latest ? { pastProof: latest.proof } : {}),
    });

    list.push({ data: params.data, proof: params.proof });
    this.proofs.set(params.workspaceId, list);
  }

  latestMemberDevicesProof(
    workspaceId: string,
  ): { data: MemberDevicesProofData; proof: MemberDevicesProof } | undefined {
    const list = this.proofs.get(workspaceId) ?? [];
    return list[list.length - 1];
  }

  // -- capability links ---------------------------------------------------

  addShareLink(entry: Omit<ShareLinkEntry, "snapshotKeyBoxes">): ShareLinkEntry {
    const record: ShareLinkEntry = { ...entry, snapshotKeyBoxes: new Map() };
    this.shareLinks.set(record.token, record);
    this.shareSessions.set(record.websocketSessionKey, record);
    return record;
  }

  shareLink(token: string): ShareLinkEntry | undefined {
    return this.shareLinks.get(token);
  }

  shareLinksForDocument(documentId: string): ShareLinkEntry[] {
    return [...this.shareLinks.values()].filter((entry) => entry.documentId === documentId);
  }

  /** Revocation: forget the link. The caller must also rotate the snapshot key. */
  revokeShareLink(token: string): ShareLinkEntry | undefined {
    const record = this.shareLinks.get(token);
    if (!record) return undefined;
    this.shareLinks.delete(token);
    this.shareSessions.delete(record.websocketSessionKey);
    return record;
  }

  /**
   * A capability link authenticates with its own server-side session, not with a
   * user session. Read is always allowed; writes follow the link's role.
   */
  authorizeShareSession(params: {
    authorization: string;
    documentId: string;
    action: "read" | "write-snapshot" | "write-update" | "send-ephemeral-message";
  }): boolean {
    const record = this.shareSessions.get(params.authorization);
    if (!record || record.documentId !== params.documentId) return false;
    if (params.action === "read" || params.action === "send-ephemeral-message") return true;
    return record.role === "EDITOR";
  }

  // -- relay authorization ------------------------------------------------

  /**
   * The relay asks this for every read and write. It is the only place membership
   * is consulted, and it answers from the signed chain, not from a mutable table.
   */
  authorizeDocumentAction(params: {
    workspaceId: string;
    action: "read" | "write-snapshot" | "write-update" | "send-ephemeral-message";
    username?: string;
  }): boolean {
    if (!params.username) return false;
    const user = this.users.get(params.username);
    if (!user) return false;
    if (this.workspaceChain(params.workspaceId).length === 0) return false;
    const state = this.workspaceState(params.workspaceId);
    const role = state.members[user.mainDeviceSigningPublicKey]?.role;
    if (!role) return false;
    if (params.action === "read" || params.action === "send-ephemeral-message") return true;
    return role === "ADMIN" || role === "EDITOR";
  }
}
