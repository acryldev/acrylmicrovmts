import { describe, expect, it } from "vitest";

import {
  generateId,
  openInvitationSeed,
  sealInvitationSeed,
  toB64,
  randomBytes,
} from "../src/index.js";

const seed = toB64(randomBytes(32));
const inviteeKey = toB64(randomBytes(32));

describe("invitation delivery", () => {
  it("round-trips the seed for the intended invitee", () => {
    const workspaceId = generateId();
    const invitationId = generateId();
    const sealed = sealInvitationSeed({
      invitationSigningKeyPairSeed: seed,
      inviteeExportKey: inviteeKey,
      workspaceId,
      invitationId,
    });

    expect(
      openInvitationSeed({ sealed, inviteeExportKey: inviteeKey }),
    ).toBe(seed);
  });

  it("fails for a different invitee", () => {
    const sealed = sealInvitationSeed({
      invitationSigningKeyPairSeed: seed,
      inviteeExportKey: inviteeKey,
      workspaceId: generateId(),
      invitationId: generateId(),
    });

    expect(() =>
      openInvitationSeed({
        sealed,
        inviteeExportKey: toB64(randomBytes(32)),
      }),
    ).toThrow();
  });

  it("fails when the sealed invitation is moved to another workspace or id", () => {
    const sealed = sealInvitationSeed({
      invitationSigningKeyPairSeed: seed,
      inviteeExportKey: inviteeKey,
      workspaceId: generateId(),
      invitationId: generateId(),
    });

    expect(() =>
      openInvitationSeed({
        sealed: { ...sealed, workspaceId: generateId() },
        inviteeExportKey: inviteeKey,
      }),
    ).toThrow();

    expect(() =>
      openInvitationSeed({
        sealed: { ...sealed, invitationId: generateId() },
        inviteeExportKey: inviteeKey,
      }),
    ).toThrow();
  });
});
