import { beforeAll, describe, expect, it } from "vitest";

import {
  E2EEError,
  clientFinishLogin,
  clientFinishRegistration,
  clientStartLogin,
  clientStartRegistration,
  deriveSessionAuthorization,
  issueSession,
  serverGetPublicKey,
  verifySessionAuthorization,
  randomBytes,
  toB64,
} from "../src/index.js";
import { login, newControlPlane, register, type Account } from "./helpers.js";

let pinned = "";
let control: Awaited<ReturnType<typeof newControlPlane>>["control"];
let alice: Account;

beforeAll(async () => {
  const setup = await newControlPlane();
  control = setup.control;
  pinned = setup.pinnedServerKey;
  alice = await register({ control, pinnedServerKey: pinned }, "alice@example.com");
});

describe("registration and login", () => {
  it("returns a stable exportKey across logins and a fresh session key", async () => {
    const first = await login({ control, pinnedServerKey: pinned }, alice);
    const second = await login({ control, pinnedServerKey: pinned }, alice);

    expect(first.exportKey).toBe(alice.exportKey);
    expect(second.exportKey).toBe(alice.exportKey);
    expect(first.sessionKey).not.toBe(second.sessionKey);
    expect(first.sessionToken).not.toBe(second.sessionToken);
  });

  it("returns null for a wrong password instead of throwing", async () => {
    const start = await clientStartLogin({ password: "wrong password" });
    const started = await control.startLogin({
      username: alice.username,
      startLoginRequest: start.startLoginRequest,
    });
    const finished = await clientFinishLogin({
      password: "wrong password",
      clientLoginState: start.clientLoginState,
      loginResponse: started.loginResponse,
      pinnedServerKey: pinned,
    });
    expect(finished).toBeNull();
  });

  it("answers unknown users with an unusable dummy login id", async () => {
    const start = await clientStartLogin({ password: "whatever" });
    const started = await control.startLogin({
      username: "nobody@example.com",
      startLoginRequest: start.startLoginRequest,
    });
    expect(started.loginId.startsWith("dummy-")).toBe(true);

    await expect(
      control.finishLogin({ loginId: started.loginId, finishLoginRequest: "AAAA" }),
    ).rejects.toMatchObject({ code: "E602" });
  });

  it("refuses a server static key that is not the pinned one", async () => {
    const start = await clientStartRegistration({ password: "another password" });
    const { registrationResponse } = await control.startRegistration({
      username: "bob@example.com",
      registrationRequest: start.registrationRequest,
    });
    const realKey = await serverGetPublicKey(control.serverSetup);
    const wrongKey = "A".repeat(43);

    await expect(
      clientFinishRegistration({
        password: "another password",
        clientRegistrationState: start.clientRegistrationState,
        registrationResponse,
        pinnedServerKey: realKey === wrongKey ? realKey : wrongKey,
      }),
    ).rejects.toBeInstanceOf(E2EEError);
  });

  it("consumes a login attempt exactly once", async () => {
    const start = await clientStartLogin({ password: alice.password });
    const started = await control.startLogin({
      username: alice.username,
      startLoginRequest: start.startLoginRequest,
    });
    const finished = await clientFinishLogin({
      password: alice.password,
      clientLoginState: start.clientLoginState,
      loginResponse: started.loginResponse,
      pinnedServerKey: pinned,
    });
    if (!finished) throw new Error("expected a successful login");

    await control.finishLogin({ loginId: started.loginId, finishLoginRequest: finished.finishLoginRequest });
    await expect(
      control.finishLogin({ loginId: started.loginId, finishLoginRequest: finished.finishLoginRequest }),
    ).rejects.toMatchObject({ code: "E602" });
  });
});

describe("session credentials", () => {
  it("verifies a freshly derived authorization and rejects a stale one", () => {
    const sessionKey = toB64(randomBytes(32));
    const now = new Date("2026-01-01T12:00:00.000Z");
    const { authorization } = deriveSessionAuthorization({ sessionKey, now });

    expect(verifySessionAuthorization({ authorization, sessionKey, now }).sessionToken).toBeTruthy();

    const later = new Date(now.getTime() + 10 * 60 * 1000);
    expect(() => verifySessionAuthorization({ authorization, sessionKey, now: later })).toThrow(
      E2EEError,
    );
  });

  it("rejects a tampered datetime subkey", () => {
    const sessionKey = toB64(randomBytes(32));
    const { authorization } = deriveSessionAuthorization({ sessionKey });
    const parts = authorization.split("|");
    const tampered = [parts[0], parts[1], "AAAA"].join("|");
    expect(() => verifySessionAuthorization({ authorization: tampered, sessionKey })).toThrow(
      E2EEError,
    );
  });

  it("issues sessions with a server-side expiry", () => {
    const issued = issueSession({ sessionKey: toB64(randomBytes(32)), ttlMs: 1000 });
    expect(Date.parse(issued.expiresAt)).toBeGreaterThan(Date.now());
    expect(issued.sessionToken).toHaveLength(43);
  });
});
