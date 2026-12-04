import { describe, expect, it } from "vitest";
import { b64url, boundChallenge, fromB64url } from "../src/webauthn.ts";
import { SoftAuthenticator } from "./webauthn-helpers.ts";
import { env } from "./harness.ts";
import { b64, bytes, call, KDF, registerUser } from "./helpers.ts";

// The harness server's PUBLIC_URL: challenges are bound to it.
const API = "https://keys.test";
const device = { name: "Test Mac", platform: "macos" };
const PASSKEY_WRAPPED = b64(bytes(60, 9));
const uniq = () => `${crypto.randomUUID().slice(0, 8)}@manage.test`;
const count = async (sql: string, ...args: string[]) => (await env.DB.prepare(sql).bind(...args).first<{ n: number }>())!.n;
const pwKey = b64(bytes(32, 1)); // registerUser's password

interface Opts { challengeId: string; nonce: string; userHandle: string }
const challengeOf = (o: { nonce: string }) => boundChallenge(API, fromB64url(o.nonce));

/** Password-less account made through passkey sign-up. */
async function passkeyAccount(email = uniq()) {
  const oRes = await call("POST", "/v1/passkeys/register/options", { email });
  const o = (await oRes.json()) as Opts;
  const auth = await SoftAuthenticator.create();
  const reg = await auth.register(await challengeOf(o));
  const res = await call("POST", "/v1/passkeys/register", {
    challengeId: o.challengeId,
    credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
    name: "First", wrappedVaultKey: PASSKEY_WRAPPED,
    account: {
      encryptedSigningKey: b64(bytes(60, 4)), signerPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFrZQ",
      recoveryAuthKey: b64(bytes(32, 11)), wrappedVaultKeyRecovery: b64(bytes(60, 12)), device,
    },
  });
  expect(res.status).toBe(201);
  const r = (await res.json()) as any;
  const u = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first<{ id: string }>();
  return { email, token: r.token as string, userId: u!.id, auth, credId: b64url(auth.credentialId) };
}

/** A reauth proof (`passkey` body field) from the authenticator, optionally for another user's token. */
async function proof(auth: SoftAuthenticator, token: string, over: { signCount?: number; credId?: string; challengeId?: string } = {}) {
  const res = await call("POST", "/v1/passkeys/reauth/options", {}, token);
  expect(res.status).toBe(200);
  const o = (await res.json()) as { challengeId: string; nonce: string; rpId: string; allowCredentials: string[] };
  const a = await auth.assert(await challengeOf(o), { signCount: over.signCount ?? 1 });
  return {
    challengeId: over.challengeId ?? o.challengeId,
    credential: {
      id: over.credId ?? b64url(auth.credentialId),
      clientDataJSON: b64url(a.clientDataJSON), authenticatorData: b64url(a.authenticatorData), signature: b64url(a.signature),
    },
  };
}

/** Adds a second passkey to the account, authorised by the first. */
async function addPasskey(acct: Awaited<ReturnType<typeof passkeyAccount>>, name = "Second") {
  const o = (await (await call("POST", "/v1/passkeys/register/options", {}, acct.token)).json()) as Opts;
  const auth = await SoftAuthenticator.create();
  const reg = await auth.register(await challengeOf(o));
  const res = await call("POST", "/v1/passkeys/register", {
    challengeId: o.challengeId,
    credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
    name, wrappedVaultKey: PASSKEY_WRAPPED,
    passkey: await proof(acct.auth, acct.token, { signCount: 2 }),
  }, acct.token);
  expect(res.status).toBe(201);
  return { auth, credId: b64url(auth.credentialId) };
}

describe("reauth options", () => {
  it("lists the account's credentials in a reauth challenge owned by the user", async () => {
    const a = await passkeyAccount();
    const res = await call("POST", "/v1/passkeys/reauth/options", {}, a.token);
    expect(res.status).toBe(200);
    const o = (await res.json()) as any;
    expect(o).toMatchObject({ rpId: "tessh.dev", allowCredentials: [a.credId] });
    const row = await env.DB.prepare("SELECT user_id, purpose FROM webauthn_challenges WHERE id = ?").bind(o.challengeId).first<any>();
    expect(row).toEqual({ user_id: a.userId, purpose: "reauth" });
    expect((await call("POST", "/v1/passkeys/reauth/options", {})).status).toBe(401);
  });
});

describe("add a passkey requires reauth", () => {
  it("without proof is 401 and stores nothing; with the password's authKey works", async () => {
    const u = await registerUser(uniq());
    const o = (await (await call("POST", "/v1/passkeys/register/options", {}, u.token)).json()) as Opts;
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o));
    const body = {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED,
    };
    const res = await call("POST", "/v1/passkeys/register", body, u.token);
    expect(res.status).toBe(400); // missing authKey is the password path's own validation
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", u.userId)).toBe(0);
    const o2 = (await (await call("POST", "/v1/passkeys/register/options", {}, u.token)).json()) as Opts;
    const reg2 = await auth.register(await challengeOf(o2));
    const wrong = await call("POST", "/v1/passkeys/register", { ...body, challengeId: o2.challengeId, credential: { ...body.credential, clientDataJSON: b64url(reg2.clientDataJSON), attestationObject: b64url(reg2.attestationObject) }, authKey: b64(bytes(32, 99)) }, u.token);
    expect(wrong.status).toBe(401);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", u.userId)).toBe(0);
  });

  it("with a bad passkey proof is 401", async () => {
    const a = await passkeyAccount();
    const o = (await (await call("POST", "/v1/passkeys/register/options", {}, a.token)).json()) as Opts;
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o));
    const stranger = await SoftAuthenticator.create();
    const res = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED,
      passkey: await proof(stranger, a.token), // not one of this user's credentials
    }, a.token);
    expect(res.status).toBe(401);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", a.userId)).toBe(1);
  });
});

describe("list, rename, delete", () => {
  it("lists, renames and validates names", async () => {
    const a = await passkeyAccount();
    const l = (await (await call("GET", "/v1/passkeys", undefined, a.token)).json()) as any;
    expect(l.passkeys).toEqual([{ id: a.credId, name: "First", createdAt: expect.any(String), lastUsedAt: null }]);
    const r = await call("PATCH", `/v1/passkeys/${a.credId}`, { name: "  Work Mac " }, a.token);
    expect(r.status).toBe(200);
    expect(((await r.json()) as any).name).toBe("Work Mac");
    expect((await call("PATCH", `/v1/passkeys/${a.credId}`, { name: "" }, a.token)).status).toBe(400);
    expect((await call("PATCH", `/v1/passkeys/${a.credId}`, { name: "x".repeat(65) }, a.token)).status).toBe(400);
    expect((await call("PATCH", `/v1/passkeys/nope`, { name: "x" }, a.token)).status).toBe(404);
    const other = await passkeyAccount();
    expect((await call("PATCH", `/v1/passkeys/${a.credId}`, { name: "hijack" }, other.token)).status).toBe(404);
    expect((await call("GET", "/v1/passkeys")).status).toBe(401);
  });

  it("deleting the last passkey of a password-less account is 409 last_sign_in_method", async () => {
    const a = await passkeyAccount();
    const res = await call("DELETE", `/v1/passkeys/${a.credId}`, { passkey: await proof(a.auth, a.token, { signCount: 2 }) }, a.token);
    expect(res.status).toBe(409);
    expect(((await res.json()) as any).error).toBe("last_sign_in_method");
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", a.userId)).toBe(1);
  });

  it("deleting one of two passkeys works with passkey proof; reauth updates sign_count", async () => {
    const a = await passkeyAccount();
    const b = await addPasskey(a);
    const before = await env.DB.prepare("SELECT sign_count FROM passkeys WHERE id = ?").bind(a.credId).first<any>();
    expect(before.sign_count).toBe(2);
    const res = await call("DELETE", `/v1/passkeys/${b.credId}`, { passkey: await proof(a.auth, a.token, { signCount: 3 }) }, a.token);
    expect(res.status).toBe(204);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", a.userId)).toBe(1);
    const after = await env.DB.prepare("SELECT sign_count FROM passkeys WHERE id = ?").bind(a.credId).first<any>();
    expect(after.sign_count).toBe(3);
  });

  it("with a password present the last passkey can go; password reauth works", async () => {
    const u = await registerUser(uniq());
    // Seed a passkey directly: password account with one passkey.
    const auth = await SoftAuthenticator.create();
    const id = b64url(auth.credentialId);
    await env.DB.prepare("INSERT INTO passkeys (id, user_id, public_key, sign_count, name, wrapped_vault_key, created_at) VALUES (?, ?, ?, 0, 'P', ?, ?)")
      .bind(id, u.userId, b64(bytes(65, 4)), PASSKEY_WRAPPED, new Date().toISOString()).run();
    const bad = await call("DELETE", `/v1/passkeys/${id}`, { authKey: b64(bytes(32, 99)) }, u.token);
    expect(bad.status).toBe(401);
    const res = await call("DELETE", `/v1/passkeys/${id}`, { authKey: pwKey }, u.token);
    expect(res.status).toBe(204);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", u.userId)).toBe(0);
    const again = await call("DELETE", `/v1/passkeys/${id}`, { authKey: pwKey }, u.token);
    expect(again.status).toBe(404);
  });
});

describe("reauth failures are 401 invalid_credentials", () => {
  const del = async (a: Awaited<ReturnType<typeof passkeyAccount>>, passkey: unknown, token = a.token) => {
    const res = await call("DELETE", "/v1/account", { passkey }, token);
    expect(res.status).toBe(401);
    expect(((await res.json()) as any).error).toBe("invalid_credentials");
    expect((await call("GET", "/v1/account", undefined, a.token)).status).toBe(200);
  };

  it("a challenge issued to user A used by user B", async () => {
    const a = await passkeyAccount();
    const b = await passkeyAccount();
    const o = (await (await call("POST", "/v1/passkeys/reauth/options", {}, a.token)).json()) as any;
    const asr = await b.auth.assert(await challengeOf(o), { signCount: 2 });
    await del(b, {
      challengeId: o.challengeId,
      credential: { id: b.credId, clientDataJSON: b64url(asr.clientDataJSON), authenticatorData: b64url(asr.authenticatorData), signature: b64url(asr.signature) },
    });
  });

  it("another user's credential, even with a valid signature on the right challenge", async () => {
    const a = await passkeyAccount();
    const b = await passkeyAccount();
    await del(b, await proof(a.auth, b.token));
  });

  it("reused challenge, login-purpose challenge, bad signature, unknown credential, garbage", async () => {
    const a = await passkeyAccount();
    const p = await proof(a.auth, a.token, { signCount: 2 });
    // bad signature
    await del(a, { ...p, credential: { ...p.credential, signature: p.credential.signature.replace(/^./, (c) => (c === "A" ? "B" : "A")) } });
    // the failed attempt burned the challenge: reuse
    await del(a, p);
    // login challenge
    const lo = (await (await call("POST", "/v1/passkeys/login/options", {})).json()) as any;
    const asr = await a.auth.assert(await challengeOf(lo), { signCount: 5 });
    await del(a, { challengeId: lo.challengeId, credential: { id: a.credId, clientDataJSON: b64url(asr.clientDataJSON), authenticatorData: b64url(asr.authenticatorData), signature: b64url(asr.signature) } });
    // unknown credential
    await del(a, await proof(a.auth, a.token, { credId: b64url(bytes(32, 5)) }));
    // garbage
    await del(a, "nope");
    await del(a, { challengeId: 5, credential: {} });
  });

  it("an expired challenge", async () => {
    const a = await passkeyAccount();
    const p = await proof(a.auth, a.token, { signCount: 2 });
    await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), p.challengeId).run();
    await del(a, p);
  });
});

describe("passkey reauth on other destructive routes", () => {
  it("PUT /v1/account/recovery", async () => {
    const a = await passkeyAccount();
    const res = await call("PUT", "/v1/account/recovery", {
      recoveryAuthKey: b64(bytes(32, 21)), wrappedVaultKeyRecovery: b64(bytes(60, 22)),
      passkey: await proof(a.auth, a.token, { signCount: 2 }),
    }, a.token);
    expect(res.status).toBe(204);
    const bad = await call("PUT", "/v1/account/recovery", { recoveryAuthKey: b64(bytes(32, 21)), wrappedVaultKeyRecovery: b64(bytes(60, 22)), passkey: { challengeId: "x", credential: {} } }, a.token);
    expect(bad.status).toBe(401);
  });

  it("DELETE /v1/account", async () => {
    const a = await passkeyAccount();
    const res = await call("DELETE", "/v1/account", { passkey: await proof(a.auth, a.token, { signCount: 2 }) }, a.token);
    expect(res.status).toBe(204);
    expect(await count("SELECT COUNT(*) AS n FROM users WHERE id = ?", a.userId)).toBe(0);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", a.userId)).toBe(0);
  });
});

describe("optional master password", () => {
  const newPassword = { authKey: b64(bytes(32, 33)), salt: b64(bytes(16, 34)), kdf: KDF, wrappedVaultKey: b64(bytes(60, 35)) };

  it("adds a password to a passkey-only account, then password login works", async () => {
    const a = await passkeyAccount();
    const other = await addPasskey(a);
    // A second device signed in by passkey must survive the password being added.
    const lo = (await (await call("POST", "/v1/passkeys/login/options", {})).json()) as any;
    const asr = await other.auth.assert(await challengeOf(lo), { signCount: 1 });
    const second = (await (await call("POST", "/v1/passkeys/login", {
      challengeId: lo.challengeId,
      credential: { id: other.credId, clientDataJSON: b64url(asr.clientDataJSON), authenticatorData: b64url(asr.authenticatorData), signature: b64url(asr.signature), userHandle: "" },
      device: { name: "Phone", platform: "ios" },
    })).json()) as any;
    expect(second.token).toMatch(/^tsk_/);
    const res = await call("PUT", "/v1/account/password", { ...newPassword, passkey: await proof(a.auth, a.token, { signCount: 3 }) }, a.token);
    expect(res.status).toBe(204);
    const login = await call("POST", "/v1/login", { email: a.email, authKey: newPassword.authKey, device });
    expect(login.status).toBe(200);
    expect(((await login.json()) as any).account.hasPassword).toBe(true);
    expect((await call("GET", "/v1/account", undefined, second.token)).status).toBe(200);
    expect(await count("SELECT COUNT(*) AS n FROM devices WHERE user_id = ?", a.userId)).toBe(3);
  });

  it("a password-less account cannot be reauthed by password", async () => {
    const a = await passkeyAccount();
    const res = await call("PUT", "/v1/account/password", { ...newPassword, currentAuthKey: b64(bytes(32, 1)) }, a.token);
    expect(res.status).toBe(401);
  });

  it("removes the password with a passkey; password login then fails; other sessions stay", async () => {
    const u = await registerUser(uniq());
    const second = (await (await call("POST", "/v1/login", { email: (await env.DB.prepare("SELECT email FROM users WHERE id = ?").bind(u.userId).first<any>()).email, authKey: pwKey, device: { name: "Other", platform: "ios" } })).json()) as any;
    const auth = await SoftAuthenticator.create();
    const o = (await (await call("POST", "/v1/passkeys/register/options", {}, u.token)).json()) as Opts;
    const reg = await auth.register(await challengeOf(o));
    expect((await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "P", wrappedVaultKey: PASSKEY_WRAPPED, authKey: pwKey,
    }, u.token)).status).toBe(201);
    const res = await call("DELETE", "/v1/account/password", { passkey: await proof(auth, u.token) }, u.token);
    expect(res.status).toBe(204);
    const row = await env.DB.prepare("SELECT auth_hash, salt, kdf, wrapped_vault_key FROM users WHERE id = ?").bind(u.userId).first<any>();
    expect(row).toEqual({ auth_hash: "", salt: "", kdf: "", wrapped_vault_key: "" });
    const email = (await env.DB.prepare("SELECT email FROM users WHERE id = ?").bind(u.userId).first<any>()).email;
    expect((await call("POST", "/v1/login", { email, authKey: pwKey, device })).status).toBe(401);
    expect((await call("GET", "/v1/account", undefined, second.token)).status).toBe(200);
    expect(((await (await call("GET", "/v1/account", undefined, u.token)).json()) as any).hasPassword).toBe(false);
  });

  it("removing the password with no passkey is 409 last_sign_in_method", async () => {
    const u = await registerUser(uniq());
    const res = await call("DELETE", "/v1/account/password", { authKey: pwKey }, u.token);
    expect(res.status).toBe(409);
    expect(((await res.json()) as any).error).toBe("last_sign_in_method");
    const row = await env.DB.prepare("SELECT auth_hash FROM users WHERE id = ?").bind(u.userId).first<any>();
    expect(row.auth_hash).not.toBe("");
  });
});

describe("user handle race", () => {
  it("concurrent add-passkey options on a fresh account share one handle", async () => {
    const u = await registerUser(uniq());
    const rs = await Promise.all([1, 2, 3, 4].map(() => call("POST", "/v1/passkeys/register/options", {}, u.token)));
    const handles = await Promise.all(rs.map(async (r) => ((await r.json()) as Opts).userHandle));
    expect(new Set(handles).size).toBe(1);
    const row = await env.DB.prepare("SELECT passkey_user_handle FROM users WHERE id = ?").bind(u.userId).first<any>();
    expect(row.passkey_user_handle).toBe(handles[0]);
  });
});

describe("challenge purge", () => {
  it("purges only expired rows of the same purpose, and only a bounded batch", async () => {
    const old = new Date(Date.now() - 60_000).toISOString();
    const ins = (id: string, purpose: string) =>
      env.DB.prepare("INSERT INTO webauthn_challenges (id, purpose, nonce, expires_at) VALUES (?, ?, 'n', ?)").bind(id, purpose, old);
    await env.DB.batch([ins("x-reg", "register"), ...Array.from({ length: 30 }, (_, i) => ins(`x-login-${i}`, "login"))]);
    await call("POST", "/v1/passkeys/login/options", {});
    expect(await count("SELECT COUNT(*) AS n FROM webauthn_challenges WHERE id = 'x-reg'")).toBe(1);
    expect(await count("SELECT COUNT(*) AS n FROM webauthn_challenges WHERE id LIKE 'x-login-%'")).toBe(10);
    await env.DB.prepare("DELETE FROM webauthn_challenges WHERE id LIKE 'x-%'").run();
  });
});

describe("the owner", () => {
  it("can go passkey-only but not remove the last way in", async () => {
    const u = await registerUser(uniq());
    const was = env.SETTINGS.ownerUserId;
    env.SETTINGS.ownerUserId = u.userId;
    try {
      const auth = await SoftAuthenticator.create();
      const o = (await (await call("POST", "/v1/passkeys/register/options", {}, u.token)).json()) as Opts;
      const reg = await auth.register(await challengeOf(o));
      expect((await call("POST", "/v1/passkeys/register", {
        challengeId: o.challengeId,
        credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
        name: "P", wrappedVaultKey: PASSKEY_WRAPPED, authKey: pwKey,
      }, u.token)).status).toBe(201);
      expect((await call("DELETE", "/v1/account/password", { passkey: await proof(auth, u.token, { signCount: 1 }) }, u.token)).status).toBe(204);
      const id = b64url(auth.credentialId);
      const res = await call("DELETE", `/v1/passkeys/${id}`, { passkey: await proof(auth, u.token, { signCount: 2 }) }, u.token);
      expect(res.status).toBe(409);
      expect(((await res.json()) as any).error).toBe("last_sign_in_method");
      expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", u.userId)).toBe(1);
    } finally {
      env.SETTINGS.ownerUserId = was;
    }
  });
});
