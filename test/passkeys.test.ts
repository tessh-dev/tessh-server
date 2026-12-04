import { beforeEach, describe, expect, it } from "vitest";
import { resetInviteAttempts } from "../src/accounts.ts";
import { handle } from "../src/index.ts";
import { createInvite } from "../src/invites.ts";
import { resetPasskeyLimits } from "../src/passkeys.ts";
import { issueSetupCode, resetSetupAttempts } from "../src/setup-code.ts";
import { b64url, boundChallenge, fromB64url } from "../src/webauthn.ts";
import { SoftAuthenticator } from "./webauthn-helpers.ts";
import { env, makeEnv } from "./harness.ts";
import { b64, bytes, call, registerBody, registerUser } from "./helpers.ts";

// The harness server's PUBLIC_URL: challenges are bound to it, whatever address the request used.
const API = "https://keys.test";
const device = { name: "Test Mac", platform: "macos" };
const accountBody = {
  encryptedSigningKey: b64(bytes(60, 4)),
  signerPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFrZQ",
  recoveryAuthKey: b64(bytes(32, 11)),
  wrappedVaultKeyRecovery: b64(bytes(60, 12)),
  device,
};
const PASSKEY_WRAPPED = b64(bytes(60, 9));
const count = async (sql: string, ...args: unknown[]) => (await env.DB.prepare(sql).bind(...(args as string[])).first<{ n: number }>())!.n;
const uniq = () => `${crypto.randomUUID().slice(0, 8)}@passkey.test`;

interface Opts { challengeId: string; nonce: string; rpId: string; userHandle: string; userName: string; excludeCredentials: string[] }

async function options(email: string, token?: string): Promise<Opts> {
  const res = await call("POST", "/v1/passkeys/register/options", token ? {} : { email }, token);
  expect(res.status).toBe(200);
  return (await res.json()) as Opts;
}
const challengeOf = (o: { nonce: string }, origin = API) => boundChallenge(origin, fromB64url(o.nonce));

async function signUp(email: string, over: { origin?: string; body?: Record<string, unknown> } = {}) {
  const o = await options(email);
  const auth = await SoftAuthenticator.create();
  const reg = await auth.register(await challengeOf(o));
  const res = await call("POST", "/v1/passkeys/register", {
    challengeId: o.challengeId,
    credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
    name: "My Mac",
    wrappedVaultKey: PASSKEY_WRAPPED,
    account: accountBody,
    ...over.body,
  });
  return { res, auth, o };
}

async function loginOptions() {
  const res = await call("POST", "/v1/passkeys/login/options", {});
  expect(res.status).toBe(200);
  return (await res.json()) as { challengeId: string; nonce: string; rpId: string };
}

async function signIn(auth: SoftAuthenticator, o: { challengeId: string; nonce: string }, over: { origin?: string; signCount?: number; userHandle?: string; credId?: string; challengeOrigin?: string } = {}) {
  const a = await auth.assert(await challengeOf(o, over.challengeOrigin), { origin: over.origin, signCount: over.signCount ?? 1 });
  return call("POST", "/v1/passkeys/login", {
    challengeId: o.challengeId,
    credential: {
      id: over.credId ?? b64url(auth.credentialId),
      clientDataJSON: b64url(a.clientDataJSON),
      authenticatorData: b64url(a.authenticatorData),
      signature: b64url(a.signature),
      userHandle: over.userHandle ?? "",
    },
    device,
  });
}

describe("passkey sign-up", () => {
  it("sign up with a passkey creates a password-less account", async () => {
    const email = uniq();
    const { res, o } = await signUp(email);
    expect(res.status).toBe(201);
    const r = (await res.json()) as any;
    expect(r.token).toMatch(/^tsk_/);
    expect(r.account.hasPassword).toBe(false);
    expect(r.account.passkeys).toBe(1);
    expect(r.account.email).toBe(email);
    expect(o.userName).toBe(email);
    expect(o.rpId).toBe("tessh.dev");
    expect(o.excludeCredentials).toEqual([]);
    const u = await env.DB.prepare("SELECT auth_hash, salt, kdf, wrapped_vault_key, passkey_user_handle FROM users WHERE email = ?").bind(email).first<any>();
    expect(u).toMatchObject({ auth_hash: "", salt: "", kdf: "", wrapped_vault_key: "" });
    expect(u.passkey_user_handle).toBe(o.userHandle);
    const a = await call("GET", "/v1/account", undefined, r.token);
    expect(a.status).toBe(200);
    // prelogin answers like an unknown email
    const known = (await (await call("POST", "/v1/prelogin", { email })).json()) as any;
    const unknown = (await (await call("POST", "/v1/prelogin", { email: uniq() })).json()) as any;
    expect(known.salt).not.toBe("");
    expect(known.salt).toHaveLength(unknown.salt.length);
    const again = (await (await call("POST", "/v1/prelogin", { email })).json()) as any;
    expect(again).toEqual(known);
  });

  it("taken email is 409 email_taken at options and stores no passkey at register", async () => {
    const email = uniq();
    await registerUser(email);
    const res = await call("POST", "/v1/passkeys/register/options", { email });
    expect(res.status).toBe(409);
    expect(((await res.json()) as any).error).toBe("email_taken");
    // The email is taken between options and register.
    const email2 = uniq();
    const o = await options(email2);
    await registerUser(email2);
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o));
    const r = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(r.status).toBe(409);
    expect(((await r.json()) as any).error).toBe("email_taken");
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE id = ?", b64url(auth.credentialId))).toBe(0);
    expect(await count("SELECT COUNT(*) AS n FROM users WHERE email = ?", email2)).toBe(1);
  });

  it("a login challenge used for register is 400 invalid_challenge and stores nothing", async () => {
    const lo = await loginOptions();
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(lo));
    const res = await call("POST", "/v1/passkeys/register", {
      challengeId: lo.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toBe("invalid_challenge");
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE id = ?", b64url(auth.credentialId))).toBe(0);
  });

  it("register challenge reuse is 400 invalid_challenge", async () => {
    const email = uniq();
    const { res, o, auth } = await signUp(email);
    expect(res.status).toBe(201);
    const reg = await auth.register(await challengeOf(o));
    const r2 = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(r2.status).toBe(400);
    expect(((await r2.json()) as any).error).toBe("invalid_challenge");
  });

  it("a bad attestation is 400 invalid_passkey and stores nothing", async () => {
    const email = uniq();
    const { res } = await signUp(email, { body: { credential: { id: "AAAA", clientDataJSON: "AAAA", attestationObject: "AAAA" } } });
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toBe("invalid_passkey");
    expect(await count("SELECT COUNT(*) AS n FROM users WHERE email = ?", email)).toBe(0);
  });

  it("wrappedVaultKey and account are required", async () => {
    expect((await signUp(uniq(), { body: { wrappedVaultKey: "" } })).res.status).toBe(400);
    expect((await signUp(uniq(), { body: { account: undefined } })).res.status).toBe(400);
  });

  it("a registration bound to another origin is 400 invalid_passkey", async () => {
    const email = uniq();
    const o = await options(email);
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o, "https://evil.test"));
    const res = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toBe("invalid_passkey");
  });
});

describe("add a passkey to a signed-in account", () => {
  it("adds a passkey for the bearer's own account and lists it in excludeCredentials next time", async () => {
    const u = await registerUser(uniq());
    const o = await options("", u.token);
    expect(o.excludeCredentials).toEqual([]);
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o));
    const res = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "Backup", wrappedVaultKey: PASSKEY_WRAPPED, authKey: b64(bytes(32, 1)),
    }, u.token);
    expect(res.status).toBe(201);
    const r = (await res.json()) as any;
    expect(r.passkey).toEqual({ id: b64url(auth.credentialId), name: "Backup", createdAt: expect.any(String), lastUsedAt: null });
    const h = await env.DB.prepare("SELECT passkey_user_handle FROM users WHERE id = ?").bind(u.userId).first<any>();
    expect(h.passkey_user_handle).toBe(o.userHandle);
    const o2 = await options("", u.token);
    expect(o2.excludeCredentials).toEqual([b64url(auth.credentialId)]);
    expect(o2.userHandle).toBe(o.userHandle);
    const acct = (await (await call("GET", "/v1/account", undefined, u.token)).json()) as any;
    expect(acct).toMatchObject({ hasPassword: true, passkeys: 1 });
  });

  it("another account's bearer cannot use the challenge", async () => {
    const a = await registerUser(uniq());
    const b = await registerUser(uniq());
    const o = await options("", a.token);
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await challengeOf(o));
    const res = await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED,
    }, b.token);
    expect(res.status).toBe(400);
    expect(await count("SELECT COUNT(*) AS n FROM passkeys WHERE user_id IN (?, ?)", a.userId, b.userId)).toBe(0);
  });

  it("a password account sees hasPassword true, passkeys 0", async () => {
    const u = await registerUser(uniq());
    const acct = (await (await call("GET", "/v1/account", undefined, u.token)).json()) as any;
    expect(acct).toMatchObject({ hasPassword: true, passkeys: 0 });
  });
});

describe("passkey sign-in", () => {
  it("sign in with the passkey returns the passkey-wrapped vault key", async () => {
    const email = uniq();
    const { res, auth, o } = await signUp(email);
    expect(res.status).toBe(201);
    const lo = await loginOptions();
    expect(lo.rpId).toBe("tessh.dev");
    const r = await signIn(auth, lo, { userHandle: o.userHandle });
    expect(r.status).toBe(200);
    const body = (await r.json()) as any;
    expect(body.token).toMatch(/^tsk_/);
    expect(body.wrappedVaultKey).toBe(PASSKEY_WRAPPED);
    expect(body.encryptedSigningKey).toBe(accountBody.encryptedSigningKey);
    expect(body.signerPublicKey).toBe(accountBody.signerPublicKey);
    expect(body.account).toMatchObject({ email, hasPassword: false, passkeys: 1 });
    const row = await env.DB.prepare("SELECT sign_count, last_used_at FROM passkeys WHERE id = ?").bind(b64url(auth.credentialId)).first<any>();
    expect(row.sign_count).toBe(1);
    expect(row.last_used_at).toEqual(expect.any(String));
    expect((await call("GET", "/v1/account", undefined, body.token)).status).toBe(200);
  });

  const invalid = async (r: Response) => {
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "invalid_credentials", message: "Invalid credentials" });
  };

  it("challenge reuse is 401", async () => {
    const { auth } = await signUp(uniq());
    const lo = await loginOptions();
    expect((await signIn(auth, lo)).status).toBe(200);
    await invalid(await signIn(auth, lo, { signCount: 2 }));
  });

  it("a register challenge used for login is 401", async () => {
    const { auth } = await signUp(uniq());
    const o = await options(uniq());
    await invalid(await signIn(auth, o));
  });

  it("an expired challenge is 401", async () => {
    const { auth } = await signUp(uniq());
    const lo = await loginOptions();
    await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), lo.challengeId).run();
    await invalid(await signIn(auth, lo));
  });

  it("an unknown credential is 401", async () => {
    const stranger = await SoftAuthenticator.create();
    await invalid(await signIn(stranger, await loginOptions()));
  });

  it("malformed base64url is 401", async () => {
    const lo = await loginOptions();
    const r = await call("POST", "/v1/passkeys/login", {
      challengeId: lo.challengeId,
      credential: { id: "!!!", clientDataJSON: "!!!", authenticatorData: "!!!", signature: "!!!", userHandle: "" },
      device,
    });
    await invalid(r);
  });

  it("a challenge bound to another origin is 401", async () => {
    const { auth } = await signUp(uniq());
    await invalid(await signIn(auth, await loginOptions(), { challengeOrigin: "https://evil.test" }));
  });

  it("an assertion from another origin is 401", async () => {
    const { auth } = await signUp(uniq());
    await invalid(await signIn(auth, await loginOptions(), { origin: "https://evil.test" }));
  });

  it("an assertion from the Android app's origin is 401 (Android passkeys stay off on self-host)", async () => {
    const { auth } = await signUp(uniq());
    const droid = "android:apk-key-hash:irLdAOTRfAmpthzq9PS_QXOphbguWInPVeQ23YoI-Gc";
    await invalid(await signIn(auth, await loginOptions(), { origin: droid }));
  });

  it("an assertion from an unlisted Android origin is 401", async () => {
    const { auth } = await signUp(uniq());
    await invalid(await signIn(auth, await loginOptions(), { origin: "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }));
  });

  it("a replayed sign count is 401", async () => {
    const { auth } = await signUp(uniq());
    expect((await signIn(auth, await loginOptions(), { signCount: 5 })).status).toBe(200);
    await invalid(await signIn(auth, await loginOptions(), { signCount: 5 }));
  });

  it("a mismatched userHandle is 401", async () => {
    const { auth } = await signUp(uniq());
    await invalid(await signIn(auth, await loginOptions(), { userHandle: b64url(bytes(16, 1)) }));
  });

  it("two-step on is skipped by passkey login", async () => {
    const email = uniq();
    const { auth, res } = await signUp(email);
    const { account } = (await res.json()) as any;
    const u = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first<{ id: string }>();
    const now = new Date().toISOString();
    await env.DB.prepare("INSERT INTO totp (user_id, secret_enc, enabled, created_at, updated_at) VALUES (?, ?, 1, ?, ?)")
      .bind(u!.id, new Uint8Array(40), now, now).run();
    expect(account.email).toBe(email);
    const r = await signIn(auth, await loginOptions());
    expect(r.status).toBe(200);
    const body = (await r.json()) as any;
    expect(body.token).toMatch(/^tsk_/);
    expect(body.two_step_required).toBeUndefined();
    expect(body.account.two_step.enabled).toBe(true);
  });

  it("a suspended account cannot sign in with a passkey", async () => {
    const email = uniq();
    const { auth } = await signUp(email);
    await env.DB.prepare("UPDATE users SET suspended_at = ? WHERE email = ?").bind(new Date().toISOString(), email).run();
    const r = await signIn(auth, await loginOptions());
    expect(r.status).toBe(403);
  });
});

describe("recovery on a passkey-only account", () => {
  it("recovery sets a password, keeps the passkeys, and both sign-ins work", async () => {
    const email = uniq();
    const { res, auth, o } = await signUp(email);
    expect(res.status).toBe(201);
    const start = await call("POST", "/v1/recover/start", { email, recoveryAuthKey: accountBody.recoveryAuthKey });
    expect(start.status).toBe(200);
    const { recoveryToken } = (await start.json()) as { recoveryToken: string };
    const salt = b64(bytes(16, 22));
    const finish = await call("POST", "/v1/recover/finish", {
      recoveryToken,
      authKey: b64(bytes(32, 21)),
      salt,
      kdf: { alg: "argon2id", opslimit: 3, memlimit: 67108864 },
      wrappedVaultKey: b64(bytes(60, 23)),
      recoveryAuthKey: b64(bytes(32, 24)),
      wrappedVaultKeyRecovery: b64(bytes(60, 25)),
      device,
    });
    expect(finish.status).toBe(200);
    expect(((await finish.json()) as any).account).toMatchObject({ email, hasPassword: true, passkeys: 1 });
    expect(await count("SELECT COUNT(*) AS n FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.email = ?", email)).toBe(1);

    // Passkey sign-in still works and returns the same passkey-wrapped vault key.
    const pk = await signIn(auth, await loginOptions(), { userHandle: o.userHandle, signCount: 2 });
    expect(pk.status).toBe(200);
    const pkBody = (await pk.json()) as any;
    expect(pkBody.wrappedVaultKey).toBe(PASSKEY_WRAPPED);
    expect(pkBody.account).toMatchObject({ hasPassword: true, passkeys: 1 });

    // And so does the new password.
    const pre = (await (await call("POST", "/v1/prelogin", { email })).json()) as any;
    expect(pre.salt).toBe(salt);
    const pw = await call("POST", "/v1/login", { email, authKey: b64(bytes(32, 21)), device });
    expect(pw.status).toBe(200);
    expect(((await pw.json()) as any).wrappedVaultKey).toBe(b64(bytes(60, 23)));
  });
});

describe("bound to this server's address", () => {
  const origin = "https://tessh.example.com";
  const lan = "http://127.0.0.1:8080";
  const proxied = () => makeEnv({ PUBLIC_URL: origin });
  const post = (e: ReturnType<typeof makeEnv>, path: string, body: unknown) =>
    handle(new Request(`${lan}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), e);

  async function login(e: ReturnType<typeof makeEnv>, auth: SoftAuthenticator, boundTo: string, email = uniq()) {
    const o = (await (await post(e, "/v1/passkeys/register/options", { email })).json()) as Opts;
    const reg = await auth.register(await boundChallenge(origin, fromB64url(o.nonce)));
    const r = await post(e, "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(r.status).toBe(201);
    const lo = (await (await post(e, "/v1/passkeys/login/options", {})).json()) as { challengeId: string; nonce: string };
    const a = await auth.assert(await boundChallenge(boundTo, fromB64url(lo.nonce)), { signCount: 1 });
    return post(e, "/v1/passkeys/login", {
      challengeId: lo.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(a.clientDataJSON), authenticatorData: b64url(a.authenticatorData), signature: b64url(a.signature), userHandle: "" },
      device,
    });
  }

  it("binds the challenge to PUBLIC_URL", async () => {
    expect((await login(proxied(), await SoftAuthenticator.create(), origin)).status).toBe(200);
  });

  it("a sign-in bound to the address the request used (not PUBLIC_URL) is 401 invalid_credentials", async () => {
    // Registration is bound to PUBLIC_URL in login(); the wrong binding here is the sign-in's.
    const r = await login(proxied(), await SoftAuthenticator.create(), lan);
    expect(r.status).toBe(401);
    expect(((await r.json()) as any).error).toBe("invalid_credentials");
  });

  it("a registration bound to the request address instead of PUBLIC_URL is 400 invalid_passkey", async () => {
    const e = proxied();
    const o = (await (await post(e, "/v1/passkeys/register/options", { email: uniq() })).json()) as Opts;
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await boundChallenge(lan, fromB64url(o.nonce)));
    const r = await post(e, "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody,
    });
    expect(r.status).toBe(400);
    expect(((await r.json()) as any).error).toBe("invalid_passkey");
  });

  it("refuses a challenge bound to another server", async () => {
    const e = proxied();
    const auth = await SoftAuthenticator.create();
    // login() registers the credential, then signs in with a challenge bound to the other server.
    const r = await login(e, auth, "https://other.example.com");
    expect(r.status).toBe(401);
    expect(((await r.json()) as any).error).toBe("invalid_credentials");
    // The same credential does sign in when bound to this server, so the binding was the only difference.
    const lo = (await (await post(e, "/v1/passkeys/login/options", {})).json()) as { challengeId: string; nonce: string };
    const a = await auth.assert(await boundChallenge(origin, fromB64url(lo.nonce)), { signCount: 1 });
    const ok = await post(e, "/v1/passkeys/login", {
      challengeId: lo.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(a.clientDataJSON), authenticatorData: b64url(a.authenticatorData), signature: b64url(a.signature), userHandle: "" },
      device,
    });
    expect(ok.status).toBe(200);
  });

});

describe("passkey sign-up honours signups", () => {
  beforeEach(() => { resetInviteAttempts(); resetSetupAttempts(); resetPasskeyLimits(); });
  const ORIGIN = "https://keys.test";
  const post = (e: ReturnType<typeof makeEnv>, path: string, body: unknown, ip = "1.1.1.1") =>
    handle(new Request(`${ORIGIN}${path}`, { method: "POST", headers: { "content-type": "application/json", "x-tessh-client-ip": ip }, body: JSON.stringify(body) }), e);
  const errorOf = async (r: Response) => ((await r.json()) as any).error;

  async function passkeyUp(e: ReturnType<typeof makeEnv>, email: string, invite?: string) {
    const extra = invite === undefined ? {} : { invite };
    const oRes = await post(e, "/v1/passkeys/register/options", { email, ...extra });
    if (oRes.status !== 200) return { options: oRes, res: oRes };
    const o = (await oRes.json()) as Opts;
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await boundChallenge(ORIGIN, fromB64url(o.nonce)));
    const res = await post(e, "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody, ...extra,
    });
    return { options: oRes, res };
  }
  const sameAsRegister = async (e: ReturnType<typeof makeEnv>, invite?: string) => {
    const r = await post(e, "/v1/register", registerBody(uniq(), invite === undefined ? {} : { invite }));
    return { status: r.status, error: r.status === 201 ? undefined : await errorOf(r) };
  };

  it("invite: no code is refused like /v1/register; a valid code works once and is used up", async () => {
    const e = makeEnv({ SIGNUPS: "invite" });
    const want = await sameAsRegister(e);
    expect(want).toEqual({ status: 403, error: "invite_required" });
    const none = await passkeyUp(e, uniq());
    expect([none.options.status, await errorOf(none.options)]).toEqual([want.status, want.error]);

    const { code } = createInvite(e, { label: "A", days: 7, origin: ORIGIN });
    const ok = await passkeyUp(e, uniq(), code);
    expect(ok.options.status).toBe(200);
    expect(ok.res.status).toBe(201);
    const used = e.DB.prepare("SELECT used_at, used_by FROM invites WHERE code = ?").bind(code.replace("-", "")).execSync<any>().results[0];
    expect(used.used_at).toEqual(expect.any(String));
    expect(used.used_by).toEqual(expect.any(String));
    const again = await passkeyUp(e, uniq(), code);
    expect([again.options.status, await errorOf(again.options)]).toEqual([403, "invite_invalid"]);
  });

  it("an invite spent between options and register creates no account", async () => {
    const e = makeEnv({ SIGNUPS: "invite" });
    const { code } = createInvite(e, { label: "A", days: 7, origin: ORIGIN });
    const email = uniq();
    const oRes = await post(e, "/v1/passkeys/register/options", { email, invite: code });
    const o = (await oRes.json()) as Opts;
    expect((await post(e, "/v1/register", registerBody(uniq(), { invite: code }))).status).toBe(201);
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await boundChallenge(ORIGIN, fromB64url(o.nonce)));
    const res = await post(e, "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody, invite: code,
    });
    expect([res.status, await errorOf(res)]).toEqual([403, "invite_invalid"]);
    expect(e.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE email = ?").bind(email).execSync<any>().results[0].n).toBe(0);
  });

  it("closed: refused like /v1/register", async () => {
    const e = makeEnv({ SIGNUPS: "closed" });
    const want = await sameAsRegister(e);
    expect(want).toEqual({ status: 403, error: "signups_closed" });
    const r = await passkeyUp(e, uniq());
    expect([r.options.status, await errorOf(r.options)]).toEqual([403, "signups_closed"]);
  });

  it("first owner via the setup code becomes the owner and the server is set up", async () => {
    const e = makeEnv({ SETTINGS: { ...makeEnv().SETTINGS, setupDone: false } });
    const code = issueSetupCode(e);
    // Wrong or missing code: same refusals as /v1/register.
    const none = await passkeyUp(e, uniq());
    expect([none.options.status, await errorOf(none.options)]).toEqual([403, "invite_required"]);
    const wrong = await passkeyUp(e, uniq(), "AAAA-AAAA");
    expect([wrong.options.status, await errorOf(wrong.options)]).toEqual([403, "invite_invalid"]);
    const email = uniq();
    const ok = await passkeyUp(e, email, code);
    expect(ok.options.status).toBe(200);
    expect(ok.res.status).toBe(201);
    const id = e.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).execSync<any>().results[0].id;
    expect(e.SETTINGS.ownerUserId).toBe(id);
    expect(e.SETTINGS.setupDone).toBe(true);
    expect(e.DB.prepare("SELECT value FROM settings WHERE key = 'owner_user_id'").execSync<any>().results[0].value).toBe(id);
    expect(e.SETUP).toBeNull();
  });

  it("a failed passkey sign-up puts the setup code back", async () => {
    const e = makeEnv({ SETTINGS: { ...makeEnv().SETTINGS, setupDone: false } });
    const code = issueSetupCode(e);
    const email = uniq();
    const o = (await (await post(e, "/v1/passkeys/register/options", { email, invite: code })).json()) as Opts;
    expect(e.SETUP).not.toBeNull();
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await boundChallenge("https://evil.test", fromB64url(o.nonce)));
    const res = await post(e, "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "x", wrappedVaultKey: PASSKEY_WRAPPED, account: accountBody, invite: code,
    });
    expect(res.status).toBe(400);
    expect(e.SETUP).not.toBeNull();
  });

  it("rate limits the unauthenticated options routes per address", async () => {
    const e = makeEnv();
    for (let i = 0; i < 20; i++) expect((await post(e, "/v1/passkeys/login/options", {}, "9.9.9.9")).status).toBe(200);
    expect((await post(e, "/v1/passkeys/login/options", {}, "9.9.9.9")).status).toBe(429);
    expect((await post(e, "/v1/passkeys/login/options", {}, "8.8.8.8")).status).toBe(200);
  });
});
