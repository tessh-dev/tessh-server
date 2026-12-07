// Passkeys for the owner panel: made in the browser on the server's own address (RP ID = its hostname), they sign in
// to /admin only. Separate from the app passkeys: plain random challenges, no PRF, no vault key.
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createInvite } from "../src/invites.ts";
import { resetOwnerAttempts } from "../src/owner.ts";
import { PANEL_PASSKEY_MAX, panelRelyingParty } from "../src/panel-passkeys.ts";
import { resetPasskeyLimits } from "../src/passkeys.ts";
import { b64url, fromB64url } from "../src/webauthn.ts";
import { encodeBase64 } from "../src/auth.ts";
import { SELF, env } from "./harness.ts";
import { b64, bytes, call, registerBody, registerUser } from "./helpers.ts";
import { SoftAuthenticator } from "./webauthn-helpers.ts";

const BASE = "https://keys.test";
const RP = "keys.test";
const OWNER = "owner@pk.test";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
const pwKey = b64(bytes(32, 1)); // registerUser's password
let owner: { token: string; userId: string };
let other: { token: string; userId: string };

const j = async (r: Response) => (await r.json()) as any;
const cookieOf = (r: Response) => (r.headers.get("set-cookie") ?? "").split(";")[0];

function panel(method: string, path: string, body?: unknown, opts: { cookie?: string; headers?: Record<string, string>; base?: string } = {}) {
  const headers: Record<string, string> = { "x-tessh-client-ip": "10.0.0.9", "user-agent": UA, ...opts.headers };
  if (opts.cookie) headers.cookie = opts.cookie;
  if (method !== "GET") {
    headers["x-tessh-owner"] ??= "1";
    headers.origin ??= opts.base ?? BASE;
  }
  if (body !== undefined) headers["content-type"] = "application/json";
  return SELF.fetch(`${opts.base ?? BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
}

async function ownerCookie(): Promise<string> {
  const res = await panel("POST", "/admin/login", { email: OWNER, authKey: pwKey });
  expect(res.status).toBe(200);
  return cookieOf(res);
}

const audits = async (action: string) =>
  (await env.DB.prepare("SELECT actor, detail FROM admin_audit WHERE action = ? ORDER BY id").bind(action).all<{ actor: string; detail: string }>()).results;
const stored = () => env.DB.prepare("SELECT * FROM panel_passkeys ORDER BY created_at").all<any>().then((r) => r.results);

async function registerOptions(cookie: string, body: unknown = {}) {
  return panel("POST", "/admin/api/panel-passkeys/register/options", body, { cookie });
}

/** Registers `auth` for the owner through the panel, as the browser would. */
async function addPasskey(cookie: string, auth: SoftAuthenticator, origin = BASE): Promise<Response> {
  const o = await j(await registerOptions(cookie));
  const r = await auth.register(fromB64url(o.challenge), origin);
  return panel(
    "POST",
    "/admin/api/panel-passkeys/register",
    { challengeId: o.challengeId, credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(r.clientDataJSON), attestationObject: b64url(r.attestationObject) } },
    { cookie },
  );
}

async function loginOptions(): Promise<{ challengeId: string; challenge: string; rpId: string }> {
  const res = await panel("POST", "/admin/passkey/options");
  expect(res.status).toBe(200);
  return j(res);
}

async function signIn(auth: SoftAuthenticator, opts: { origin?: string; signCount?: number; userHandle?: string | null; challengeId?: string; challenge?: string } = {}) {
  const o = opts.challengeId ? { challengeId: opts.challengeId, challenge: opts.challenge! } : await loginOptions();
  const a = await auth.assert(fromB64url(o.challenge), { origin: opts.origin ?? BASE, signCount: opts.signCount ?? 0 });
  return panel("POST", "/admin/passkey", {
    challengeId: o.challengeId,
    credential: {
      id: b64url(auth.credentialId),
      clientDataJSON: b64url(a.clientDataJSON),
      authenticatorData: b64url(a.authenticatorData),
      signature: b64url(a.signature),
      userHandle: opts.userHandle,
    },
  });
}

/** A passkey stored straight in the table, for `userId` (default the owner). */
async function storeDirect(auth: SoftAuthenticator, userId = owner.userId, signCount = 0, rpId = RP) {
  await env.DB.prepare(
    "INSERT INTO panel_passkeys (id, user_id, rp_id, public_key, sign_count, name, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, 'Test', ?, NULL)",
  )
    .bind(b64url(auth.credentialId), userId, rpId, encodeBase64(auth.coseKey()), signCount, new Date().toISOString())
    .run();
}

beforeAll(async () => {
  owner = await registerUser(OWNER);
  other = await registerUser("someone@pk.test");
  env.SETTINGS.ownerUserId = owner.userId;
});
beforeEach(async () => {
  resetOwnerAttempts();
  resetPasskeyLimits();
  await env.DB.prepare("DELETE FROM panel_passkeys").run();
});
afterEach(() => {
  env.PUBLIC_URL = BASE;
});

describe("panel passkeys: where they work", () => {
  it("need https and a domain name; plain http only on localhost", () => {
    const rp = (publicURL: string) => panelRelyingParty(new Request("https://x.test/admin"), { ...env, PUBLIC_URL: publicURL });
    expect(rp("https://keys.example.com")).toEqual({ origin: "https://keys.example.com", rpId: "keys.example.com" });
    expect(rp("https://keys.example.com:8443")).toEqual({ origin: "https://keys.example.com:8443", rpId: "keys.example.com" });
    expect(rp("http://localhost:8080")).toEqual({ origin: "http://localhost:8080", rpId: "localhost" });
    expect(rp("http://keys.example.com")).toBeNull();
    expect(rp("https://192.168.1.10")).toBeNull();
    expect(rp("https://[::1]:8443")).toBeNull();
    expect(rp("http://127.0.0.1:8080")).toBeNull();
  });

  it("on an IP address the routes refuse and the pages offer nothing", async () => {
    const cookie = await ownerCookie();
    await storeDirect(await SoftAuthenticator.create(RP));
    env.PUBLIC_URL = "https://192.168.1.10";
    const opts = await panel("POST", "/admin/passkey/options");
    expect(opts.status).toBe(404);
    expect((await j(opts)).error).toBe("passkeys_unavailable");
    expect((await registerOptions(cookie)).status).toBe(404);
    const page = await (await panel("GET", "/admin/login")).text();
    expect(page).not.toContain("Sign in with a passkey");
    const settings = await (await panel("GET", "/admin/settings", undefined, { cookie })).text();
    expect(settings).not.toContain("Passkeys for this page");
    expect(await j(await panel("GET", "/admin/api/panel-passkeys", undefined, { cookie }))).toEqual({ available: false, passkeys: [] });
  });
});

describe("panel passkeys: adding one", () => {
  it("registers with a fresh owner session, names it after the browser and writes the audit row", async () => {
    const cookie = await ownerCookie();
    const o = await j(await registerOptions(cookie));
    expect(o.rpId).toBe(RP);
    expect(o.user.name).toBe(OWNER);
    expect(o.user.id).not.toContain(owner.userId);
    expect(o.excludeCredentials).toEqual([]);
    const auth = await SoftAuthenticator.create(RP);
    const res = await addPasskey(cookie, auth);
    expect(res.status).toBe(201);
    const r = await j(res);
    expect(r.passkey).toMatchObject({ id: b64url(auth.credentialId), name: "Safari on Mac", lastUsedAt: null });
    const rows = await stored();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ user_id: owner.userId, rp_id: RP, sign_count: 0, name: "Safari on Mac" });
    expect(Object.keys(rows[0])).not.toContain("wrapped_vault_key");
    expect(await audits("panel_passkey_add")).toContainEqual({ actor: OWNER, detail: JSON.stringify({ name: "Safari on Mac" }) });
    // The next one excludes it, and the list and Settings show it.
    expect((await j(await registerOptions(cookie))).excludeCredentials).toEqual([b64url(auth.credentialId)]);
    expect((await j(await panel("GET", "/admin/api/panel-passkeys", undefined, { cookie }))).passkeys).toHaveLength(1);
    const settings = await (await panel("GET", "/admin/settings", undefined, { cookie })).text();
    expect(settings).toContain("Passkeys for this page");
    expect(settings).toContain("Signs you in to this admin page in this browser. Your Tessh app keeps its own passkey.");
    expect(settings).toContain("Safari on Mac");
    // The same passkey twice is refused.
    expect((await addPasskey(cookie, auth)).status).toBe(409);
  });

  it("needs an owner session and a same-origin panel write", async () => {
    expect((await registerOptions("")).status).toBe(401);
    expect((await panel("POST", "/admin/api/panel-passkeys/register", {})).status).toBe(401);
    const cookie = await ownerCookie();
    expect((await panel("POST", "/admin/api/panel-passkeys/register/options", {}, { cookie, headers: { origin: "https://evil.test" } })).status).toBe(403);
    expect((await panel("POST", "/admin/api/panel-passkeys/register/options", {}, { cookie, headers: { "x-tessh-owner": "0" } })).status).toBe(403);
  });

  it("needs a sign-in from the last 10 minutes, or the master password again", async () => {
    const cookie = await ownerCookie();
    await env.DB.prepare("UPDATE owner_sessions SET created_at = ?").bind(new Date(Date.now() - 11 * 60_000).toISOString()).run();
    const stale = await registerOptions(cookie);
    expect(stale.status).toBe(403);
    expect((await j(stale)).error).toBe("reauth_required");
    const settings = await (await panel("GET", "/admin/settings", undefined, { cookie })).text();
    expect(settings).toContain("data-passkey-confirm");
    expect(settings).toContain('data-dialog="passkey-confirm"');
    expect((await registerOptions(cookie, { authKey: b64(bytes(32, 9)) })).status).toBe(401);
    expect((await registerOptions(cookie, { authKey: pwKey })).status).toBe(200);
  });

  it("refuses the wrong origin, the wrong RP ID and a used or expired challenge", async () => {
    const cookie = await ownerCookie();
    expect((await addPasskey(cookie, await SoftAuthenticator.create(RP), "https://evil.test")).status).toBe(400);
    expect((await addPasskey(cookie, await SoftAuthenticator.create("tessh.dev"))).status).toBe(400);
    expect((await addPasskey(cookie, await SoftAuthenticator.create("evil.test"))).status).toBe(400);

    const auth = await SoftAuthenticator.create(RP);
    const o = await j(await registerOptions(cookie));
    const r = await auth.register(fromB64url(o.challenge), BASE);
    const finish = () =>
      panel(
        "POST",
        "/admin/api/panel-passkeys/register",
        { challengeId: o.challengeId, credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(r.clientDataJSON), attestationObject: b64url(r.attestationObject) } },
        { cookie },
      );
    await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), o.challengeId).run();
    expect((await finish()).status).toBe(400);
    expect((await finish()).status).toBe(400); // and it is gone
    expect(await stored()).toHaveLength(0);
  });

  it(`stops at ${PANEL_PASSKEY_MAX}`, async () => {
    for (let i = 0; i < PANEL_PASSKEY_MAX; i++) await storeDirect(await SoftAuthenticator.create(RP));
    const cookie = await ownerCookie();
    const res = await registerOptions(cookie);
    expect(res.status).toBe(409);
    expect((await j(res)).error).toBe("passkey_limit");
  });

  it("removes one, with an audit row; it no longer signs in", async () => {
    const cookie = await ownerCookie();
    const auth = await SoftAuthenticator.create(RP);
    expect((await addPasskey(cookie, auth)).status).toBe(201);
    expect((await panel("DELETE", `/admin/api/panel-passkeys/${b64url(auth.credentialId)}`, undefined, { cookie })).status).toBe(200);
    expect(await stored()).toHaveLength(0);
    expect(await audits("panel_passkey_remove")).toContainEqual({ actor: OWNER, detail: JSON.stringify({ name: "Safari on Mac" }) });
    expect((await panel("DELETE", `/admin/api/panel-passkeys/${b64url(auth.credentialId)}`, undefined, { cookie })).status).toBe(404);
    expect((await signIn(auth)).status).toBe(401);
    expect((await panel("DELETE", `/admin/api/panel-passkeys/x`, undefined, {})).status).toBe(401);
  });
});

describe("panel passkeys: signing in", () => {
  it("the login page leads with the passkey once the owner has one", async () => {
    expect(await (await panel("GET", "/admin/login")).text()).not.toContain("Sign in with a passkey");
    await storeDirect(await SoftAuthenticator.create(RP));
    const page = await (await panel("GET", "/admin/login")).text();
    expect(page).toContain("Sign in with a passkey");
    expect(page.indexOf("Sign in with a passkey")).toBeLessThan(page.indexOf("Master password"));
    // A passkey made for another address doesn't count.
    await env.DB.prepare("UPDATE panel_passkeys SET rp_id = 'old.test'").run();
    expect(await (await panel("GET", "/admin/login")).text()).not.toContain("Sign in with a passkey");
  });

  it("signs in: a discoverable request that names nobody, the session cookie, the audit row, the count kept", async () => {
    const cookie = await ownerCookie();
    const auth = await SoftAuthenticator.create(RP);
    expect((await addPasskey(cookie, auth)).status).toBe(201);
    const o = await loginOptions();
    expect(Object.keys(o).sort()).toEqual(["challenge", "challengeId", "rpId"]);
    expect(o.rpId).toBe(RP);
    const handle = (await j(await registerOptions(cookie))).user.id;
    const res = await signIn(auth, { challengeId: o.challengeId, challenge: o.challenge, signCount: 3, userHandle: handle });
    expect(res.status).toBe(200);
    const fresh = cookieOf(res);
    expect(fresh).toMatch(/^tessh_owner=/);
    expect(res.headers.get("set-cookie")).toContain("HttpOnly");
    expect((await panel("GET", "/admin", undefined, { cookie: fresh })).status).toBe(200);
    expect(await audits("panel_passkey_login")).toContainEqual({ actor: OWNER, detail: JSON.stringify({ browser: "Safari on Mac" }) });
    const row = (await stored())[0];
    expect(row.sign_count).toBe(3);
    expect(row.last_used_at).not.toBeNull();
    // The challenge was single use.
    expect((await signIn(auth, { challengeId: o.challengeId, challenge: o.challenge, signCount: 4 })).status).toBe(400);
  });

  it("skips two-step: the passkey's user verification stands in for it", async () => {
    const auth = await SoftAuthenticator.create(RP);
    await storeDirect(auth);
    await env.DB.prepare("INSERT INTO totp (user_id, secret_enc, enabled, created_at, updated_at) VALUES (?, ?, 1, ?, ?)")
      .bind(owner.userId, new Uint8Array(32), new Date().toISOString(), new Date().toISOString())
      .run();
    // A password sign-in would now ask for the code.
    expect((await j(await panel("POST", "/admin/login", { email: OWNER, authKey: pwKey }))).error).toBe("code_required");
    expect((await signIn(auth)).status).toBe(200);
    await env.DB.prepare("DELETE FROM totp WHERE user_id = ?").bind(owner.userId).run();
  });

  it("refuses the wrong origin, the wrong RP ID, an expired challenge and an app passkey challenge", async () => {
    const before = (await audits("panel_passkey_login")).length;
    const auth = await SoftAuthenticator.create(RP);
    await storeDirect(auth);
    expect((await signIn(auth, { origin: "https://evil.test" })).status).toBe(401);
    expect((await signIn(auth, { origin: "https://tessh.dev" })).status).toBe(401);
    const wrongRp = await SoftAuthenticator.create("evil.test");
    wrongRp.credentialId = auth.credentialId;
    expect((await signIn(wrongRp)).status).toBe(401);

    const o = await loginOptions();
    await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), o.challengeId).run();
    expect((await signIn(auth, { challengeId: o.challengeId, challenge: o.challenge })).status).toBe(400);

    const app = await j(await call("POST", "/v1/passkeys/login/options", {}));
    expect((await signIn(auth, { challengeId: app.challengeId, challenge: app.nonce })).status).toBe(400);
    expect(await audits("panel_passkey_login")).toHaveLength(before);
  });

  it("refuses a passkey that isn't the current owner's, and a wrong user handle", async () => {
    const theirs = await SoftAuthenticator.create(RP);
    await storeDirect(theirs, other.userId);
    expect((await signIn(theirs)).status).toBe(401);

    const mine = await SoftAuthenticator.create(RP);
    await storeDirect(mine);
    expect((await signIn(mine, { userHandle: b64url(bytes(16, 5)) })).status).toBe(401);
    // A previous owner's passkey stops working when the owner changes.
    env.SETTINGS.ownerUserId = other.userId;
    try {
      expect((await signIn(mine)).status).toBe(401);
    } finally {
      env.SETTINGS.ownerUserId = owner.userId;
    }
    expect((await signIn(mine)).status).toBe(200);
  });

  it("refuses a sign count that goes back", async () => {
    const auth = await SoftAuthenticator.create(RP);
    await storeDirect(auth);
    expect((await signIn(auth, { signCount: 5 })).status).toBe(200);
    expect((await signIn(auth, { signCount: 5 })).status).toBe(401);
    expect((await signIn(auth, { signCount: 3 })).status).toBe(401);
    expect((await signIn(auth, { signCount: 6 })).status).toBe(200);
  });

  it("counts failures against the address like a wrong password", async () => {
    const auth = await SoftAuthenticator.create(RP);
    for (let i = 0; i < 5; i++) expect((await signIn(auth)).status).toBe(401);
    expect((await signIn(auth)).status).toBe(429);
  });

  it("refuses a cross-site request", async () => {
    expect((await panel("POST", "/admin/passkey/options", undefined, { headers: { origin: "https://evil.test" } })).status).toBe(403);
    expect((await panel("POST", "/admin/passkey", {}, { headers: { "x-tessh-owner": "0" } })).status).toBe(403);
    expect((await panel("GET", "/admin/passkey/options")).status).toBe(405);
  });
});

describe("panel passkeys: when the owner changes", () => {
  it("deleting an account deletes its panel passkeys", async () => {
    const third = await registerUser("third@pk.test");
    await storeDirect(await SoftAuthenticator.create(RP), third.userId);
    expect((await call("DELETE", "/v1/account", { authKey: pwKey }, third.token)).status).toBe(204);
    expect(await stored()).toHaveLength(0);
  });

  it("a new owner (owner code) deletes the previous owner's", async () => {
    await storeDirect(await SoftAuthenticator.create(RP));
    const invite = createInvite(env, { label: "New owner", days: null, kind: "owner", origin: BASE });
    const res = await call("POST", "/v1/register", registerBody("new-owner@pk.test", { invite: invite.code }));
    expect(res.status).toBe(201);
    expect(env.SETTINGS.ownerUserId).not.toBe(owner.userId);
    expect(await stored()).toHaveLength(0);
  });
});
