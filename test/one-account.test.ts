// Setting up a server with the setup link, and the owner's Tessh account as the admin login.
import { beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/index.ts";
import { handle } from "../src/index.ts";
import { createInvite, resetInviteAttempts } from "../src/invites.ts";
import { resetOwnerAttempts } from "../src/owner.ts";
import { issueSetupCode, resetSetupAttempts } from "../src/setup-code.ts";
import { loadSettings } from "../src/settings.ts";
import { base32Decode, stepAt, totpAt } from "../src/totp.ts";
import { freshDB, makeEnv } from "./harness.ts";
import { b64, bytes, createOwner, registerBody } from "./helpers.ts";

const BASE = "https://sync.example.com";
const KEY = b64(bytes(32, 1));
const WRONG_KEY = b64(bytes(32, 9));

/** A brand-new server: nothing in the database, no PUBLIC_URL, a live setup code. */
function fresh(over: Partial<Env> = {}): { env: Env; code: string } {
  const db = freshDB();
  const env = makeEnv({ DB: db, SETTINGS: loadSettings(db, {}), PUBLIC_URL: null, SIGNUPS: "invite", ...over });
  return { env, code: issueSetupCode(env) };
}

const send = (env: Env, path: string, init: RequestInit & { ip?: string } = {}) =>
  handle(
    new Request(`${BASE}${path}`, {
      ...init,
      headers: { "content-type": "application/json", "x-tessh-client-ip": init.ip ?? "1.1.1.1", ...(init.headers as Record<string, string>) },
    }),
    env,
  );
const register = (env: Env, email: string, invite?: string, ip?: string) =>
  send(env, "/v1/register", { method: "POST", body: JSON.stringify(registerBody(email, invite === undefined ? {} : { invite })), ip });
const errOf = async (r: Response) => ((await r.json()) as { error: string; message: string });
const panelPost = (env: Env, path: string, body: unknown, cookie = "") =>
  send(env, path, { method: "POST", body: JSON.stringify(body), headers: { "x-tessh-owner": "1", origin: BASE, cookie } });

beforeEach(() => {
  resetSetupAttempts();
  resetInviteAttempts();
  resetOwnerAttempts();
});

describe("setting up with the setup code", () => {
  it("the app's sign-up with the code (any case, dash or not) makes the owner and finishes setup", async () => {
    const { env, code } = fresh();
    const r = await register(env, "me@example.com", ` ${code.toLowerCase().replace("-", "")} `);
    expect(r.status, await r.clone().text()).toBe(201);
    const id = env.DB.prepare("SELECT id FROM users WHERE email = 'me@example.com'").execSync<{ id: string }>().results[0].id;
    expect(env.SETTINGS.ownerUserId).toBe(id);
    expect(env.SETTINGS.setupDone).toBe(true);
    expect(env.SETTINGS.signups).toBe("closed");
    expect(env.SETTINGS.defaultBytes).toBe(-1);
    expect(env.SETTINGS.publicURL).toBe(BASE);
    expect(env.SETTINGS.name).toBe("sync.example.com");
    expect(env.SETUP).toBeNull();
    // Once only.
    const again = await register(env, "two@example.com", code);
    expect(again.status).toBe(403);
    expect((await errOf(again)).error).toBe("signups_closed");
  });

  it("keeps a name, address or sign-up rule the environment fixes", async () => {
    const db = freshDB();
    const env = makeEnv({ DB: db, SETTINGS: loadSettings(db, { SERVER_NAME: "Lab", PUBLIC_URL: "https://lab.example.com", SIGNUPS: "invite" }), PUBLIC_URL: null });
    const code = issueSetupCode(env);
    expect((await register(env, "me@example.com", code)).status).toBe(201);
    expect([env.SETTINGS.name, env.SETTINGS.publicURL, env.SETTINGS.signups]).toEqual(["Lab", "https://lab.example.com", "invite"]);
  });

  it("before setup: no code or a wrong one says where the code is", async () => {
    const { env } = fresh();
    const none = await errOf(await register(env, "a@example.com"));
    expect(none).toEqual({ error: "invite_required", message: "This server isn't set up yet. Use the setup link or code from the server's log." });
    const wrong = await errOf(await register(env, "a@example.com", "AAAA-AAAA"));
    expect(wrong).toEqual({ error: "invite_invalid", message: "That code isn't right. It's in the server's log, next to the setup link." });
  });

  it("wrong codes lock out with rate_limited and Retry-After, which the apps already show", async () => {
    const { env, code } = fresh();
    for (let i = 0; i < 10; i++) await register(env, `x${i}@example.com`, `WRONG${i}`, "4.4.4.4");
    const r = await register(env, "me@example.com", code, "4.4.4.4");
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toMatch(/^\d+$/);
    expect((await errOf(r)).error).toBe("rate_limited");
  });

  it("an expired code says so", async () => {
    const { env, code } = fresh();
    env.SETUP!.expiresAt = Date.now() - 1;
    expect((await errOf(await register(env, "me@example.com", code))).message).toBe("This setup code has expired. Restart the server for a new one.");
  });

  it("a sign-up that fails after the code checks out leaves the code working", async () => {
    const { env, code } = fresh();
    env.DB.prepare("INSERT INTO users (id, email, auth_hash, salt, kdf, wrapped_vault_key, encrypted_signing_key, signer_public_key, created_at) VALUES ('u', 'taken@example.com', 'h', 's', '{}', 'w', 'e', 'k', 'now')").bind().execSync();
    expect((await register(env, "taken@example.com", code)).status).toBe(409);
    expect(env.SETUP).not.toBeNull();
    expect((await register(env, "me@example.com", code)).status).toBe(201);
  });

  it("two sign-ups racing with one code make one owner", async () => {
    const { env, code } = fresh();
    const [a, b] = await Promise.all([register(env, "a@example.com", code), register(env, "b@example.com", code)]);
    expect([a.status, b.status].sort()).toEqual([201, 403]);
  });

  it("the apps read a fresh server as waiting for its owner, with the setup code in the code field", async () => {
    const { env } = fresh();
    const info = (await (await send(env, "/v1/server")).json()) as Record<string, unknown>;
    expect(info).toMatchObject({ setUp: true, signups: "closed", ownerPending: true, setupCode: true });
  });
});

describe("the setup link's page", () => {
  it("checks the code from after # and gives Open in Tessh and a QR", async () => {
    const { env, code } = fresh();
    const page = await (await send(env, "/start", { headers: { accept: "text/html" } })).text();
    expect(page).toContain("Set up your server");
    expect(page).toContain("data-start");
    expect(page).not.toContain(code);
    const r = await panelPost(env, "/start/check", { code: code.replace("-", "").toLowerCase() });
    expect(r.status).toBe(200);
    const body = (await r.json()) as { code: string; link: string; qr: string };
    expect(body.code).toBe(code);
    // The apps (JoinLink) only take letters and digits: a dash makes them ignore the whole link.
    expect(body.link).toBe(`tessh://join?server=${encodeURIComponent(BASE)}&code=${code.replace("-", "")}`);
    expect(new URL(body.link).searchParams.get("code")).toMatch(/^[A-Za-z0-9]{4,32}$/);
    expect(body.qr.startsWith("<svg")).toBe(true);
  });

  it("a wrong code is refused, five times from one address then rate_limited", async () => {
    const { env } = fresh();
    for (let i = 0; i < 5; i++) expect((await panelPost(env, "/start/check", { code: "AAAA-AAAA" })).status).toBe(401);
    const r = await panelPost(env, "/start/check", { code: "AAAA-AAAA" });
    expect([r.status, (await errOf(r)).error]).toEqual([429, "rate_limited"]);
  });

  it("needs the page's header", async () => {
    const { env, code } = fresh();
    const r = await send(env, "/start/check", { method: "POST", body: JSON.stringify({ code }) });
    expect(r.status).toBe(403);
  });

  it("says when the link has expired, and once set up points at the admin page", async () => {
    const { env, code } = fresh();
    env.SETUP!.expiresAt = Date.now() - 1;
    expect(await (await send(env, "/start")).text()).toContain("This setup link has expired");
    env.SETUP!.expiresAt = Date.now() + 60_000;
    await register(env, "me@example.com", code);
    expect(await (await send(env, "/start")).text()).toContain("This server is set up");
  });
});

describe("forgiving invite codes", () => {
  it("match in any case, with or without the dash, or as a pasted link", async () => {
    const env = makeEnv({ SIGNUPS: "invite" });
    for (const shape of [(c: string) => c.toLowerCase(), (c: string) => c.replace("-", " "), (c: string) => `${BASE}/join/${c}`, (c: string) => `tessh://join?server=x&code=${c}`]) {
      const { code } = createInvite(env, { label: "x", days: 7, origin: BASE });
      const r = await register(env, `${crypto.randomUUID()}@example.com`, shape(code));
      expect(r.status, shape(code)).toBe(201);
    }
  });
});

describe("the admin page signs in with the owner's Tessh account", () => {
  async function owned(opts: { legacy?: boolean } = {}) {
    const { env, code } = fresh();
    if (opts.legacy) await createOwner(env, "old@example.com", "a long enough password");
    expect((await register(env, "me@example.com", code)).status).toBe(201);
    // Setting up clears an older admin login; put one back to stand for a server set up before.
    if (opts.legacy) await createOwner(env, "old@example.com", "a long enough password");
    return env;
  }
  const login = (env: Env, body: Record<string, unknown>, ip = "1.1.1.1") =>
    send(env, "/admin/login", { method: "POST", body: JSON.stringify(body), headers: { "x-tessh-owner": "1", origin: BASE }, ip });
  const cookieOf = (r: Response) => r.headers.getSetCookie().find((c) => c.startsWith("tessh_owner="))!.split(";")[0];

  it("the login page asks for the master password and works the key out in the browser", async () => {
    const env = await owned();
    const html = await (await send(env, "/admin/login", { headers: { accept: "text/html" } })).text();
    expect(html).toContain("data-derive");
    expect(html).toContain("Master password");
    expect(html).not.toContain("One login now");
  });

  it("right email and auth key sign in; a wrong key or someone else's email don't", async () => {
    const env = await owned();
    expect((await login(env, { email: "me@example.com", authKey: WRONG_KEY })).status).toBe(401);
    expect((await login(env, { email: "other@example.com", authKey: KEY })).status).toBe(401);
    expect((await login(env, { email: "me@example.com", password: "a long enough password" })).status).toBe(401);
    const ok = await login(env, { email: "Me@Example.com", authKey: KEY });
    expect(ok.status).toBe(200);
    const page = await send(env, "/admin/settings", { headers: { cookie: cookieOf(ok) } });
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("Your Tessh account");
    expect(html).not.toContain("Change password");
  });

  it("only the owner's account: a member's right key is refused", async () => {
    const env = await owned();
    saveMember(env);
    const { code } = createInvite(env, { label: "m", days: 7, origin: BASE });
    expect((await register(env, "member@example.com", code)).status).toBe(201);
    expect((await login(env, { email: "member@example.com", authKey: KEY })).status).toBe(401);
  });

  it("asks for the account's two-step code when it is on", async () => {
    const env = await owned();
    const token = await appToken(env);
    const start = (await (await send(env, "/v1/account/two-step/start", { method: "POST", body: JSON.stringify({ authKey: KEY }), headers: { authorization: `Bearer ${token}` } })).json()) as { secret_base32: string };
    const secret = base32Decode(start.secret_base32);
    const confirm = await send(env, "/v1/account/two-step/confirm", { method: "POST", body: JSON.stringify({ code: await totpAt(secret, stepAt(Date.now())) }), headers: { authorization: `Bearer ${token}` } });
    expect(confirm.status).toBe(200);
    await env.DB.prepare("UPDATE totp SET last_step = NULL").run();

    const need = await login(env, { email: "me@example.com", authKey: KEY });
    expect([need.status, (await errOf(need)).error]).toEqual([401, "code_required"]);
    const wrong = await login(env, { email: "me@example.com", authKey: KEY, code: "000000" });
    expect((await errOf(wrong)).error).toBe("invalid_code");
    const ok = await login(env, { email: "me@example.com", authKey: KEY, code: await totpAt(secret, stepAt(Date.now())) });
    expect(ok.status).toBe(200);
  });

  it("a server set up before: the page says one login now, and the old admin login retires on first sign-in", async () => {
    const env = await owned({ legacy: true });
    const html = await (await send(env, "/admin/login", { headers: { accept: "text/html" } })).text();
    expect(html).toContain("One login now");
    expect((await login(env, { email: "old@example.com", password: "a long enough password" })).status).toBe(401);
    expect((await login(env, { email: "me@example.com", authKey: KEY })).status).toBe(200);
    expect(env.DB.prepare("SELECT COUNT(*) AS n FROM owner").execSync<{ n: number }>().results[0].n).toBe(0);
  });

  it("a backup needs the auth key again; the old password and authenticator routes are gone", async () => {
    const env = await owned();
    const cookie = cookieOf(await login(env, { email: "me@example.com", authKey: KEY }));
    expect((await panelPost(env, "/admin/api/backup", { authKey: WRONG_KEY }, cookie)).status).toBe(401);
    const ok = await panelPost(env, "/admin/api/backup", { authKey: KEY }, cookie);
    expect(ok.status).toBe(200);
    expect(ok.headers.get("content-disposition")).toContain("tessh-backup-");
    for (const path of ["owner/password", "owner/totp/start", "owner/totp/confirm", "owner/totp/disable"]) {
      expect((await panelPost(env, `/admin/api/${path}`, {}, cookie)).status, path).toBe(404);
    }
    const maint = await (await send(env, "/admin/maintenance", { headers: { cookie } })).text();
    expect(maint).toContain('data-derive data-email="me@example.com"');
  });

  it("a new server's Overview shows the welcome card once; Looks good dismisses it", async () => {
    const env = await owned();
    expect(env.SETTINGS.welcomePending).toBe(true);
    const cookie = cookieOf(await login(env, { email: "me@example.com", authKey: KEY }));
    const html = await (await send(env, "/admin", { headers: { cookie } })).text();
    expect(html).toContain("Your server is ready");
    // The defaults setup picked, editable in place.
    expect(html).toContain('data-setting="name" value="sync.example.com"');
    expect(html).toMatch(/aria-checked="true" class="on" data-setting="signups" data-value="closed"/);
    expect(html).toContain('data-path="/admin/api/welcome"');
    expect((await panelPost(env, "/admin/api/welcome", {}, cookie)).status).toBe(200);
    expect(env.SETTINGS.welcomePending).toBe(false);
    expect(loadSettings(env.DB, {}).welcomePending).toBe(false);
    expect(await (await send(env, "/admin", { headers: { cookie } })).text()).not.toContain("Your server is ready");
  });

  it("a server set up before this version never shows the welcome card", async () => {
    const env = await owned();
    env.DB.prepare("DELETE FROM settings WHERE key = 'welcome_pending'").bind().execSync();
    env.SETTINGS = loadSettings(env.DB, {});
    const cookie = cookieOf(await login(env, { email: "me@example.com", authKey: KEY }));
    expect(await (await send(env, "/admin", { headers: { cookie } })).text()).not.toContain("Your server is ready");
  });

  async function appToken(env: Env): Promise<string> {
    const r = await send(env, "/v1/login", { method: "POST", body: JSON.stringify({ email: "me@example.com", authKey: KEY, device: { name: "Mac", platform: "macos" } }) });
    return ((await r.json()) as { token: string }).token;
  }
  function saveMember(env: Env) {
    env.DB.prepare("UPDATE settings SET value = 'invite' WHERE key = 'signups'").bind().execSync();
    env.SETTINGS.signups = env.SIGNUPS = "invite";
  }
});
