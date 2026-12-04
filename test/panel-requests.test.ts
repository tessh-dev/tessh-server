// The owner panel's "Use the Tessh app": the panel makes a request with a code and four check words, the owner's app
// looks the code up (the usual approval lookup), approves with a fresh password or passkey check, and the panel's poll
// then signs the browser in or hands it a one-use backup grant.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { resetOwnerAttempts } from "../src/owner.ts";
import { LOGIN_PENDING_MAX, PER_ADDRESS } from "../src/panel-requests.ts";
import { resetPasskeyLimits } from "../src/passkeys.ts";
import { WORDS } from "../src/words.ts";
import { SELF, env } from "./harness.ts";
import { b64, bytes, registerUser } from "./helpers.ts";

const BASE = "https://keys.test";
const OWNER = "owner@panel.test";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
const pwKey = b64(bytes(32, 1)); // registerUser's password
let owner: { token: string; userId: string };
let other: { token: string; userId: string };

const j = async (r: Response) => (await r.json()) as any;
const cookieOf = (r: Response) => (r.headers.get("set-cookie") ?? "").split(";")[0];
let ipN = 0;
const freshIp = () => `10.9.${Math.floor(++ipN / 250)}.${ipN % 250}`;

function panel(method: string, path: string, body?: unknown, opts: { cookie?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { "x-tessh-client-ip": "10.0.0.9", "user-agent": UA, ...opts.headers };
  if (opts.cookie) headers.cookie = opts.cookie;
  if (method !== "GET") {
    headers["x-tessh-owner"] ??= "1";
    headers.origin ??= BASE;
  }
  if (body !== undefined) headers["content-type"] = "application/json";
  return SELF.fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
}

function app(method: string, path: string, body?: unknown, token?: string) {
  const headers: Record<string, string> = { "x-tessh-client-ip": freshIp() };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  return SELF.fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}

interface Made { id: string; code: string; checkWords: string[]; pollToken: string; expiresAt: string }
async function make(purpose: "login" | "backup" = "login", cookie?: string, ip?: string): Promise<Made> {
  const res = await panel("POST", "/admin/app-request", { purpose }, { cookie, headers: ip ? { "x-tessh-client-ip": ip } : {} });
  expect(res.status).toBe(200);
  return j(res);
}
const poll = (m: Made, cookie?: string) => panel("POST", "/admin/app-request/poll", { id: m.id, pollToken: m.pollToken }, { cookie });
const lookup = (token: string | undefined, code: string) => app("POST", "/v1/approvals/lookup", { code }, token);
const approve = (token: string, id: string, extra: Record<string, unknown> = { authKey: pwKey }) =>
  app("POST", "/v1/panel-requests/approve", { requestId: id, ...extra }, token);
const deny = (token: string, id: string) => app("POST", "/v1/panel-requests/deny", { requestId: id }, token);
const audits = async (action: string) =>
  (await env.DB.prepare("SELECT actor, detail FROM admin_audit WHERE action = ? ORDER BY id").bind(action).all<{ actor: string; detail: string }>()).results;

/** An owner panel session, signed in with the account's password (auth key). */
async function ownerCookie(): Promise<string> {
  const res = await panel("POST", "/admin/login", { email: OWNER, authKey: pwKey });
  expect(res.status).toBe(200);
  return cookieOf(res);
}

beforeAll(async () => {
  owner = await registerUser(OWNER);
  other = await registerUser("someone@panel.test");
  env.SETTINGS.ownerUserId = owner.userId;
});
beforeEach(async () => {
  resetOwnerAttempts();
  resetPasskeyLimits();
  await env.DB.prepare("DELETE FROM approval_lookup_failures").run();
});
afterEach(() => vi.useRealTimers());

describe("check words", () => {
  it("are the 2048-word English list", () => {
    expect(WORDS).toHaveLength(2048);
    expect(new Set(WORDS).size).toBe(2048);
    expect([WORDS[0], WORDS[1], WORDS[1000], WORDS[2047]]).toEqual(["abandon", "ability", "laptop", "zoo"]);
    expect([...WORDS].sort()).toEqual(WORDS);
  });
});

describe("panel app request", () => {
  it("makes a request: an id, a code, four words and a poll token; only hashes are kept", async () => {
    const before = Date.now();
    const m = await make();
    expect(Object.keys(m).sort()).toEqual(["checkWords", "code", "expiresAt", "id", "pollToken"]);
    expect(m.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    expect(m.checkWords).toHaveLength(4);
    for (const w of m.checkWords) expect(WORDS).toContain(w);
    const ttl = Date.parse(m.expiresAt) - before;
    expect(ttl).toBeGreaterThan(4.9 * 60_000);
    expect(ttl).toBeLessThanOrEqual(5 * 60_000 + 1000);
    const row = await env.DB.prepare("SELECT * FROM panel_requests WHERE id = ?").bind(m.id).first<any>();
    expect(row).toMatchObject({ purpose: "login", status: "pending", check_words: m.checkWords.join(" "), user_agent: UA });
    expect(JSON.stringify(row)).not.toContain(m.pollToken);
    expect(JSON.stringify(row)).not.toContain(m.code.replace("-", ""));
  });

  it("refuses a bad purpose, a cross-site write, and a backup request without a panel session", async () => {
    expect((await panel("POST", "/admin/app-request", { purpose: "other" })).status).toBe(400);
    expect((await panel("POST", "/admin/app-request", { purpose: "login" }, { headers: { "x-tessh-owner": "0" } })).status).toBe(403);
    expect((await panel("POST", "/admin/app-request", { purpose: "login" }, { headers: { origin: "https://evil.test" } })).status).toBe(403);
    expect((await panel("POST", "/admin/app-request", { purpose: "backup" })).status).toBe(401);
  });

  it("the owner's app looks the code up and sees the panel request with the same words", async () => {
    const m = await make();
    const res = await lookup(owner.token, m.code.toLowerCase().replace("-", ""));
    expect(res.status).toBe(200);
    const r = await j(res);
    expect(r).toEqual({
      kind: "panel",
      purpose: "login",
      requestId: m.id,
      deviceName: "Safari on Mac",
      devicePlatform: "web",
      city: null,
      country: null,
      createdAt: expect.any(String),
      expiresAt: m.expiresAt,
      publicKey: "",
      checkWords: m.checkWords,
    });
  });

  it("anyone else, or no one signed in, gets exactly what an unknown code gets", async () => {
    const m = await make();
    const unknown = await lookup(other.token, "ZZZZ-ZZZZ");
    const panelCode = await lookup(other.token, m.code);
    expect(panelCode.status).toBe(404);
    expect(await j(panelCode)).toEqual(await j(unknown));
    const signedOutUnknown = await lookup(undefined, "ZZZZ-ZZZZ");
    const signedOut = await lookup(undefined, m.code);
    expect(signedOut.status).toBe(signedOutUnknown.status);
    expect(await j(signedOut)).toEqual(await j(signedOutUnknown));
    // A non-owner can't approve or deny it either.
    expect((await approve(other.token, m.id)).status).toBe(404);
    expect((await deny(other.token, m.id)).status).toBe(404);
    expect(await j(await poll(m))).toEqual({ status: "pending" });
  });

  it("a non-owner trying a panel code counts as a wrong code, so it locks like one", async () => {
    const m = await make();
    for (let i = 0; i < 5; i++) expect((await lookup(other.token, m.code)).status).toBe(404);
    expect((await lookup(other.token, m.code)).status).toBe(429);
  });

  it("approval needs the fresh password check, as device approval does", async () => {
    const m = await make();
    const wrong = await approve(owner.token, m.id, { authKey: b64(bytes(32, 9)) });
    expect(wrong.status).toBe(401);
    expect((await j(wrong)).error).toBe("invalid_credentials");
    expect((await approve(owner.token, m.id, {})).status).toBe(400);
    expect(await j(await poll(m))).toEqual({ status: "pending" });
  });

  it("approve: the poll signs the browser in once, and the panel opens", async () => {
    const before = (await audits("panel_app_login")).length;
    const m = await make();
    expect(await j(await poll(m))).toEqual({ status: "pending" });
    const ok = await approve(owner.token, m.id);
    expect(ok.status).toBe(200);
    expect(await j(ok)).toEqual({ ok: true });
    const first = await poll(m);
    expect(await j(first)).toEqual({ status: "approved" });
    const cookie = cookieOf(first);
    expect(cookie).toMatch(/^tessh_owner=/);
    expect((await panel("GET", "/admin", undefined, { cookie })).status).toBe(200);
    // Single use.
    const second = await poll(m);
    expect(await j(second)).toEqual({ status: "used" });
    expect(second.headers.get("set-cookie")).toBeNull();
    expect((await approve(owner.token, m.id)).status).toBe(404);
    expect((await lookup(owner.token, m.code)).status).toBe(404);
    const rows = await audits("panel_app_login");
    expect(rows).toHaveLength(before + 1);
    expect(rows.at(-1)!.actor).toBe(OWNER);
    const activity = await j(await panel("GET", "/admin/api/activity", undefined, { cookie }));
    expect(activity.events.some((e: any) => e.text === "You signed in to the panel with the Tessh app")).toBe(true);
  });

  it("a wrong poll token or id is not found", async () => {
    const m = await make();
    expect((await panel("POST", "/admin/app-request/poll", { id: m.id, pollToken: "tpr_" + "A".repeat(43) })).status).toBe(404);
    expect((await panel("POST", "/admin/app-request/poll", { id: crypto.randomUUID(), pollToken: m.pollToken })).status).toBe(404);
    expect((await panel("POST", "/admin/app-request/poll", { id: m.id })).status).toBe(404);
  });

  it("expires after 5 minutes", async () => {
    const m = await make();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 5 * 60_000 + 1000);
    expect(await j(await poll(m))).toEqual({ status: "expired" });
    expect((await lookup(owner.token, m.code)).status).toBe(404);
    expect((await approve(owner.token, m.id)).status).toBe(404);
  });

  it("deny: the poll says denied and it can't be approved after", async () => {
    const m = await make();
    const res = await deny(owner.token, m.id);
    expect(res.status).toBe(200);
    expect(await j(res)).toEqual({ ok: true });
    const p = await poll(m);
    expect(await j(p)).toEqual({ status: "denied" });
    expect(p.headers.get("set-cookie")).toBeNull();
    expect((await approve(owner.token, m.id)).status).toBe(404);
  });

  it("backup: the approved poll gives a grant the download takes once, in place of the password", async () => {
    const cookie = await ownerCookie();
    const before = (await audits("panel_app_backup")).length;
    const m = await make("backup", cookie);
    expect(await j(await lookup(owner.token, m.code))).toMatchObject({ kind: "panel", purpose: "backup" });
    expect((await approve(owner.token, m.id)).status).toBe(200);
    const p = await poll(m, cookie);
    expect(p.headers.get("set-cookie")).toBeNull();
    const r = await j(p);
    expect(r.status).toBe("approved");
    expect(typeof r.grant).toBe("string");
    expect(await j(await poll(m, cookie))).toEqual({ status: "used" });

    // Not without the panel session.
    expect((await panel("POST", "/admin/api/backup", { grant: r.grant })).status).toBe(401);
    const file = await panel("POST", "/admin/api/backup", { grant: r.grant }, { cookie });
    expect(file.status).toBe(200);
    expect(Buffer.from(await file.arrayBuffer()).subarray(0, 15).toString()).toBe("SQLite format 3");
    const again = await panel("POST", "/admin/api/backup", { grant: r.grant }, { cookie });
    expect(again.status).toBe(401);
    expect((await panel("POST", "/admin/api/backup", { grant: "tpg_" + "A".repeat(43) }, { cookie })).status).toBe(401);
    const rows = await audits("panel_app_backup");
    expect(rows).toHaveLength(before + 1);
    expect(rows.at(-1)!.actor).toBe(OWNER);
  });

  it("a login request's approval never makes a backup grant", async () => {
    const m = await make("login");
    await approve(owner.token, m.id);
    const r = await j(await poll(m));
    expect(r).toEqual({ status: "approved" });
  });
});

describe("limits nobody can use to lock the owner out", () => {
  const pendingFrom = async (ip: string) =>
    (await env.DB.prepare("SELECT COUNT(*) AS n FROM panel_requests WHERE ip = ? AND status = 'pending'").bind(ip).first<{ n: number }>())!.n;

  it("one address holds at most its cap of pending sign-in requests; a new one replaces its oldest", async () => {
    const ip = "10.77.0.1";
    const made: Made[] = [];
    for (let i = 0; i < PER_ADDRESS + 2; i++) made.push(await make("login", undefined, ip));
    expect(await pendingFrom(ip)).toBe(PER_ADDRESS);
    // The oldest are gone (their poll is not found, which the page shows as expired); the newest still wait.
    for (const m of made.slice(0, 2)) expect((await poll(m)).status).toBe(404);
    for (const m of made.slice(2)) expect(await j(await poll(m))).toEqual({ status: "pending" });
    // Another address is unaffected.
    await make("login", undefined, "10.77.0.2");
    expect(await pendingFrom("10.77.0.2")).toBe(1);
    expect(await pendingFrom(ip)).toBe(PER_ADDRESS);
  });

  it("only pending requests count", async () => {
    const ip = "10.77.0.3";
    for (let i = 0; i < PER_ADDRESS; i++) {
      const m = await make("login", undefined, ip);
      await deny(owner.token, m.id);
    }
    const fresh = await make("login", undefined, ip);
    expect(await pendingFrom(ip)).toBe(1);
    const statuses = (await env.DB.prepare("SELECT status FROM panel_requests WHERE ip = ?").bind(ip).all<{ status: string }>()).results.map((r) => r.status);
    expect(statuses.filter((x) => x === "denied")).toHaveLength(PER_ADDRESS);
    expect(await j(await poll(fresh))).toEqual({ status: "pending" });
  });

  it("with pending sign-ins from many addresses filling the bound, the owner's backup and a fresh address still get through", async () => {
    // Through the route, many addresses at their cap...
    for (let a = 0; a < 20; a++) for (let i = 0; i < PER_ADDRESS; i++) await make("login", undefined, `10.88.${a}.1`);
    // ...and straight into the table up to the server-wide bound.
    const nowIso = new Date().toISOString();
    const expires = new Date(Date.now() + 5 * 60_000).toISOString();
    const fill = [];
    for (let i = 0; i < LOGIN_PENDING_MAX; i++) {
      fill.push(
        env.DB.prepare(
          "INSERT INTO panel_requests (id, code_hash, poll_hash, purpose, check_words, user_agent, ip, status, created_at, expires_at) VALUES (?, ?, 'x', 'login', 'a b c d', '', ?, 'pending', ?, ?)",
        ).bind(crypto.randomUUID(), `fill-${i}-${crypto.randomUUID()}`, `10.99.${i >> 8}.${i & 255}`, nowIso, expires),
      );
    }
    await env.DB.batch(fill);
    const pendingLogins = async () =>
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM panel_requests WHERE purpose = 'login' AND status = 'pending'").first<{ n: number }>())!.n;
    expect(await pendingLogins()).toBeGreaterThanOrEqual(LOGIN_PENDING_MAX);

    const cookie = await ownerCookie();
    const backup = await make("backup", cookie, "10.99.0.1");
    expect(await j(await lookup(owner.token, backup.code))).toMatchObject({ kind: "panel", purpose: "backup" });
    const login = await make("login", undefined, "10.123.0.1");
    expect(await j(await lookup(owner.token, login.code))).toMatchObject({ kind: "panel", purpose: "login" });
    expect(await pendingLogins()).toBe(LOGIN_PENDING_MAX);
    await env.DB.prepare("DELETE FROM panel_requests").run();
  });

  it("at the bound, room comes from the busiest addresses: an address with a single request keeps it", async () => {
    await env.DB.prepare("DELETE FROM panel_requests").run();
    const mine = await make("login", undefined, "10.124.0.1");
    // Newer pending sign-ins from addresses holding 3 each, filling the bound.
    const later = new Date(Date.now() + 1000).toISOString();
    const expires = new Date(Date.now() + 5 * 60_000).toISOString();
    const fill = [];
    for (let i = 0; i < LOGIN_PENDING_MAX - 1; i++) {
      fill.push(
        env.DB.prepare(
          "INSERT INTO panel_requests (id, code_hash, poll_hash, purpose, check_words, user_agent, ip, status, created_at, expires_at) VALUES (?, ?, 'x', 'login', 'a b c d', '', ?, 'pending', ?, ?)",
        ).bind(crypto.randomUUID(), `busy-${i}-${crypto.randomUUID()}`, `10.125.${Math.floor(i / 3) >> 8}.${Math.floor(i / 3) & 255}:${Math.floor(i / 3)}`, later, expires),
      );
    }
    await env.DB.batch(fill);
    for (let k = 0; k < 3; k++) await make("login", undefined, `10.126.0.${k + 1}`);
    expect(await j(await poll(mine))).toEqual({ status: "pending" });
    const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM panel_requests WHERE purpose = 'login' AND status = 'pending'").first<{ n: number }>())!.n;
    expect(n).toBe(LOGIN_PENDING_MAX);
    await env.DB.prepare("DELETE FROM panel_requests").run();
  });

  it("backup requests have their own small cap and never count against sign-ins", async () => {
    const cookie = await ownerCookie();
    for (let i = 0; i < 5; i++) await make("backup", cookie);
    const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM panel_requests WHERE purpose = 'backup' AND status = 'pending'").first<{ n: number }>())!.n;
    expect(n).toBe(3);
  });
});

describe("panel views", () => {
  it("the sign-in page and the backup dialog offer the Tessh app", async () => {
    const login = await (await panel("GET", "/admin/login")).text();
    expect(login).toContain('data-app-request="login"');
    expect(login).toContain("Use the Tessh app");
    const cookie = await ownerCookie();
    const maintenance = await (await panel("GET", "/admin/maintenance", undefined, { cookie })).text();
    expect(maintenance).toContain('data-app-request="backup"');
    expect(maintenance).toContain('id="backup-pw"');
  });

  it("the sign-in page leads with the Tessh app for a passkey-only owner, and is unchanged for a password owner", async () => {
    const withPw = await (await panel("GET", "/admin/login")).text();
    expect(withPw).toContain('id="password"');
    expect(withPw).toContain('class="btn ghost grow" data-app-request="login"');
    const was = await env.DB.prepare("SELECT auth_hash FROM users WHERE id = ?").bind(owner.userId).first<{ auth_hash: string }>();
    await env.DB.prepare("UPDATE users SET auth_hash = '' WHERE id = ?").bind(owner.userId).run();
    try {
      const login = await (await panel("GET", "/admin/login")).text();
      expect(login).toContain('class="btn primary grow" data-app-request="login"');
      expect(login).not.toContain('id="password"');
      expect(login).not.toContain("master password");
    } finally {
      await env.DB.prepare("UPDATE users SET auth_hash = ? WHERE id = ?").bind(was!.auth_hash, owner.userId).run();
    }
  });

  it("a passkey-only owner gets no password actions, and is told the Tessh app manages them", async () => {
    const cookie = await ownerCookie();
    const was = await env.DB.prepare("SELECT auth_hash FROM users WHERE id = ?").bind(owner.userId).first<{ auth_hash: string }>();
    await env.DB.prepare("UPDATE users SET auth_hash = '' WHERE id = ?").bind(owner.userId).run();
    try {
      const settings = await (await panel("GET", "/admin/settings", undefined, { cookie })).text();
      expect(settings).not.toContain('data-open="password"');
      expect(settings).not.toContain('data-open="totp-off"');
      expect(settings).not.toContain("/admin/api/owner/password");
      expect(settings).not.toContain("/admin/api/owner/totp/disable");
      expect(settings).toContain("managed in the Tessh app (Account settings)");
      const maintenance = await (await panel("GET", "/admin/maintenance", undefined, { cookie })).text();
      expect(maintenance).not.toContain('id="backup-pw"');
      expect(maintenance).toContain('data-app-request="backup"');
    } finally {
      await env.DB.prepare("UPDATE users SET auth_hash = ? WHERE id = ?").bind(was!.auth_hash, owner.userId).run();
    }
  });
});
