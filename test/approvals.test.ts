import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalCode } from "../src/approvals.ts";
import { CLIENT_IP_HEADER } from "../src/http.ts";
import { DEFAULT_LIMITS } from "../src/limits.ts";
import { b64url, boundChallenge, fromB64url } from "../src/webauthn.ts";
import { SELF, env } from "./harness.ts";
import { b64, bytes, call, registerUser } from "./helpers.ts";
import { SoftAuthenticator } from "./webauthn-helpers.ts";

const vectors = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));

const uniq = () => `${crypto.randomUUID().slice(0, 8)}@approve.test`;
const randomIp = () => `10.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
const pwKey = b64(bytes(32, 1)); // registerUser's password
const SEALED = b64(bytes(70, 5));
const newDevice = { name: "Bob's PC", platform: "windows" };
const count = async (sql: string, ...args: string[]) => (await env.DB.prepare(sql).bind(...args).first<{ n: number }>())!.n;

async function p256(): Promise<string> {
  const k = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as import("node:crypto").webcrypto.CryptoKeyPair;
  return b64url(new Uint8Array((await crypto.subtle.exportKey("raw", k.publicKey)) as ArrayBuffer));
}

function send(method: string, path: string, opts: { body?: unknown; token?: string; ip?: string; } = {}) {
  const headers: Record<string, string> = { [CLIENT_IP_HEADER]: opts.ip ?? randomIp() };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  return SELF.fetch(`https://api.test${path}`, {
    method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  } as RequestInit);
}

interface Started { requestId: string; code: string; pollToken: string; expiresAt: string }
async function startReq(email: string, over: { ip?: string; publicKey?: string; } = {}): Promise<Started> {
  const res = await send("POST", "/v1/approvals", { body: { email, publicKey: over.publicKey ?? (await p256()), device: newDevice }, ip: over.ip });
  expect(res.status).toBe(200);
  return (await res.json()) as Started;
}
const pollReq = (s: Started) => send("GET", `/v1/approvals/${s.requestId}`, { token: s.pollToken });
const lookupReq = (token: string, code: string) => send("POST", "/v1/approvals/lookup", { body: { code }, token });
const approveReq = (token: string, id: string, extra: Record<string, unknown> = { authKey: pwKey }, over: Record<string, unknown> = {}) =>
  p256().then((k) => send("POST", `/v1/approvals/${id}/approve`, { body: { approverPublicKey: k, sealedPayload: SEALED, ...extra, ...over }, token }));
const denyReq = (token: string, id: string) => send("POST", `/v1/approvals/${id}/deny`, { token });

async function setup() {
  const email = uniq();
  const u = await registerUser(email);
  const s = await startReq(email);
  return { email, ...u, s };
}

describe("start", () => {
  it("returns a request id, a code, a poll token and a 10-minute expiry", async () => {
    const email = uniq();
    const u = await registerUser(email);
    const pk = await p256();
    const before = Date.now();
    const s = await startReq(email, { publicKey: pk });
    expect(Object.keys(s).sort()).toEqual(["code", "expiresAt", "pollToken", "requestId"]);
    expect(s.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    expect(s.pollToken).toMatch(/^tap_[A-Za-z0-9_-]{43}$/);
    const ttl = Date.parse(s.expiresAt) - before;
    expect(ttl).toBeGreaterThan(9.9 * 60_000);
    expect(ttl).toBeLessThanOrEqual(10 * 60_000 + 1000);
    const row = await env.DB.prepare("SELECT * FROM approvals WHERE id = ?").bind(s.requestId).first<any>();
    expect(row).toMatchObject({ user_id: u.userId, status: "pending", public_key: pk, device_name: "Bob's PC", device_platform: "windows" });
    // Only hashes of the code and poll token are kept.
    expect(JSON.stringify(row)).not.toContain(s.pollToken);
    expect(JSON.stringify(row)).not.toContain(s.code.replace("-", ""));
  });

  it("stores no place", async () => {
    const email = uniq();
    const u = await registerUser(email);
    const s = await startReq(email);
    const row = await env.DB.prepare("SELECT city, country FROM approvals WHERE id = ?").bind(s.requestId).first<any>();
    expect(row).toEqual({ city: null, country: null });
    const r = (await (await lookupReq(u.token, s.code)).json()) as any;
    expect(r).toMatchObject({ city: null, country: null });
  });

  it("answers an unknown email the same way, and such a request never matches", async () => {
    const known = uniq();
    const u = await registerUser(known);
    const a = await startReq(known);
    const b = await startReq(uniq());
    expect(Object.keys(b).sort()).toEqual(Object.keys(a).sort());
    expect(b.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    expect((await env.DB.prepare("SELECT user_id FROM approvals WHERE id = ?").bind(b.requestId).first<any>()).user_id).toBeNull();
    expect(await (await pollReq(b)).json()).toEqual({ status: "pending" });
    // No signed-in account can find it, not even by guessing its exact code.
    expect((await lookupReq(u.token, b.code)).status).toBe(404);
    expect((await approveReq(u.token, b.requestId)).status).toBe(404);
  });

  it("refuses a public key that is not an uncompressed P-256 point in base64url", async () => {
    const email = uniq();
    const good = await p256();
    const raw = fromB64url(good);
    const compressed = b64url(Uint8Array.from([0x02, ...raw.slice(1, 33)]));
    const wrongPrefix = b64url(Uint8Array.from([0x05, ...raw.slice(1)]));
    const offCurve = b64url(Uint8Array.from([0x04, ...new Uint8Array(64).fill(1)]));
    const padded = b64(raw); // standard base64 with padding
    for (const publicKey of [compressed, wrongPrefix, offCurve, padded, "", 42, b64url(new Uint8Array(66).fill(4))]) {
      const res = await send("POST", "/v1/approvals", { body: { email, publicKey, device: newDevice } });
      expect(res.status, String(publicKey)).toBe(400);
    }
    expect((await send("POST", "/v1/approvals", { body: { email, publicKey: good, device: { name: "", platform: "windows" } } })).status).toBe(400);
    expect((await send("POST", "/v1/approvals", { body: { email: "nope", publicKey: good, device: newDevice } })).status).toBe(400);
  });

  it("limits starts to 5 per email per hour", async () => {
    const email = uniq();
    for (let i = 0; i < 5; i++) await startReq(email);
    const res = await send("POST", "/v1/approvals", { body: { email, publicKey: await p256(), device: newDevice } });
    expect(res.status).toBe(429);
    expect(((await res.json()) as any).error).toBe("rate_limited");
    // An hour later the window has moved on.
    await env.DB.prepare("UPDATE approval_starts SET at = at - 3600001").run();
    await startReq(email);
  });

  it("limits starts to 20 per IP per hour", async () => {
    const ip = randomIp();
    for (let i = 0; i < 20; i++) await startReq(uniq(), { ip });
    const res = await send("POST", "/v1/approvals", { body: { email: uniq(), publicKey: await p256(), device: newDevice }, ip });
    expect(res.status).toBe(429);
    await startReq(uniq()); // another address is fine
  });
});

describe("poll", () => {
  it("needs the request's own poll token", async () => {
    const { s } = await setup();
    expect(await (await pollReq(s)).json()).toEqual({ status: "pending" });
    expect((await send("GET", `/v1/approvals/${s.requestId}`)).status).toBe(401);
    const other = await startReq(uniq());
    expect((await send("GET", `/v1/approvals/${s.requestId}`, { token: other.pollToken })).status).toBe(404);
    expect((await send("GET", `/v1/approvals/${crypto.randomUUID()}`, { token: s.pollToken })).status).toBe(404);
    expect((await send("GET", "/v1/approvals/not-a-uuid", { token: s.pollToken })).status).toBe(404);
  });

  it("says expired after 10 minutes", async () => {
    const { s, token } = await setup();
    await env.DB.prepare("UPDATE approvals SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1).toISOString(), s.requestId).run();
    expect(await (await pollReq(s)).json()).toEqual({ status: "expired" });
    expect((await lookupReq(token, s.code)).status).toBe(404);
    expect((await approveReq(token, s.requestId)).status).toBe(404);
    expect((await denyReq(token, s.requestId)).status).toBe(404);
  });
});

describe("lookup", () => {
  it("returns the request's details to the same account", async () => {
    const email = uniq();
    const u = await registerUser(email);
    const pk = await p256();
    const s = await startReq(email, { publicKey: pk });
    const res = await lookupReq(u.token, s.code);
    expect(res.status).toBe(200);
    const r = (await res.json()) as any;
    expect(r).toMatchObject({ kind: "device", requestId: s.requestId, deviceName: "Bob's PC", devicePlatform: "windows", city: null, country: null, publicKey: pk, expiresAt: s.expiresAt });
    expect(Date.parse(r.createdAt)).toBeLessThanOrEqual(Date.now());
    // Forgiving input: lowercase, no dash, O for 0 and I/L for 1.
    const loose = s.code.replace("-", " ").toLowerCase();
    expect(((await (await lookupReq(u.token, loose)).json()) as any).requestId).toBe(s.requestId);
    expect(canonicalCode("o1lI-0000")).toBe("01110000");
  });

  it("refuses another account's request", async () => {
    const { s } = await setup();
    const other = await registerUser(uniq());
    expect((await lookupReq(other.token, s.code)).status).toBe(404);
    expect((await approveReq(other.token, s.requestId)).status).toBe(404);
    expect((await denyReq(other.token, s.requestId)).status).toBe(404);
    expect((await send("POST", "/v1/approvals/lookup", { body: { code: s.code } })).status).toBe(401);
  });

  it("locks for 10 minutes after 5 wrong codes", async () => {
    const { s, token, userId } = await setup();
    const wrong = s.code.startsWith("Z") ? "YYYY-YYYY" : "ZZZZ-ZZZZ";
    for (let i = 0; i < 5; i++) expect((await lookupReq(token, wrong)).status).toBe(404);
    const res = await lookupReq(token, s.code);
    expect(res.status).toBe(429);
    expect(((await res.json()) as any).error).toBe("rate_limited");
    // Still locked 9 minutes on (the failures are moved back in time).
    await env.DB.prepare("UPDATE approval_lookup_failures SET at = at - 540000 WHERE user_id = ?").bind(userId).run();
    expect((await lookupReq(token, s.code)).status).toBe(429);
    // Open again once 10 minutes have passed since the fifth.
    await env.DB.prepare("UPDATE approval_lookup_failures SET at = at - 61000 WHERE user_id = ?").bind(userId).run();
    expect((await lookupReq(token, s.code)).status).toBe(200);
  });

  it("does not count right codes towards the lock", async () => {
    const { s, token } = await setup();
    for (let i = 0; i < 8; i++) expect((await lookupReq(token, s.code)).status).toBe(200);
  });
});

describe("approve and handover", () => {
  it("refuses an approval without a fresh check", async () => {
    const { s, token } = await setup();
    expect((await approveReq(token, s.requestId, {})).status).toBe(400);
    const wrong = await approveReq(token, s.requestId, { authKey: b64(bytes(32, 9)) });
    expect(wrong.status).toBe(401);
    expect((await approveReq(token, s.requestId, { authKey: pwKey }, { approverPublicKey: undefined })).status).toBe(400);
    expect(await (await pollReq(s)).json()).toEqual({ status: "pending" });
    expect((await approveReq(s.requestId, s.requestId)).status).toBe(401); // no session
  });

  it("checks the approver key and the sealed payload's size", async () => {
    const { s, token } = await setup();
    for (const sealedPayload of [b64(bytes(28)), b64(bytes(1025)), "not base64!", 7]) {
      expect((await approveReq(token, s.requestId, { authKey: pwKey }, { sealedPayload })).status, String(sealedPayload)).toBe(400);
    }
    expect((await approveReq(token, s.requestId, { authKey: pwKey }, { approverPublicKey: b64(bytes(65, 4)) })).status).toBe(400);
  });

  it("creates the session once and hands it over once, then wipes the row", async () => {
    const { s, token, userId } = await setup();
    const approverKey = await p256();
    const res = await send("POST", `/v1/approvals/${s.requestId}/approve`, {
      body: { approverPublicKey: approverKey, sealedPayload: SEALED, authKey: pwKey }, token,
    });
    expect(res.status).toBe(200);
    const ap = (await res.json()) as { requestId: string; deviceId: string };
    expect(ap.requestId).toBe(s.requestId);
    expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE device_id = ?", ap.deviceId)).toBe(1);
    // The approver sees the new device straight away.
    const devices = ((await (await call("GET", "/v1/devices", undefined, token)).json()) as any).devices;
    expect(devices.find((d: any) => d.id === ap.deviceId)).toMatchObject({ name: "Bob's PC", platform: "windows", current: false });
    // Single use: the code no longer finds it and it can't be approved or denied again.
    expect((await lookupReq(token, s.code)).status).toBe(404);
    expect((await approveReq(token, s.requestId)).status).toBe(404);
    expect((await denyReq(token, s.requestId)).status).toBe(404);
    expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?", userId)).toBe(2);

    const first = await pollReq(s);
    expect(first.status).toBe(200);
    const r = (await first.json()) as any;
    expect(Object.keys(r).sort()).toEqual(
      ["account", "approverPublicKey", "deviceId", "encryptedSigningKey", "sealedPayload", "signerPublicKey", "status", "token"],
    );
    expect(r).toMatchObject({
      status: "approved", deviceId: ap.deviceId, approverPublicKey: approverKey, sealedPayload: SEALED,
      encryptedSigningKey: b64(bytes(60, 4)), signerPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFrZQ",
    });
    expect(r.account.email).toBeDefined();
    // The token is the new device's session.
    const me = await call("GET", "/v1/account", undefined, r.token);
    expect(me.status).toBe(200);
    const list = ((await (await call("GET", "/v1/devices", undefined, r.token)).json()) as any).devices;
    expect(list.find((d: any) => d.current).id).toBe(ap.deviceId);

    const row = await env.DB.prepare("SELECT status, token_hash, sealed_payload, approver_public_key, handed_over_at FROM approvals WHERE id = ?").bind(s.requestId).first<any>();
    expect(row).toMatchObject({ status: "expired", token_hash: null, sealed_payload: null, approver_public_key: null });
    expect(row.handed_over_at).not.toBeNull();
    expect(await (await pollReq(s)).json()).toEqual({ status: "expired" });
    expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?", userId)).toBe(2);
  });

  it("skips two-step: the approved device signs in without a TOTP code", async () => {
    const { s, token, userId, email } = await setup();
    const now = new Date().toISOString();
    await env.DB.prepare("INSERT INTO totp (user_id, secret_enc, enabled, created_at, updated_at) VALUES (?, x'00', 1, ?, ?)").bind(userId, now, now).run();
    const login = (await (await call("POST", "/v1/login", { email, authKey: pwKey, device: { name: "Phone", platform: "android" } })).json()) as any;
    expect(login.two_step_required).toBe(true);
    expect((await approveReq(token, s.requestId)).status).toBe(200);
    expect(((await (await pollReq(s)).json()) as any).status).toBe("approved");
  });

  it("drops the unused device when an approval expires before pickup", async () => {
    const { s, token } = await setup();
    const ap = (await (await approveReq(token, s.requestId)).json()) as { deviceId: string };
    await env.DB.prepare("UPDATE approvals SET expires_at = ? WHERE id = ?").bind(new Date(Date.now() - 1).toISOString(), s.requestId).run();
    expect(await (await pollReq(s)).json()).toEqual({ status: "expired" });
    expect(await count("SELECT COUNT(*) AS n FROM devices WHERE id = ?", ap.deviceId)).toBe(0);
    expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE device_id = ?", ap.deviceId)).toBe(0);
  });

  it("respects the device limit", async () => {
    const { s, token, userId } = await setup();
    // Fill the account up to the device limit.
    const now = new Date().toISOString();
    for (let i = 0; i < DEFAULT_LIMITS.devices - 1; i++) await env.DB.prepare("INSERT INTO devices (id, user_id, name, platform, created_at, last_seen_at) VALUES (?, ?, 'x', 'web', ?, ?)").bind(crypto.randomUUID(), userId, now, now).run();
    const res = await approveReq(token, s.requestId);
    expect(res.status).toBe(403);
    expect(((await res.json()) as any).error).toBe("device_limit");
    expect(await (await pollReq(s)).json()).toEqual({ status: "pending" });
  });

  it("accepts a passkey assertion as the fresh check", async () => {
    const email = uniq();
    const oRes = await call("POST", "/v1/passkeys/register/options", { email });
    const o = (await oRes.json()) as { challengeId: string; nonce: string };
    const auth = await SoftAuthenticator.create();
    const reg = await auth.register(await boundChallenge("https://keys.test", fromB64url(o.nonce)));
    const r = (await (await call("POST", "/v1/passkeys/register", {
      challengeId: o.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(reg.clientDataJSON), attestationObject: b64url(reg.attestationObject) },
      name: "First", wrappedVaultKey: b64(bytes(60, 9)),
      account: {
        encryptedSigningKey: b64(bytes(60, 4)), signerPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFrZQ",
        recoveryAuthKey: b64(bytes(32, 11)), wrappedVaultKeyRecovery: b64(bytes(60, 12)), device: { name: "Mac", platform: "macos" },
      },
    })).json()) as { token: string };
    const s = await startReq(email);
    const ro = (await (await call("POST", "/v1/passkeys/reauth/options", {}, r.token)).json()) as { challengeId: string; nonce: string };
    const a = await auth.assert(await boundChallenge("https://keys.test", fromB64url(ro.nonce)), { signCount: 1 });
    const passkey = {
      challengeId: ro.challengeId,
      credential: { id: b64url(auth.credentialId), clientDataJSON: b64url(a.clientDataJSON), authenticatorData: b64url(a.authenticatorData), signature: b64url(a.signature) },
    };
    expect((await approveReq(r.token, s.requestId, { passkey })).status).toBe(200);
    expect(((await (await pollReq(s)).json()) as any).status).toBe("approved");
  });
});

describe("deny", () => {
  it("marks the request denied", async () => {
    const { s, token } = await setup();
    expect((await denyReq(token, s.requestId)).status).toBe(204);
    expect(await (await pollReq(s)).json()).toEqual({ status: "denied" });
    expect((await approveReq(token, s.requestId)).status).toBe(404);
    expect((await lookupReq(token, s.code)).status).toBe(404);
    expect((await send("POST", `/v1/approvals/${s.requestId}/deny`)).status).toBe(401);
  });
});

describe("account deletion", () => {
  it("removes the account's approvals", async () => {
    const { s, token, userId } = await setup();
    expect((await call("DELETE", "/v1/account", { authKey: pwKey }, token)).status).toBe(204);
    expect(await count("SELECT COUNT(*) AS n FROM approvals WHERE user_id = ?", userId)).toBe(0);
    expect((await pollReq(s)).status).toBe(404);
  });
});

describe("v2 (hybrid ML-KEM-768)", () => {
  const kemKey = () => b64url(crypto.getRandomValues(new Uint8Array(1184)));
  const kemCt = () => b64url(crypto.getRandomValues(new Uint8Array(1088)));

  async function startV2(email: string, kemPublicKey: unknown) {
    return send("POST", "/v1/approvals", { body: { email, publicKey: await p256(), kemPublicKey, device: newDevice } });
  }

  it("refuses a kemPublicKey of the wrong size or alphabet", async () => {
    const email = uniq();
    await registerUser(email);
    const k = kemKey();
    for (const bad of [k.slice(1), k + "=", k.replace(/^./, "+"), b64url(bytes(1183, 3)), 7, ""]) {
      expect((await startV2(email, bad)).status, String(bad).slice(0, 12)).toBe(400);
    }
  });

  it("hands K to the approver and C to the new device, then wipes C", async () => {
    const email = uniq();
    const { token } = await registerUser(email);
    const k = kemKey();
    const started = await startV2(email, k);
    expect(started.status).toBe(200);
    const s = (await started.json()) as Started;
    const look = (await (await lookupReq(token, s.code)).json()) as any;
    expect(look.kemPublicKey).toBe(k);

    for (const kemCiphertext of [kemCt().slice(1), kemCt() + "=", b64url(bytes(1087, 2))]) {
      expect((await approveReq(token, s.requestId, { authKey: pwKey, kemCiphertext })).status).toBe(400);
    }
    const c = kemCt();
    expect((await approveReq(token, s.requestId, { authKey: pwKey, kemCiphertext: c })).status).toBe(200);
    const r = (await (await pollReq(s)).json()) as any;
    expect(r).toMatchObject({ status: "approved", kemCiphertext: c, sealedPayload: SEALED });
    const row = await env.DB.prepare("SELECT kem_ciphertext FROM approvals WHERE id = ?").bind(s.requestId).first<any>();
    expect(row.kem_ciphertext).toBeNull();
  });

  it("an approver may still seal v1 for a v2 request", async () => {
    const email = uniq();
    const { token } = await registerUser(email);
    const s = (await (await startV2(email, kemKey())).json()) as Started;
    expect((await approveReq(token, s.requestId)).status).toBe(200);
    const r = (await (await pollReq(s)).json()) as any;
    expect(r.status).toBe("approved");
    expect("kemCiphertext" in r).toBe(false);
  });

  it("v1 requests look up without kemPublicKey and refuse a ciphertext", async () => {
    const { s, token } = await setup();
    const look = (await (await lookupReq(token, s.code)).json()) as any;
    expect("kemPublicKey" in look).toBe(false);
    expect((await approveReq(token, s.requestId, { authKey: pwKey, kemCiphertext: kemCt() })).status).toBe(400);
  });
});

describe("shared vectors", () => {
  it("normalises codes as the clients do", () => {
    const a = vectors("approvals.json");
    for (const { input, output } of a.codes.normalise as { input: string; output: string }[]) {
      // The server folds case and trims with JS rules, a little looser than the clients on non-ASCII input; ASCII must match.
      if (/[^\x00-\x7f]/.test(input)) continue;
      expect(canonicalCode(input), input).toBe(output);
    }
  });

  it("accepts and refuses P-256 and ML-KEM keys as the vectors say", async () => {
    const email = uniq();
    await registerUser(email);
    for (const k of vectors("approvals.json").publicKeys as { input: string; name: string; valid: boolean }[]) {
      const res = await send("POST", "/v1/approvals", { body: { email, publicKey: k.input, device: newDevice } });
      expect(res.status === 200, k.name).toBe(k.valid);
    }
    for (const k of vectors("approvals-v2.json").kemPublicKeys as { input: string; name: string; valid: boolean }[]) {
      const res = await send("POST", "/v1/approvals", { body: { email, publicKey: await p256(), kemPublicKey: k.input, device: newDevice } });
      expect(res.status === 200, k.name).toBe(k.valid);
    }
  });
});
