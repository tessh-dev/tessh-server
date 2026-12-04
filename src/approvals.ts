// Device approval: a signed-in device hands a new device the vault key, sealed end to end to the new device's
// P-256 key, and in v2 also its ML-KEM-768 key. Spec: docs/superpowers/specs/2026-11-25-device-approval-design.md. The
// server never does crypto on the payload: publicKey, kemPublicKey, approverPublicKey, kemCiphertext and sealedPayload
// are stored and handed over as they came.
import { accountView, b64Field, invalid, normaliseEmail, obj, parseDevice, sessionStatements } from "./accounts.ts";
import { authenticate, encodeBase64, isGuardFailure, randomBase64Url32, sha256Hex, timingSafeEqualHex } from "./auth.ts";
import type { Statement } from "./db.ts";
import { HttpError, clientIP, json, limitKey, readJSON } from "./http.ts";
import type { Env } from "./index.ts";
import { assertCanSignIn } from "./limits.ts";
import { requireReauth } from "./passkeys.ts";

export const APPROVAL_TTL_MS = 10 * 60_000;
/** An approval that lands near the end still gets this long to be picked up. */
const HANDOVER_GRACE_MS = 60_000;
const START_WINDOW_MS = 60 * 60_000;
const START_PER_EMAIL = 5;
const START_PER_IP = 20;
const LOOKUP_WINDOW_MS = 10 * 60_000;
const LOOKUP_MAX_FAILURES = 5;
const SEALED_MIN = 12 + 16 + 1; // nonce + tag + at least one byte
const SEALED_MAX = 1024;
const POLL_TOKEN_RE = /^tap_[A-Za-z0-9_-]{43}$/;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** The new device may be any Tessh app, Windows and Android included (the list Tessh Cloud accepts). */
const DEVICE_PLATFORMS = ["macos", "ios", "web", "windows", "android"];
const enc = new TextEncoder();

const notFound = () => new HttpError("not_found", 404, "No such request");
const limited = (msg = "Too many requests, try again later") => new HttpError("rate_limited", 429, msg);

/** 8 Crockford base32 characters from 40 random bits, shown as `XXXX-XXXX`. */
function newCode(): { display: string; canonical: string } {
  const b = crypto.getRandomValues(new Uint8Array(5));
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  let s = "";
  for (let i = 7; i >= 0; i--) s += CROCKFORD[Number((n >> BigInt(i * 5)) & 31n)];
  return { display: `${s.slice(0, 4)}-${s.slice(4)}`, canonical: s };
}

/** Uppercase, drop `-` and whitespace, O→0, I/L→1; null unless exactly 8 alphabet characters remain. */
export function canonicalCode(v: string): string | null {
  const s = v.toUpperCase().replace(/[-\s]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== 8 || [...s].some((c) => !CROCKFORD.includes(c))) return null;
  return s;
}

/** Uncompressed SEC1 P-256 point, base64url without padding: 65 bytes, 0x04 first, and on the curve. */
async function parsePublicKey(v: unknown, name: string): Promise<string> {
  if (typeof v !== "string" || v.length !== 87 || !/^[A-Za-z0-9_-]+$/.test(v)) throw invalid(`Invalid ${name}`);
  const bin = atob(v.replace(/-/g, "+").replace(/_/g, "/") + "=");
  const raw = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (raw.length !== 65 || raw[0] !== 0x04) throw invalid(`Invalid ${name}`);
  try {
    await crypto.subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    throw invalid(`Invalid ${name}`);
  }
  return v;
}

const KEM_PUBLIC_KEY_BYTES = 1184;
const KEM_CIPHERTEXT_BYTES = 1088;

/** v2: an ML-KEM-768 key or ciphertext, base64url without padding, of exactly `bytes` bytes. Undefined/null → null. */
function parseKemField(v: unknown, name: string, bytes: number): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string" || v.length !== Math.ceil((bytes * 4) / 3) || !/^[A-Za-z0-9_-]+$/.test(v)) throw invalid(`Invalid ${name}`);
  const pad = (4 - (v.length % 4)) % 4;
  let raw: string;
  try {
    raw = atob(v.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad));
  } catch {
    throw invalid(`Invalid ${name}`);
  }
  if (raw.length !== bytes) throw invalid(`Invalid ${name}`);
  return v;
}

/**
 * The new device's session token, derived from its poll token, so only hashes are stored: the server learns the
 * token again only when the poll token comes back. `tsk_` + base64url(HMAC-SHA256(key: pollToken, "tessh/v1/approval-session")).
 */
async function sessionTokenFor(pollToken: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(pollToken), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode("tessh/v1/approval-session")));
  return "tsk_" + encodeBase64(mac).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Approved but never picked up before expiry: drop the unused device and session, wipe the row. Bounded. */
async function sweep(env: Env, nowIso: string): Promise<void> {
  const { results } = await env.DB.prepare(
    "SELECT id, device_id FROM approvals WHERE status = 'approved' AND handed_over_at IS NULL AND expires_at <= ? LIMIT 20",
  )
    .bind(nowIso)
    .all<{ id: string; device_id: string | null }>();
  const stmts = results.flatMap((r) => abandon(env, r.id, r.device_id));
  // Rows a day past expiry are of no use to anyone.
  const dayAgo = new Date(Date.parse(nowIso) - 24 * 60 * 60_000).toISOString();
  stmts.push(env.DB.prepare("DELETE FROM approvals WHERE id IN (SELECT id FROM approvals WHERE expires_at < ? LIMIT 50)").bind(dayAgo));
  await env.DB.batch(stmts);
}

function abandon(env: Env, id: string, deviceId: string | null): Statement[] {
  const s = [
    env.DB.prepare(
      "UPDATE approvals SET status = 'expired', token_hash = NULL, sealed_payload = NULL, approver_public_key = NULL, kem_ciphertext = NULL WHERE id = ? AND status = 'approved' AND handed_over_at IS NULL",
    ).bind(id),
  ];
  if (deviceId) {
    s.push(env.DB.prepare("DELETE FROM sessions WHERE device_id = ?").bind(deviceId));
    s.push(env.DB.prepare("DELETE FROM devices WHERE id = ?").bind(deviceId));
  }
  return s;
}

async function start(req: Request, env: Env): Promise<Response> {
  const b = obj(await readJSON(req), "body");
  const email = normaliseEmail(b.email);
  const publicKey = await parsePublicKey(b.publicKey, "publicKey");
  const kemPublicKey = parseKemField(b.kemPublicKey, "kemPublicKey", KEM_PUBLIC_KEY_BYTES);
  const device = parseDevice(b.device, DEVICE_PLATFORMS);

  // Record first, then count (including it): concurrent starts cannot all slip under the limit.
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  const cutoff = now - START_WINDOW_MS;
  // No address (outside the HTTP server): only the per-email limit applies, as for the passkey routes.
  const ip = limitKey(clientIP(req));
  const emailHash = await sha256Hex("tessh/v1/approval-email:" + email);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM approval_starts WHERE rowid IN (SELECT rowid FROM approval_starts WHERE at < ? LIMIT 100)").bind(cutoff),
    env.DB.prepare("INSERT INTO approval_starts (email_hash, ip, at) VALUES (?, ?, ?)").bind(emailHash, ip, now),
  ]);
  const [byEmail, byIp] = await env.DB.batch<{ n: number }>([
    env.DB.prepare("SELECT COUNT(*) AS n FROM approval_starts WHERE email_hash = ? AND at >= ?").bind(emailHash, cutoff),
    env.DB.prepare("SELECT COUNT(*) AS n FROM approval_starts WHERE ip = ? AND at >= ?").bind(ip, cutoff),
  ]);
  if ((byEmail.results[0]?.n ?? 0) > START_PER_EMAIL || (ip !== "unknown" && (byIp.results[0]?.n ?? 0) > START_PER_IP)) throw limited();

  await sweep(env, nowIso);
  // An unknown email gets the same answer; its row has no user, so no lookup can ever match it.
  const u = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first<{ id: string }>();
  const id = crypto.randomUUID();
  const code = newCode();
  const pollToken = "tap_" + randomBase64Url32();
  const expiresAt = new Date(now + APPROVAL_TTL_MS).toISOString();
  const stmts = [
    env.DB.prepare(
      `INSERT INTO approvals (id, user_id, code_hash, poll_hash, token_hash, device_name, device_platform, public_key, kem_public_key, city, country, status, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
    ).bind(
      id, u?.id ?? null, await sha256Hex(code.canonical), await sha256Hex(pollToken), await sha256Hex(await sessionTokenFor(pollToken)),
      device.name, device.platform, publicKey, kemPublicKey, null, null, nowIso, expiresAt,
    ),
  ];
  await env.DB.batch(stmts);
  return json({ requestId: id, code: code.display, pollToken, expiresAt });
}

interface Row {
  id: string;
  user_id: string | null;
  poll_hash: string;
  token_hash: string | null;
  status: string;
  device_id: string | null;
  sealed_payload: string | null;
  approver_public_key: string | null;
  kem_ciphertext: string | null;
  expires_at: string;
  handed_over_at: string | null;
}

async function poll(req: Request, env: Env, id: string): Promise<Response> {
  const m = /^Bearer (tap_[A-Za-z0-9_-]+)$/.exec(req.headers.get("authorization") ?? "");
  if (!m || !POLL_TOKEN_RE.test(m[1])) throw new HttpError("unauthorized", 401, "Missing or invalid poll token");
  const pollToken = m[1];
  const r = await env.DB.prepare(
    "SELECT id, user_id, poll_hash, token_hash, status, device_id, sealed_payload, approver_public_key, kem_ciphertext, expires_at, handed_over_at FROM approvals WHERE id = ?",
  )
    .bind(id)
    .first<Row>();
  // Unknown id and wrong token look the same.
  if (!r || !timingSafeEqualHex(await sha256Hex(pollToken), r.poll_hash)) throw notFound();
  const nowIso = new Date().toISOString();
  const expired = r.expires_at <= nowIso;
  if (r.status === "denied") return json({ status: "denied" });
  if (r.status === "pending") return json({ status: expired ? "expired" : "pending" });
  if (r.status !== "approved" || r.handed_over_at !== null) return json({ status: "expired" });
  if (expired) {
    await env.DB.batch(abandon(env, r.id, r.device_id));
    return json({ status: "expired" });
  }

  const token = await sessionTokenFor(pollToken);
  const tokenHash = await sha256Hex(token);
  if (!r.token_hash || !timingSafeEqualHex(tokenHash, r.token_hash)) throw notFound();
  const u = await env.DB.prepare("SELECT encrypted_signing_key, signer_public_key FROM users WHERE id = ?")
    .bind(r.user_id)
    .first<{ encrypted_signing_key: string; signer_public_key: string }>();
  if (!u) return json({ status: "expired" });
  try {
    // Exactly once: the guard aborts the batch if another poll already took it.
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO quota_guard (ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM approvals WHERE id = ? AND status = 'approved' AND handed_over_at IS NULL)",
      ).bind(r.id),
      env.DB.prepare(
        "UPDATE approvals SET status = 'expired', handed_over_at = ?, token_hash = NULL, sealed_payload = NULL, approver_public_key = NULL, kem_ciphertext = NULL WHERE id = ?",
      ).bind(nowIso, r.id),
    ]);
  } catch (e) {
    if (isGuardFailure(e)) return json({ status: "expired" });
    throw e;
  }
  return json({
    status: "approved",
    token,
    deviceId: r.device_id,
    approverPublicKey: r.approver_public_key,
    sealedPayload: r.sealed_payload,
    ...(r.kem_ciphertext ? { kemCiphertext: r.kem_ciphertext } : {}),
    encryptedSigningKey: u.encrypted_signing_key,
    signerPublicKey: u.signer_public_key,
    account: await accountView(env, r.user_id!),
  });
}

/** Locked while 5 failures sit inside any 10-minute span that ended less than 10 minutes ago. */
function lockedUntil(times: number[]): number {
  let until = 0;
  for (let i = LOOKUP_MAX_FAILURES - 1; i < times.length; i++) {
    if (times[i] - times[i - LOOKUP_MAX_FAILURES + 1] < LOOKUP_WINDOW_MS) until = Math.max(until, times[i] + LOOKUP_WINDOW_MS);
  }
  return until;
}

async function lookup(req: Request, env: Env): Promise<Response> {
  const a = await authenticate(req, env);
  const b = obj(await readJSON(req), "body");
  if (typeof b.code !== "string" || b.code.length > 32) throw invalid("Invalid code");
  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  // Record the attempt first, so concurrent guesses are counted; a match removes it again.
  await env.DB.prepare("DELETE FROM approval_lookup_failures WHERE user_id = ? AND at < ?").bind(a.userId, now - 2 * LOOKUP_WINDOW_MS).run();
  const mine = await env.DB.prepare("INSERT INTO approval_lookup_failures (user_id, at) VALUES (?, ?) RETURNING id")
    .bind(a.userId, now)
    .first<{ id: number }>();
  const { results } = await env.DB.prepare("SELECT id, at FROM approval_lookup_failures WHERE user_id = ? ORDER BY at, id")
    .bind(a.userId)
    .all<{ id: number; at: number }>();
  const others = results.filter((f) => f.id !== mine!.id).map((f) => f.at);
  const inWindow = results.filter((f) => f.at > now - LOOKUP_WINDOW_MS).length;
  const until = lockedUntil(others);
  if (now < until || inWindow > LOOKUP_MAX_FAILURES) {
    await env.DB.prepare("DELETE FROM approval_lookup_failures WHERE id = ?").bind(mine!.id).run();
    const retry = Math.max(1, Math.ceil((Math.max(until, now + 1000) - now) / 1000));
    throw new HttpError("rate_limited", 429, "Too many wrong codes, try again in 10 minutes", { retryAfter: retry }, { "retry-after": String(retry) });
  }

  const canonical = canonicalCode(b.code);
  const r = canonical
    ? await env.DB.prepare(
        `SELECT id, device_name, device_platform, city, country, created_at, expires_at, public_key, kem_public_key FROM approvals
          WHERE user_id = ? AND code_hash = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 1`,
      )
        .bind(a.userId, await sha256Hex(canonical), nowIso)
        .first<{ id: string; device_name: string; device_platform: string; city: string | null; country: string | null; created_at: string; expires_at: string; public_key: string; kem_public_key: string | null }>()
    : null;
  if (!r) throw new HttpError("not_found", 404, "No request matches that code");
  await env.DB.prepare("DELETE FROM approval_lookup_failures WHERE id = ?").bind(mine!.id).run();
  return json({
    requestId: r.id,
    deviceName: r.device_name,
    devicePlatform: r.device_platform,
    city: r.city,
    country: r.country,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    publicKey: r.public_key,
    ...(r.kem_public_key ? { kemPublicKey: r.kem_public_key } : {}),
  });
}

async function pendingFor(env: Env, id: string, userId: string) {
  const r = await env.DB.prepare(
    "SELECT id, device_name, device_platform, country, kem_public_key FROM approvals WHERE id = ? AND user_id = ? AND status = 'pending' AND expires_at > ?",
  )
    .bind(id, userId, new Date().toISOString())
    .first<{ id: string; device_name: string; device_platform: string; country: string | null; kem_public_key: string | null }>();
  if (!r) throw notFound();
  return r;
}

const pendingGuard = (env: Env, id: string, nowIso: string) =>
  env.DB.prepare(
    "INSERT INTO quota_guard (ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM approvals WHERE id = ? AND status = 'pending' AND expires_at > ?)",
  ).bind(id, nowIso);

async function approve(req: Request, env: Env, id: string): Promise<Response> {
  const a = await authenticate(req, env);
  const b = obj(await readJSON(req), "body");
  const approverPublicKey = await parsePublicKey(b.approverPublicKey, "approverPublicKey");
  if (typeof b.sealedPayload !== "string" || b.sealedPayload.length > 2048) throw invalid("Invalid sealedPayload");
  const sealedPayload = b64Field(b.sealedPayload, "sealedPayload");
  const sealedLen = atob(sealedPayload).length;
  if (sealedLen < SEALED_MIN || sealedLen > SEALED_MAX) throw invalid("Invalid sealedPayload");
  const kemCiphertext = parseKemField(b.kemCiphertext, "kemCiphertext", KEM_CIPHERTEXT_BYTES);
  const r = await pendingFor(env, id, a.userId);
  // A v2 seal needs the request's ML-KEM key: a ciphertext for a v1-only request can't be opened, so refuse it now.
  if (kemCiphertext && !r.kem_public_key) throw invalid("Invalid kemCiphertext");
  // The fresh check: password auth key or a passkey assertion, as for every password-gated route.
  await requireReauth(env, req, a.userId, b);
  // Approval is a sign-in: suspended accounts and full device lists are refused. Two-step is skipped.
  await assertCanSignIn(env, a.userId);

  const row = await env.DB.prepare("SELECT token_hash, expires_at FROM approvals WHERE id = ?").bind(id).first<{ token_hash: string; expires_at: string }>();
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  const expiresAt = new Date(Math.max(Date.parse(row!.expires_at), now + HANDOVER_GRACE_MS)).toISOString();
  const deviceId = crypto.randomUUID();
  try {
    await env.DB.batch([
      pendingGuard(env, id, nowIso),
      env.DB.prepare(
        `UPDATE approvals SET status = 'approved', device_id = ?, approver_device_id = ?, sealed_payload = ?, approver_public_key = ?,
           kem_ciphertext = ?, approved_at = ?, expires_at = ? WHERE id = ?`,
      ).bind(deviceId, a.deviceId, sealedPayload, approverPublicKey, kemCiphertext, nowIso, expiresAt, id),
      ...sessionStatements(env, a.userId, deviceId, row!.token_hash, { name: r.device_name, platform: r.device_platform }, nowIso),
    ]);
  } catch (e) {
    if (isGuardFailure(e)) throw notFound();
    throw e;
  }
  return json({ requestId: id, deviceId });
}

async function deny(req: Request, env: Env, id: string): Promise<Response> {
  const a = await authenticate(req, env);
  const r = await pendingFor(env, id, a.userId);
  const nowIso = new Date().toISOString();
  try {
    await env.DB.batch([
      pendingGuard(env, id, nowIso),
      env.DB.prepare("UPDATE approvals SET status = 'denied' WHERE id = ?").bind(id),
    ]);
  } catch (e) {
    if (isGuardFailure(e)) throw notFound();
    throw e;
  }
  return new Response(null, { status: 204 });
}

/** Returns null when the route is not an approval route. */
export async function approvalRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  if (m === "POST" && pathname === "/v1/approvals") return start(req, env);
  if (m === "POST" && pathname === "/v1/approvals/lookup") return lookup(req, env);
  const pm = /^\/v1\/approvals\/([^/]+)(?:\/(approve|deny))?$/.exec(pathname);
  if (!pm) return null;
  const id = pm[1];
  if (!ID_RE.test(id)) {
    if ((m === "GET" && !pm[2]) || (m === "POST" && pm[2])) throw notFound();
    return null;
  }
  if (m === "GET" && !pm[2]) return poll(req, env, id);
  if (m === "POST" && pm[2] === "approve") return approve(req, env, id);
  if (m === "POST" && pm[2] === "deny") return deny(req, env, id);
  return null;
}
