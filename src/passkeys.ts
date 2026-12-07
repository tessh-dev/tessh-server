// Passkey sign-up and sign-in (WebAuthn, ES256). A passkey-only account keeps '' in users.auth_hash, salt, kdf and
// wrapped_vault_key; its vault key is sealed under the passkey (passkeys.wrapped_vault_key). The challenge is bound to
// this server's address (originFor), so a sign-in made for another server can't be replayed here.
import { accountView, b64Field, beginSignUp, finishSignUp, invalid, normaliseEmail, obj, parseDevice, requireAuthKey, sessionStatements, signUpStatements } from "./accounts.ts";
import { authenticate, decodeBase64, encodeBase64, isGuardFailure, newToken, sha256Hex } from "./auth.ts";
import { HttpError, clientIP, json, limitKey, readJSON } from "./http.ts";
import type { Env } from "./index.ts";
import { invalidInvite } from "./invites.ts";
import { assertCanSignIn } from "./limits.ts";
import { originFor } from "./settings.ts";
import { PASSKEY_ORIGINS, PASSKEY_RP_ID, b64url, boundChallenge, fromB64url, verifyAssertion, verifyRegistration } from "./webauthn.ts";

const CHALLENGE_TTL_MS = 5 * 60_000;
const NAME_MAX = 64;
const RATE_LIMIT = 20;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_TRACKED = 10_000;

const badChallenge = () => new HttpError("invalid_challenge", 400, "Invalid or expired challenge");
const badPasskey = (msg = "Invalid passkey") => new HttpError("invalid_passkey", 400, msg);
const badLogin = () => new HttpError("invalid_credentials", 401, "Invalid credentials");

const hits = new Map<string, { count: number; since: number }>();
export const resetPasskeyLimits = (): void => hits.clear();

/** Unauthenticated routes that write a row per call: 20 per minute per address. Skipped outside the HTTP server (no address). */
export function limitByIp(req: Request): void {
  const ip = clientIP(req);
  if (ip === "unknown") return;
  const key = limitKey(ip);
  const now = Date.now();
  const h = hits.get(key);
  if (h && now - h.since <= RATE_WINDOW_MS) {
    if (++h.count > RATE_LIMIT) throw new HttpError("rate_limited", 429, "Too many requests, try again in a minute");
    return;
  }
  // Expired windows are swept only when the map is full, so a call is O(1) otherwise.
  if (hits.size >= RATE_MAX_TRACKED) for (const [k, x] of hits) if (now - x.since > RATE_WINDOW_MS) hits.delete(k);
  while (hits.size >= RATE_MAX_TRACKED) hits.delete(hits.keys().next().value as string);
  hits.set(key, { count: 1, since: now });
}

export interface Challenge {
  id: string;
  user_id: string | null;
  purpose: string;
  nonce: string;
  user_handle: string | null;
  email: string | null;
  expires_at: string;
}

export type ChallengePurpose = "register" | "login" | "reauth" | "panel_register" | "panel_login";

export async function issueChallenge(env: Env, purpose: ChallengePurpose, extra: { userId?: string; userHandle?: string; email?: string } = {}) {
  const id = crypto.randomUUID();
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  // Bounded, per purpose, so a call never sweeps the whole table.
  await env.DB.prepare(
    "DELETE FROM webauthn_challenges WHERE id IN (SELECT id FROM webauthn_challenges WHERE purpose = ? AND expires_at < ? LIMIT 20)",
  )
    .bind(purpose, new Date(now).toISOString())
    .run();
  await env.DB.prepare(
    "INSERT INTO webauthn_challenges (id, user_id, purpose, nonce, user_handle, email, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(id, extra.userId ?? null, purpose, nonce, extra.userHandle ?? null, extra.email ?? null, new Date(now + CHALLENGE_TTL_MS).toISOString())
    .run();
  return { challengeId: id, nonce, rpId: PASSKEY_RP_ID };
}

/** Single use: the row is gone before anything is verified, so a failed attempt cannot be retried. */
export async function consumeChallenge(env: Env, id: unknown, purpose: ChallengePurpose): Promise<Challenge | null> {
  if (typeof id !== "string" || id.length > 64) return null;
  const c = await env.DB.prepare("DELETE FROM webauthn_challenges WHERE id = ? RETURNING id, user_id, purpose, nonce, user_handle, email, expires_at")
    .bind(id)
    .first<Challenge>();
  if (!c || c.purpose !== purpose || c.expires_at <= new Date().toISOString()) return null;
  return c;
}

/** Strict base64url (no padding), decoded; null when it is not. */
export function bytesFromB64url(v: unknown, max = 8192): Uint8Array | null {
  if (typeof v !== "string" || v.length > max || !/^[A-Za-z0-9_-]*$/.test(v)) return null;
  try {
    return fromB64url(v);
  } catch {
    return null;
  }
}

/** The challenge as this server binds it: to its own address (PUBLIC_URL, else the request's), never the client's claim. */
const expectedChallenge = (req: Request, env: Env, c: Challenge) => boundChallenge(originFor(req, env), fromB64url(c.nonce));

function passkeyName(v: unknown): string {
  if (typeof v !== "string" || v.trim().length < 1 || v.length > NAME_MAX) throw invalid("Invalid name");
  return v.trim();
}

async function registerOptions(req: Request, env: Env): Promise<Response> {
  const b = obj(await readJSON(req), "body");
  if (req.headers.has("authorization")) {
    // Add a passkey to the signed-in account.
    const a = await authenticate(req, env);
    const u = await env.DB.prepare("SELECT email, passkey_user_handle FROM users WHERE id = ?").bind(a.userId).first<{ email: string; passkey_user_handle: string | null }>();
    if (!u) throw new HttpError("unauthorized", 401, "Missing or invalid token");
    // Persisted now, atomically, so two concurrent calls on a fresh account agree on one handle.
    const minted = await env.DB.prepare("UPDATE users SET passkey_user_handle = COALESCE(passkey_user_handle, ?) WHERE id = ? RETURNING passkey_user_handle")
      .bind(b64url(crypto.getRandomValues(new Uint8Array(16))), a.userId)
      .first<{ passkey_user_handle: string }>();
    const handle = minted?.passkey_user_handle ?? u.passkey_user_handle!;
    const { results } = await env.DB.prepare("SELECT id FROM passkeys WHERE user_id = ? ORDER BY created_at, id").bind(a.userId).all<{ id: string }>();
    const c = await issueChallenge(env, "register", { userId: a.userId, userHandle: handle });
    return json({ ...c, userHandle: handle, userName: u.email, excludeCredentials: results.map((r) => r.id) });
  }
  limitByIp(req);
  const email = normaliseEmail(b.email);
  // The same rules as /v1/register, so the person learns now (not after the passkey prompt) that they can't sign up.
  // The setup code is only checked here; it is claimed when the account is made.
  beginSignUp(req, env, b.invite).undo();
  if (await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first()) {
    throw new HttpError("email_taken", 409, "Email already registered");
  }
  const handle = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const c = await issueChallenge(env, "register", { email, userHandle: handle });
  return json({ ...c, userHandle: handle, userName: email, excludeCredentials: [] });
}

async function register(req: Request, env: Env): Promise<Response> {
  const b = obj(await readJSON(req), "body");
  const cred = obj(b.credential, "credential");
  const name = passkeyName(b.name);
  const wrapped = b64Field(b.wrappedVaultKey, "wrappedVaultKey");

  const ch = await consumeChallenge(env, b.challengeId, "register");
  if (!ch) throw badChallenge();
  const newAccount = ch.user_id === null;
  if (newAccount && !ch.email) throw badChallenge();
  // Add path: the bearer must be the account the challenge was issued for.
  if (!newAccount) {
    const a = await authenticate(req, env);
    if (a.userId !== ch.user_id) throw badChallenge();
    await requireReauth(env, req, a.userId, b);
  }
  let acct: ReturnType<typeof parseAccount> | null = null;
  if (newAccount) acct = parseAccount(b.account);

  const clientDataJSON = bytesFromB64url(cred.clientDataJSON);
  const attestationObject = bytesFromB64url(cred.attestationObject);
  if (!clientDataJSON || !attestationObject || typeof cred.id !== "string") throw badPasskey();
  let verified;
  try {
    verified = await verifyRegistration({ clientDataJSON, attestationObject, expectedChallenge: await expectedChallenge(req, env, ch), rpId: PASSKEY_RP_ID, origins: PASSKEY_ORIGINS });
  } catch {
    // WebAuthnError, or anything malformed input can raise in decoding or key import.
    throw badPasskey();
  }
  const credId = b64url(verified.credentialId);
  if (cred.id !== credId) throw badPasskey();
  const publicKey = encodeBase64(verified.publicKey);
  const now = new Date().toISOString();
  const insertPasskey = (userId: string) =>
    env.DB.prepare(
      "INSERT INTO passkeys (id, user_id, public_key, sign_count, name, wrapped_vault_key, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
    ).bind(credId, userId, publicKey, verified.signCount, name, wrapped, now);

  if (!newAccount) {
    const userId = ch.user_id!;
    try {
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET passkey_user_handle = COALESCE(passkey_user_handle, ?) WHERE id = ?").bind(ch.user_handle, userId),
        insertPasskey(userId),
      ]);
    } catch (e) {
      if (String(e).includes("UNIQUE")) throw badPasskey("Passkey already registered");
      throw e;
    }
    return json({ passkey: { id: credId, name, createdAt: now, lastUsedAt: null } }, 201);
  }

  const a = acct!;
  // The same sign-up rules as /v1/register (invite, closed server, setup code), checked again now.
  const begun = beginSignUp(req, env, b.invite);
  const userId = crypto.randomUUID();
  const deviceId = crypto.randomUUID();
  const token = newToken();
  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users (id, email, auth_hash, salt, kdf, wrapped_vault_key, encrypted_signing_key, signer_public_key,
           recovery_hash, wrapped_vault_key_recovery, recovery_created_at, created_at, passkey_user_handle)
         VALUES (?, ?, '', '', '', '', ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(userId, ch.email, a.encryptedSigningKey, a.signerPublicKey, await sha256Hex(a.recoveryAuthKey), a.wrappedVaultKeyRecovery, now, now, ch.user_handle),
      ...signUpStatements(env, begun.signUp, userId, now),
      insertPasskey(userId),
      ...sessionStatements(env, userId, deviceId, await sha256Hex(token), a.device, now),
    ]);
  } catch (e) {
    begun.undo();
    if (isGuardFailure(e)) {
      begun.failed(invalidInvite());
      throw invalidInvite();
    }
    const m = String(e);
    if (m.includes("users.email")) throw new HttpError("email_taken", 409, "Email already registered");
    if (m.includes("passkeys.id")) throw badPasskey("Passkey already registered");
    throw e;
  }
  finishSignUp(env, req, begun.signUp, userId);
  return json({ token, deviceId, account: await accountView(env, userId) }, 201);
}

function parseAccount(v: unknown) {
  const a = obj(v, "account");
  const encryptedSigningKey = b64Field(a.encryptedSigningKey, "encryptedSigningKey");
  if (typeof a.signerPublicKey !== "string" || !/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/.test(a.signerPublicKey)) {
    throw invalid("Invalid signerPublicKey");
  }
  const recoveryAuthKey = decodeBase64(b64Field(a.recoveryAuthKey, "recoveryAuthKey", 32))!;
  const wrappedVaultKeyRecovery = b64Field(a.wrappedVaultKeyRecovery, "wrappedVaultKeyRecovery");
  return { encryptedSigningKey, signerPublicKey: a.signerPublicKey, recoveryAuthKey, wrappedVaultKeyRecovery, device: parseDevice(a.device) };
}

async function loginOptions(req: Request, env: Env): Promise<Response> {
  limitByIp(req);
  return json(await issueChallenge(env, "login"));
}

async function login(req: Request, env: Env): Promise<Response> {
  const b = obj(await readJSON(req), "body");
  const device = parseDevice(b.device);
  const ch = await consumeChallenge(env, b.challengeId, "login");
  let cred: Record<string, unknown>;
  try {
    cred = obj(b.credential, "credential");
  } catch {
    throw badLogin();
  }
  if (!ch || typeof cred.id !== "string" || cred.id.length > 1400) throw badLogin();
  const clientDataJSON = bytesFromB64url(cred.clientDataJSON);
  const authenticatorData = bytesFromB64url(cred.authenticatorData);
  const signature = bytesFromB64url(cred.signature);
  if (!clientDataJSON || !authenticatorData || !signature) throw badLogin();

  const p = await env.DB.prepare(
    `SELECT p.id, p.user_id, p.public_key, p.sign_count, p.wrapped_vault_key, u.passkey_user_handle,
            u.encrypted_signing_key, u.signer_public_key
       FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.id = ?`,
  )
    .bind(cred.id)
    .first<{
      id: string; user_id: string; public_key: string; sign_count: number; wrapped_vault_key: string;
      passkey_user_handle: string | null; encrypted_signing_key: string; signer_public_key: string;
    }>();
  const publicKey = p ? decodeBase64(p.public_key) : null;
  if (!p || !publicKey) throw badLogin();
  // Discoverable credentials send the user handle back; when one is sent it must be this account's.
  if (typeof cred.userHandle === "string" && cred.userHandle !== "" && cred.userHandle !== p.passkey_user_handle) throw badLogin();

  let signCount: number;
  try {
    ({ signCount } = await verifyAssertion({
      clientDataJSON, authenticatorData, signature, publicKey,
      expectedChallenge: await expectedChallenge(req, env, ch), rpId: PASSKEY_RP_ID, origins: PASSKEY_ORIGINS, storedSignCount: p.sign_count,
    }));
  } catch {
    throw badLogin();
  }

  // Passkey sign-in is its own strong factor: two-step (TOTP) is skipped.
  await assertCanSignIn(env, p.user_id);
  const deviceId = crypto.randomUUID();
  const token = newToken();
  const now = new Date().toISOString();
  try {
    await env.DB.batch([
      // Aborts the batch if another sign-in with this passkey advanced the counter first.
      env.DB.prepare("INSERT INTO quota_guard (ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM passkeys WHERE id = ? AND sign_count = ?)").bind(p.id, p.sign_count),
      env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").bind(signCount, now, p.id),
      ...sessionStatements(env, p.user_id, deviceId, await sha256Hex(token), device, now),
    ]);
  } catch (e) {
    if (isGuardFailure(e)) throw badLogin();
    throw e;
  }
  return json({
    token,
    deviceId,
    wrappedVaultKey: p.wrapped_vault_key,
    encryptedSigningKey: p.encrypted_signing_key,
    signerPublicKey: p.signer_public_key,
    account: await accountView(env, p.user_id),
  });
}

/**
 * Proves the signed-in person is present: the account password's auth key at `body[field]`, or a passkey
 * assertion at `body.passkey` over a `reauth` challenge issued to this user. Every passkey failure is the
 * same 401. Password proof keeps requireAuthKey's behaviour, rate limit included.
 */
export async function requireReauth(env: Env, req: Request, userId: string, body: Record<string, unknown>, field = "authKey"): Promise<void> {
  if (body.passkey === undefined) return requireAuthKey(env, userId, body[field]);
  let p: Record<string, unknown>;
  let cred: Record<string, unknown>;
  try {
    p = obj(body.passkey, "passkey");
    cred = obj(p.credential, "credential");
  } catch {
    throw badLogin();
  }
  const ch = await consumeChallenge(env, p.challengeId, "reauth");
  if (!ch || ch.user_id !== userId || typeof cred.id !== "string" || cred.id.length > 1400) throw badLogin();
  const clientDataJSON = bytesFromB64url(cred.clientDataJSON);
  const authenticatorData = bytesFromB64url(cred.authenticatorData);
  const signature = bytesFromB64url(cred.signature);
  if (!clientDataJSON || !authenticatorData || !signature) throw badLogin();
  const k = await env.DB.prepare("SELECT id, public_key, sign_count FROM passkeys WHERE id = ? AND user_id = ?")
    .bind(cred.id, userId)
    .first<{ id: string; public_key: string; sign_count: number }>();
  const publicKey = k ? decodeBase64(k.public_key) : null;
  if (!k || !publicKey) throw badLogin();
  let signCount: number;
  try {
    ({ signCount } = await verifyAssertion({
      clientDataJSON, authenticatorData, signature, publicKey,
      expectedChallenge: await expectedChallenge(req, env, ch), rpId: PASSKEY_RP_ID, origins: PASSKEY_ORIGINS, storedSignCount: k.sign_count,
    }));
  } catch {
    throw badLogin();
  }
  try {
    await env.DB.batch([
      env.DB.prepare("INSERT INTO quota_guard (ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM passkeys WHERE id = ? AND sign_count = ?)").bind(k.id, k.sign_count),
      env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").bind(signCount, new Date().toISOString(), k.id),
    ]);
  } catch (e) {
    if (isGuardFailure(e)) throw badLogin();
    throw e;
  }
}

async function reauthOptions(req: Request, env: Env): Promise<Response> {
  const a = await authenticate(req, env);
  const { results } = await env.DB.prepare("SELECT id FROM passkeys WHERE user_id = ? ORDER BY created_at, id").bind(a.userId).all<{ id: string }>();
  const c = await issueChallenge(env, "reauth", { userId: a.userId });
  return json({ ...c, allowCredentials: results.map((r) => r.id) });
}

interface PasskeyRow { id: string; name: string; created_at: string; last_used_at: string | null }
const view = (r: PasskeyRow) => ({ id: r.id, name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at });

async function listPasskeys(req: Request, env: Env): Promise<Response> {
  const a = await authenticate(req, env);
  const { results } = await env.DB.prepare("SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at, id")
    .bind(a.userId)
    .all<PasskeyRow>();
  return json({ passkeys: results.map(view) });
}

async function renamePasskey(req: Request, env: Env, id: string): Promise<Response> {
  const a = await authenticate(req, env);
  const name = passkeyName(obj(await readJSON(req), "body").name);
  const r = await env.DB.prepare("UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ? RETURNING id, name, created_at, last_used_at")
    .bind(name, id, a.userId)
    .first<PasskeyRow>();
  if (!r) throw new HttpError("not_found", 404, "Passkey not found");
  return json(view(r));
}

// Holds for every account, the owner's included: nobody can remove their last way in.
const lastWay = () => new HttpError("last_sign_in_method", 409, "That is the only way to sign in to this account");

async function deletePasskey(req: Request, env: Env, id: string): Promise<Response> {
  const a = await authenticate(req, env);
  await requireReauth(env, req, a.userId, obj(await readJSON(req), "body"));
  if (!(await env.DB.prepare("SELECT 1 FROM passkeys WHERE id = ? AND user_id = ?").bind(id, a.userId).first())) {
    throw new HttpError("not_found", 404, "Passkey not found");
  }
  // One statement, so the last way in cannot be removed by two racing deletes.
  const r = await env.DB.prepare(
    `DELETE FROM passkeys WHERE id = ? AND user_id = ?
       AND ((SELECT auth_hash FROM users WHERE id = ?) != '' OR (SELECT COUNT(*) FROM passkeys WHERE user_id = ?) > 1)`,
  )
    .bind(id, a.userId, a.userId, a.userId)
    .run();
  if (!r.meta.changes) throw lastWay();
  return new Response(null, { status: 204 });
}

/** Drops the master password. Passkeys stay; other devices' sessions are untouched. */
async function removePassword(req: Request, env: Env): Promise<Response> {
  const a = await authenticate(req, env);
  await requireReauth(env, req, a.userId, obj(await readJSON(req), "body"));
  // One batch: a pending password sign-in cannot complete between the update and the challenge cleanup.
  const [r] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE users SET auth_hash = '', salt = '', kdf = '', wrapped_vault_key = ''
        WHERE id = ? AND EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?)`,
    ).bind(a.userId, a.userId),
    env.DB.prepare("DELETE FROM login_challenges WHERE user_id = ? AND (SELECT auth_hash FROM users WHERE id = ?) = ''").bind(a.userId, a.userId),
  ]);
  if (!r.meta.changes) throw lastWay();
  return new Response(null, { status: 204 });
}

/** Returns null when the route is not a passkey route. */
export async function passkeyRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  if (m === "DELETE" && pathname === "/v1/account/password") return removePassword(req, env);
  if (m === "GET" && pathname === "/v1/passkeys") return listPasskeys(req, env);
  const pm = /^\/v1\/passkeys\/([A-Za-z0-9_-]{1,1400})$/.exec(pathname);
  if (pm && m === "PATCH") return renamePasskey(req, env, pm[1]);
  if (pm && m === "DELETE") return deletePasskey(req, env, pm[1]);
  if (m !== "POST") return null;
  if (pathname === "/v1/passkeys/reauth/options") return reauthOptions(req, env);
  if (pathname === "/v1/passkeys/register/options") return registerOptions(req, env);
  if (pathname === "/v1/passkeys/register") return register(req, env);
  if (pathname === "/v1/passkeys/login/options") return loginOptions(req, env);
  if (pathname === "/v1/passkeys/login") return login(req, env);
  return null;
}
