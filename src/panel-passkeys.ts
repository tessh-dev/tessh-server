// Passkeys for the owner panel only: made in a browser on this server's own address, they sign the owner in to
// /admin and nothing else. Separate from the app passkeys (passkeys.ts, RP ID tessh.dev): no PRF, never any vault
// key. The RP ID is the hostname of the panel's address (originFor) and the only accepted origin is that address, so
// they need https and a domain name (WebAuthn allows no IP address; plain http only on localhost). A passkey made
// for one address stops working when the address changes. Challenges are plain random ones (webauthn_challenges,
// single use, 5 minutes). User verification is required, so a passkey sign-in stands in for two-step.
import { HttpError, clientIP, json, limitKey } from "./http.ts";
import type { Env } from "./index.ts";
import { confirmOwner, createOwnerSession, reserve } from "./owner.ts";
import { auditStatement } from "./panel-requests.ts";
import { bytesFromB64url, consumeChallenge, issueChallenge, limitByIp } from "./passkeys.ts";
import { originFor } from "./settings.ts";
import { b64url, fromB64url, verifyAssertion, verifyRegistration } from "./webauthn.ts";
import { browserName } from "./web/panel-views.ts";
import { encodeBase64, decodeBase64 } from "./auth.ts";

/** Passkeys one owner can hold for the panel. */
export const PANEL_PASSKEY_MAX = 10;
/** Adding a passkey needs a sign-in this recent, or the password again. */
export const FRESH_SIGN_IN_MS = 10 * 60_000;
const CRED_ID_RE = /^[A-Za-z0-9_-]{1,1400}$/;

const unavailable = () =>
  new HttpError("passkeys_unavailable", 404, "Passkeys need the panel on an https address with a domain name");
const badChallenge = () => new HttpError("invalid_challenge", 400, "That passkey request expired. Try again.");
const badPasskey = () => new HttpError("invalid_passkey", 400, "That passkey didn't work. Try again.");
const refused = () => new HttpError("invalid_credentials", 401, "That passkey can't sign in here");

export interface PanelPasskey {
  id: string;
  name: string;
  createdAt: string;
  lastUsedAt: string | null;
}

/**
 * The relying party for this request: the panel address's origin and hostname, or null when WebAuthn can't be used
 * there (an IP address, or plain http anywhere but localhost).
 */
export function panelRelyingParty(req: Request, env: Env): { origin: string; rpId: string } | null {
  let u: URL;
  try {
    u = new URL(originFor(req, env));
  } catch {
    return null;
  }
  const host = u.hostname;
  if (!host || host.startsWith("[") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return null;
  if (u.protocol !== "https:" && !(u.protocol === "http:" && host === "localhost")) return null;
  return { origin: u.origin, rpId: host };
}

function requireRelyingParty(req: Request, env: Env) {
  const rp = panelRelyingParty(req, env);
  if (!rp) throw unavailable();
  return rp;
}

/** The owner's Tessh account, or null when there is none (a legacy admin login has no passkeys). */
async function ownerAccount(env: Env): Promise<{ id: string; email: string } | null> {
  const id = env.SETTINGS.ownerUserId;
  if (!id) return null;
  return env.DB.prepare("SELECT id, email FROM users WHERE id = ?").bind(id).first<{ id: string; email: string }>();
}

/** The WebAuthn user handle for the owner's panel passkeys: fixed per account, and not the account id itself. */
async function userHandle(userId: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`tessh panel passkey v1:${userId}`)));
  return b64url(h.slice(0, 16));
}

/** The owner's panel passkeys for this address, oldest first. */
export async function listPanelPasskeys(env: Env, req: Request): Promise<PanelPasskey[]> {
  const rp = panelRelyingParty(req, env);
  const owner = env.SETTINGS.ownerUserId;
  if (!rp || !owner) return [];
  const { results } = await env.DB.prepare(
    "SELECT id, name, created_at, last_used_at FROM panel_passkeys WHERE user_id = ? AND rp_id = ? ORDER BY created_at, id",
  )
    .bind(owner, rp.rpId)
    .all<{ id: string; name: string; created_at: string; last_used_at: string | null }>();
  return results.map((r) => ({ id: r.id, name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at }));
}

/** Whether the login page should offer "Sign in with a passkey". */
export async function canSignInWithPasskey(env: Env, req: Request): Promise<boolean> {
  return (await listPanelPasskeys(env, req)).length > 0;
}

// ---- Adding one (owner session) ----

/**
 * The options for `navigator.credentials.create`. Needs a sign-in from the last 10 minutes, or the master password
 * (and two-step code) again in `b`. Existing passkeys are excluded; at most PANEL_PASSKEY_MAX.
 */
export async function panelRegisterOptions(env: Env, req: Request, sessionCreatedAt: string, b: Record<string, unknown>): Promise<Response> {
  const rp = requireRelyingParty(req, env);
  const owner = await ownerAccount(env);
  if (!owner) throw new HttpError("not_found", 404, "Make your Tessh account first");
  if (b.authKey !== undefined) await confirmOwner(env, req, { authKey: b.authKey, code: b.code });
  else if (!(Date.now() - Date.parse(sessionCreatedAt) < FRESH_SIGN_IN_MS)) {
    throw new HttpError("reauth_required", 403, "Adding a passkey needs a recent sign-in. Reload this page to confirm it's you.");
  }
  const { results } = await env.DB.prepare("SELECT id FROM panel_passkeys WHERE user_id = ? AND rp_id = ? ORDER BY created_at, id")
    .bind(owner.id, rp.rpId)
    .all<{ id: string }>();
  if (results.length >= PANEL_PASSKEY_MAX) throw new HttpError("passkey_limit", 409, `You can have up to ${PANEL_PASSKEY_MAX} passkeys here. Remove one first.`);
  const c = await issueChallenge(env, "panel_register", { userId: owner.id });
  return json({
    challengeId: c.challengeId,
    challenge: c.nonce,
    rpId: rp.rpId,
    rpName: env.SETTINGS.name,
    user: { id: await userHandle(owner.id), name: owner.email, displayName: owner.email },
    excludeCredentials: results.map((r) => r.id),
  });
}

/** Checks the new passkey against the challenge, then keeps it for the owner. */
export async function panelRegister(env: Env, req: Request, actor: string, b: Record<string, unknown>): Promise<Response> {
  const rp = requireRelyingParty(req, env);
  const ch = await consumeChallenge(env, b.challengeId, "panel_register");
  const owner = await ownerAccount(env);
  if (!ch || !owner || ch.user_id !== owner.id) throw badChallenge();
  const cred = b.credential && typeof b.credential === "object" ? (b.credential as Record<string, unknown>) : {};
  const clientDataJSON = bytesFromB64url(cred.clientDataJSON);
  const attestationObject = bytesFromB64url(cred.attestationObject);
  if (!clientDataJSON || !attestationObject || typeof cred.id !== "string") throw badPasskey();
  let verified;
  try {
    verified = await verifyRegistration({ clientDataJSON, attestationObject, expectedChallenge: fromB64url(ch.nonce), rpId: rp.rpId, origins: [rp.origin] });
  } catch {
    throw badPasskey();
  }
  const id = b64url(verified.credentialId);
  if (cred.id !== id) throw badPasskey();
  const name = browserName(req.headers.get("user-agent") ?? "");
  const now = new Date().toISOString();
  let added;
  try {
    // The cap again, in the insert itself, so two adds at once can't pass it.
    added = await env.DB.prepare(
      `INSERT INTO panel_passkeys (id, user_id, rp_id, public_key, sign_count, name, created_at, last_used_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, NULL WHERE (SELECT COUNT(*) FROM panel_passkeys WHERE user_id = ? AND rp_id = ?) < ?`,
    )
      .bind(id, owner.id, rp.rpId, encodeBase64(verified.publicKey), verified.signCount, name, now, owner.id, rp.rpId, PANEL_PASSKEY_MAX)
      .run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) throw new HttpError("invalid_passkey", 409, "That passkey is already added");
    throw e;
  }
  if (added.meta.changes !== 1) throw new HttpError("passkey_limit", 409, `You can have up to ${PANEL_PASSKEY_MAX} passkeys here. Remove one first.`);
  await auditStatement(env, actor, "panel_passkey_add", { name }).run();
  return json({ passkey: { id, name, createdAt: now, lastUsedAt: null } satisfies PanelPasskey }, 201);
}

/** Removes one of the owner's panel passkeys. */
export async function removePanelPasskey(env: Env, actor: string, id: string): Promise<Response> {
  const owner = env.SETTINGS.ownerUserId;
  const notFound = () => new HttpError("not_found", 404, "Passkey not found");
  if (!owner || !CRED_ID_RE.test(id)) throw notFound();
  const row = await env.DB.prepare("DELETE FROM panel_passkeys WHERE id = ? AND user_id = ? RETURNING name").bind(id, owner).first<{ name: string }>();
  if (!row) throw notFound();
  await auditStatement(env, actor, "panel_passkey_remove", { name: row.name }).run();
  return json({ ok: true });
}

// ---- Signing in (no session) ----

/** The options for `navigator.credentials.get`: a discoverable credential, so nothing about the owner is listed. */
export async function panelLoginOptions(env: Env, req: Request): Promise<Response> {
  const rp = requireRelyingParty(req, env);
  limitByIp(req);
  const c = await issueChallenge(env, "panel_login");
  return json({ challengeId: c.challengeId, challenge: c.nonce, rpId: rp.rpId });
}

/**
 * Checks an assertion against one of the current owner's passkeys for this address, then starts a panel session as a
 * password sign-in does. A failure counts against the address like a wrong password.
 */
export async function panelLogin(env: Env, req: Request, b: Record<string, unknown>): Promise<Response> {
  const rp = requireRelyingParty(req, env);
  const ch = await consumeChallenge(env, b.challengeId, "panel_login");
  if (!ch) throw badChallenge();
  const refund = reserve(limitKey(clientIP(req)));
  let ok = false;
  try {
    const cred = b.credential && typeof b.credential === "object" ? (b.credential as Record<string, unknown>) : {};
    const clientDataJSON = bytesFromB64url(cred.clientDataJSON);
    const authenticatorData = bytesFromB64url(cred.authenticatorData);
    const signature = bytesFromB64url(cred.signature);
    if (!clientDataJSON || !authenticatorData || !signature || typeof cred.id !== "string" || !CRED_ID_RE.test(cred.id)) throw refused();
    const owner = await ownerAccount(env);
    if (!owner) throw refused();
    const pk = await env.DB.prepare("SELECT public_key, sign_count FROM panel_passkeys WHERE id = ? AND user_id = ? AND rp_id = ?")
      .bind(cred.id, owner.id, rp.rpId)
      .first<{ public_key: string; sign_count: number }>();
    if (!pk) throw refused();
    // A discoverable credential returns its user handle: it must be the owner's.
    if (cred.userHandle !== undefined && cred.userHandle !== null && cred.userHandle !== "" && cred.userHandle !== (await userHandle(owner.id))) throw refused();
    let signCount: number;
    try {
      ({ signCount } = await verifyAssertion({
        clientDataJSON,
        authenticatorData,
        signature,
        publicKey: decodeBase64(pk.public_key)!,
        expectedChallenge: fromB64url(ch.nonce),
        rpId: rp.rpId,
        origins: [rp.origin],
        storedSignCount: pk.sign_count,
      }));
    } catch {
      throw refused();
    }
    const now = new Date().toISOString();
    // Only if the count is still the one checked against, so two sign-ins with one assertion can't both pass.
    const bumped = await env.DB.prepare("UPDATE panel_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ? AND sign_count = ?")
      .bind(signCount, now, cred.id, pk.sign_count)
      .run();
    if (bumped.meta.changes !== 1) throw refused();
    const cookie = await createOwnerSession(env, req);
    await env.DB.batch([
      // As a password sign-in does: the older admin login, if this server still had one, stops working now.
      env.DB.prepare("DELETE FROM owner"),
      auditStatement(env, owner.email, "panel_passkey_login", { browser: browserName(req.headers.get("user-agent") ?? "") }),
    ]);
    ok = true;
    return json({ ok: true }, 200, { "set-cookie": cookie });
  } finally {
    if (ok) refund();
  }
}
