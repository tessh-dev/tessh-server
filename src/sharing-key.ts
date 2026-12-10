// The account's sharing key (spec/sync-protocol.md, Sharing > Sharing key). The server stores the sealed private
// half opaquely and the public record after checking its shape and the account's signature; it never sees key material.
import { authenticate } from "./auth.ts";
import { b64Field, invalid, obj } from "./accounts.ts";
import { ed25519Blob } from "./sshsig.ts";
import { HttpError, json, readJSON } from "./http.ts";
import type { Env } from "./index.ts";

const MAX_SEALED_CHARS = 4096;
const P256_LEN = 65;
const MLKEM_LEN = 1184;
const SIG_LABEL = new TextEncoder().encode("tessh/v1/sharing-key-record|");

export interface SharingColumns {
  encrypted_sharing_key: string | null;
  sharing_public_key: string | null;
  sharing_key_sig: string | null;
}

/** The sign-in fields: the stored three, or all null when there is no key or the stored record no longer parses. */
export function sharingKeyFields(u: SharingColumns) {
  if (!storedRecord(u.sharing_public_key)) return { encryptedSharingKey: null, sharingPublicKey: null, sharingKeySig: null };
  return {
    encryptedSharingKey: u.encrypted_sharing_key,
    sharingPublicKey: u.sharing_public_key,
    sharingKeySig: u.sharing_key_sig,
  };
}

const toB64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

/** Unpadded base64url of exactly `len` bytes that re-encodes to the same text; else null. */
function b64urlExact(v: unknown, len: number): Uint8Array | null {
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]+$/.test(v) || v.length % 4 === 1) return null;
  try {
    const bin = atob(v.replace(/-/g, "+").replace(/_/g, "/"));
    const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return out.length === len && toB64url(out) === v ? out : null;
  } catch {
    return null;
  }
}

/**
 * Parses a sharing key record that must be the canonical string (`{"mlkem":…,"p256":…,"v":1}`, `mlkem` omitted
 * when absent, no whitespace). The parse is defensive; the rebuild-and-compare is what refuses duplicate keys,
 * whitespace, key order and number or escape variants. Throws 400 otherwise.
 */
export function parseSharingRecord(canonical: string): { p256: Uint8Array; mlkem: Uint8Array | null } {
  const bad = () => invalid("Invalid sharingPublicKey");
  let o: unknown;
  try {
    o = JSON.parse(canonical);
  } catch {
    throw bad();
  }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw bad();
  const r = o as Record<string, unknown>;
  if (Object.keys(r).some((k) => k !== "mlkem" && k !== "p256" && k !== "v") || r.v !== 1) throw bad();
  const p256 = b64urlExact(r.p256, P256_LEN);
  if (!p256 || p256[0] !== 0x04) throw bad();
  let mlkem: Uint8Array | null = null;
  if ("mlkem" in r) {
    mlkem = b64urlExact(r.mlkem, MLKEM_LEN);
    if (!mlkem) throw bad();
  }
  const rebuilt = `{${mlkem ? `"mlkem":"${toB64url(mlkem)}",` : ""}"p256":"${toB64url(p256)}","v":1}`;
  if (rebuilt !== canonical) throw bad();
  return { p256, mlkem };
}

/**
 * The stored record, parsed; null when there is none. A stored record was validated on the way in, so one that no
 * longer parses is corruption: it is logged (one line, never its content) and treated as no key, so the account still
 * signs in and a client can publish again.
 */
function storedRecord(record: string | null): { p256: Uint8Array; mlkem: Uint8Array | null } | null {
  if (!record) return null;
  try {
    return parseSharingRecord(record);
  } catch {
    console.warn("sharing-key: stored record does not parse, treated as none");
    return null;
  }
}

/** `next` upgrades `prev` when `prev` has no ML-KEM key, `next` has one, and the P-256 keys are equal. */
export function isSharingUpgrade(oldCanonical: string, newCanonical: string): boolean {
  const o = parseSharingRecord(oldCanonical);
  const n = parseSharingRecord(newCanonical);
  return o.mlkem === null && n.mlkem !== null && o.p256.length === n.p256.length && o.p256.every((b, i) => b === n.p256[i]);
}

async function onCurve(p256: Uint8Array): Promise<boolean> {
  try {
    await crypto.subtle.importKey("raw", p256, { name: "ECDH", namedCurve: "P-256" }, false, []);
    return true;
  } catch {
    return false;
  }
}

async function signatureValid(signerLine: string, record: string, sig: Uint8Array): Promise<boolean> {
  const blob = ed25519Blob(signerLine);
  if (!blob) return false;
  try {
    const key = await crypto.subtle.importKey("raw", blob.slice(-32), { name: "Ed25519" }, false, ["verify"]);
    const body = new TextEncoder().encode(record);
    const msg = new Uint8Array(SIG_LABEL.length + body.length);
    msg.set(SIG_LABEL);
    msg.set(body, SIG_LABEL.length);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
  } catch {
    return false;
  }
}

const COLUMNS = "encrypted_sharing_key, sharing_public_key, sharing_key_sig";
const readColumns = (env: Env, userId: string) =>
  env.DB.prepare(`SELECT ${COLUMNS}, signer_public_key FROM users WHERE id = ?`).bind(userId).first<SharingColumns & { signer_public_key: string }>();

export async function getSharingKey(env: Env, userId: string): Promise<Response> {
  const u = await readColumns(env, userId);
  if (!u || !storedRecord(u.sharing_public_key)) throw new HttpError("not_found", 404, "No sharing key");
  return json(sharingKeyFields(u));
}

export async function putSharingKey(env: Env, userId: string, body: unknown): Promise<Response> {
  const b = obj(body, "body");
  const sealed = b64Field(b.encryptedSharingKey, "encryptedSharingKey");
  if (sealed.length > MAX_SEALED_CHARS) throw invalid("Invalid encryptedSharingKey");
  if (typeof b.sharingPublicKey !== "string") throw invalid("Invalid sharingPublicKey");
  const record = b.sharingPublicKey;
  const parsed = parseSharingRecord(record);
  if (!(await onCurve(parsed.p256))) throw invalid("Invalid sharingPublicKey");
  const sig = b64urlExact(b.sharingKeySig, 64);
  if (!sig) throw invalid("Invalid sharingKeySig");
  const sigText = b.sharingKeySig as string;

  const u = await readColumns(env, userId);
  if (!u) throw new HttpError("unauthorized", 401, "Missing or invalid token");
  if (!(await signatureValid(u.signer_public_key, record, sig))) throw new HttpError("bad_signature", 400, "Invalid sharingKeySig");

  const exists = () => new HttpError("sharing_key_exists", 409, "A different sharing key is already stored");
  // First write: one conditional UPDATE, so of two concurrent first writes exactly one lands.
  const first = await env.DB.prepare(
    `UPDATE users SET encrypted_sharing_key = ?, sharing_public_key = ?, sharing_key_sig = ? WHERE id = ? AND sharing_public_key IS NULL`,
  )
    .bind(sealed, record, sigText, userId)
    .run();
  if (first.meta.changes === 1) return json({ encryptedSharingKey: sealed, sharingPublicKey: record, sharingKeySig: sigText });

  // A write that lost a race may still be a parallel retry of the same record: first write wins, 200 with what is stored.
  const resolve = async (): Promise<Response> => {
    const now = await readColumns(env, userId);
    if (now?.sharing_public_key === record) return json(sharingKeyFields(now));
    throw exists();
  };
  const stored = await readColumns(env, userId);
  if (!stored?.sharing_public_key) throw exists();
  if (stored.sharing_public_key === record) return json(sharingKeyFields(stored));
  // A stored record that no longer parses counts as no key: it is replaced like an upgrade, by the guarded UPDATE below.
  if (storedRecord(stored.sharing_public_key) && !isSharingUpgrade(stored.sharing_public_key, record)) throw exists();
  // Upgrade (or replacing an unparseable record): only if the record is still the one the decision was made on.
  const up = await env.DB.prepare(
    `UPDATE users SET encrypted_sharing_key = ?, sharing_public_key = ?, sharing_key_sig = ? WHERE id = ? AND sharing_public_key = ?`,
  )
    .bind(sealed, record, sigText, userId, stored.sharing_public_key)
    .run();
  if (up.meta.changes !== 1) return resolve();
  return json({ encryptedSharingKey: sealed, sharingPublicKey: record, sharingKeySig: sigText });
}

/** "none", "p256" or "hybrid", from the stored record ("none" for one that no longer parses). */
export function sharingKeyKind(record: string | null): "none" | "p256" | "hybrid" {
  const r = storedRecord(record);
  return !r ? "none" : r.mlkem ? "hybrid" : "p256";
}

export async function sharingKeyRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (pathname !== "/v1/account/sharing-key") return null;
  // Like /v1/account: a suspended account may read, but not write.
  if (req.method === "GET") return getSharingKey(env, (await authenticate(req, env, { allowSuspended: true })).userId);
  if (req.method === "PUT") {
    const a = await authenticate(req, env);
    return putSharingKey(env, a.userId, await readJSON(req));
  }
  return null;
}
