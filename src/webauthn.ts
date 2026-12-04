// In-house WebAuthn verification: ES256 only, attestation "none", UP and UV required.
import type { webcrypto } from "node:crypto";

type CryptoKey = webcrypto.CryptoKey;

export type WebAuthnErrorCode =
  | "bad_client_data" | "bad_challenge" | "bad_origin" | "bad_rp" | "no_user"
  | "bad_signature" | "bad_attestation" | "bad_algorithm" | "sign_count";

export class WebAuthnError extends Error {
  code: WebAuthnErrorCode;
  constructor(code: WebAuthnErrorCode, message?: string) {
    super(message ?? code);
    this.code = code;
    this.name = "WebAuthnError";
  }
}

/** The relying party ID every passkey is bound to. Fixed: self-hosted servers share Tessh's RP ID. */
export const PASSKEY_RP_ID = "tessh.dev";

/** The `clientDataJSON` origins a passkey may name. Fixed; not a setting. */
export const PASSKEY_ORIGINS: readonly string[] = ["https://tessh.dev"];

const enc = new TextEncoder();

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const sha256 = async (d: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", d));

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export async function boundChallenge(origin: string, nonce: Uint8Array): Promise<Uint8Array> {
  return sha256(concat(enc.encode("tessh webauthn v1"), enc.encode(origin), nonce));
}

// ---- CBOR ----

function readCBOR(b: Uint8Array, pos: { i: number }, depth: number): unknown {
  if (depth > 16) throw new Error("cbor: too deep");
  if (pos.i >= b.length) throw new Error("cbor: truncated");
  const first = b[pos.i++];
  const major = first >> 5;
  const info = first & 31;
  if (major === 7) {
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22) return null;
    throw new Error("cbor: unsupported simple value");
  }
  let n: number;
  if (info < 24) n = info;
  else if (info >= 24 && info <= 27) {
    const len = 1 << (info - 24);
    if (len > 4) throw new Error("cbor: 64-bit length unsupported");
    if (pos.i + len > b.length) throw new Error("cbor: truncated");
    n = 0;
    for (let k = 0; k < len; k++) n = n * 256 + b[pos.i++];
  } else throw new Error("cbor: indefinite length unsupported");
  switch (major) {
    case 0: return n;
    case 1: return -1 - n;
    case 2:
    case 3: {
      if (pos.i + n > b.length) throw new Error("cbor: truncated");
      const s = b.slice(pos.i, pos.i + n);
      pos.i += n;
      return major === 2 ? s : new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(s);
    }
    case 4: {
      if (n > b.length) throw new Error("cbor: truncated");
      const arr: unknown[] = [];
      for (let k = 0; k < n; k++) arr.push(readCBOR(b, pos, depth + 1));
      return arr;
    }
    case 5: {
      if (n > b.length) throw new Error("cbor: truncated");
      const m = new Map<number | string, unknown>();
      for (let k = 0; k < n; k++) {
        const key = readCBOR(b, pos, depth + 1);
        if (typeof key !== "number" && typeof key !== "string") throw new Error("cbor: bad map key");
        m.set(key, readCBOR(b, pos, depth + 1));
      }
      return m;
    }
    default: throw new Error("cbor: unsupported type");
  }
}

/** Decodes one CBOR item. Throws on indefinite length, unsupported types and trailing bytes. */
export function decodeCBOR(bytes: Uint8Array): unknown {
  const pos = { i: 0 };
  const v = readCBOR(bytes, pos, 0);
  if (pos.i !== bytes.length) throw new Error("cbor: trailing bytes");
  return v;
}

/** Decodes the first CBOR item and returns how many bytes it used. */
function decodeCBORPrefix(bytes: Uint8Array): { value: unknown; length: number } {
  const pos = { i: 0 };
  const value = readCBOR(bytes, pos, 0);
  return { value, length: pos.i };
}

// ---- verification ----

function parseClientData(json: Uint8Array, type: string, expectedChallenge: Uint8Array, origins: readonly string[]): void {
  let cd: unknown;
  try { cd = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(json)); } catch { throw new WebAuthnError("bad_client_data"); }
  if (!cd || typeof cd !== "object") throw new WebAuthnError("bad_client_data");
  const o = cd as Record<string, unknown>;
  if (o.type !== type) throw new WebAuthnError("bad_client_data", "wrong type");
  if (typeof o.challenge !== "string") throw new WebAuthnError("bad_client_data");
  if (o.challenge !== b64url(expectedChallenge)) throw new WebAuthnError("bad_challenge");
  if (typeof o.origin !== "string" || !origins.includes(o.origin)) throw new WebAuthnError("bad_origin");
}

async function checkAuthData(authData: Uint8Array, rpId: string): Promise<{ flags: number; signCount: number }> {
  if (authData.length < 37) throw new WebAuthnError("bad_attestation", "authData too short");
  if (!equal(authData.slice(0, 32), await sha256(enc.encode(rpId)))) throw new WebAuthnError("bad_rp");
  const flags = authData[32];
  if ((flags & 0x01) === 0 || (flags & 0x04) === 0) throw new WebAuthnError("no_user");
  const signCount = ((authData[33] << 24) | (authData[34] << 16) | (authData[35] << 8) | authData[36]) >>> 0;
  return { flags, signCount };
}

function coseToKeyData(cose: Uint8Array): { x: Uint8Array; y: Uint8Array } {
  let m: unknown;
  try { m = decodeCBOR(cose); } catch { throw new WebAuthnError("bad_algorithm", "bad COSE key"); }
  if (!(m instanceof Map)) throw new WebAuthnError("bad_algorithm");
  const x = m.get(-2), y = m.get(-3);
  if (m.get(1) !== 2 || m.get(3) !== -7 || m.get(-1) !== 1) throw new WebAuthnError("bad_algorithm", "only ES256 supported");
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) throw new WebAuthnError("bad_algorithm");
  return { x, y };
}

async function importPublic(x: Uint8Array, y: Uint8Array): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey(
      "jwk", { kty: "EC", crv: "P-256", x: b64url(x), y: b64url(y) },
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
    );
  } catch {
    throw new WebAuthnError("bad_algorithm", "key is not a valid P-256 point");
  }
}

export async function verifyRegistration(a: {
  clientDataJSON: Uint8Array; attestationObject: Uint8Array; expectedChallenge: Uint8Array; rpId: string;
  /** Accepted `clientDataJSON` origins; [PASSKEY_ORIGINS] when left out. */
  origins?: readonly string[];
}): Promise<{ credentialId: Uint8Array; publicKey: Uint8Array; signCount: number }> {
  parseClientData(a.clientDataJSON, "webauthn.create", a.expectedChallenge, a.origins ?? PASSKEY_ORIGINS);
  let att: unknown;
  try { att = decodeCBOR(a.attestationObject); } catch { throw new WebAuthnError("bad_attestation", "undecodable"); }
  if (!(att instanceof Map)) throw new WebAuthnError("bad_attestation");
  const stmt = att.get("attStmt");
  if (att.get("fmt") !== "none" || !(stmt instanceof Map) || stmt.size !== 0) throw new WebAuthnError("bad_attestation", "only fmt none supported");
  const authData = att.get("authData");
  if (!(authData instanceof Uint8Array)) throw new WebAuthnError("bad_attestation");
  const { flags, signCount } = await checkAuthData(authData, a.rpId);
  if ((flags & 0x40) === 0) throw new WebAuthnError("bad_attestation", "no credential data");
  if (authData.length < 55) throw new WebAuthnError("bad_attestation");
  const idLen = (authData[53] << 8) | authData[54];
  if (idLen === 0 || idLen > 1023 || authData.length < 55 + idLen) throw new WebAuthnError("bad_attestation");
  const credentialId = authData.slice(55, 55 + idLen);
  let item: { length: number };
  try { item = decodeCBORPrefix(authData.slice(55 + idLen)); } catch { throw new WebAuthnError("bad_algorithm", "bad COSE key"); }
  const publicKey = authData.slice(55 + idLen, 55 + idLen + item.length);
  const kd = coseToKeyData(publicKey);
  await importPublic(kd.x, kd.y);
  return { credentialId, publicKey, signCount };
}

function derToRaw(der: Uint8Array): Uint8Array {
  const bad = () => new WebAuthnError("bad_signature", "bad DER");
  if (der.length < 8 || der[0] !== 0x30) throw bad();
  let i = 1;
  let len = der[i++];
  if (len & 0x80) {
    if (len !== 0x81) throw bad();
    len = der[i++];
  }
  if (i + len !== der.length) throw bad();
  const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    if (der[i++] !== 0x02) throw bad();
    const l = der[i++];
    if (l === undefined || l === 0 || i + l > der.length) throw bad();
    let v = der.slice(i, i + l);
    i += l;
    while (v.length > 0 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw bad();
    out.set(v, part * 32 + (32 - v.length));
  }
  if (i !== der.length) throw bad();
  return out;
}

export async function verifyAssertion(a: {
  clientDataJSON: Uint8Array; authenticatorData: Uint8Array; signature: Uint8Array; publicKey: Uint8Array;
  expectedChallenge: Uint8Array; rpId: string; storedSignCount: number;
  /** Accepted `clientDataJSON` origins; [PASSKEY_ORIGINS] when left out. */
  origins?: readonly string[];
}): Promise<{ signCount: number }> {
  parseClientData(a.clientDataJSON, "webauthn.get", a.expectedChallenge, a.origins ?? PASSKEY_ORIGINS);
  const { signCount } = await checkAuthData(a.authenticatorData, a.rpId);
  const { x, y } = coseToKeyData(a.publicKey);
  const key = await importPublic(x, y);
  const signed = concat(a.authenticatorData, await sha256(a.clientDataJSON));
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(a.signature), signed);
  if (!ok) throw new WebAuthnError("bad_signature");
  if ((a.storedSignCount > 0 || signCount > 0) && signCount <= a.storedSignCount) throw new WebAuthnError("sign_count");
  return { signCount };
}
