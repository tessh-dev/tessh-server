// Software WebAuthn authenticator for tests (ES256, attestation "none").
import type { webcrypto } from "node:crypto";

type CryptoKeyPair = webcrypto.CryptoKeyPair;

const enc = new TextEncoder();

export function cbor(v: unknown): Uint8Array {
  const head = (major: number, n: number): number[] => {
    if (n < 24) return [(major << 5) | n];
    if (n < 256) return [(major << 5) | 24, n];
    if (n < 65536) return [(major << 5) | 25, n >> 8, n & 255];
    return [(major << 5) | 26, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255];
  };
  const cat = (parts: Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  if (typeof v === "number") return Uint8Array.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === "string") { const b = enc.encode(v); return cat([Uint8Array.from(head(3, b.length)), b]); }
  if (v instanceof Uint8Array) return cat([Uint8Array.from(head(2, v.length)), v]);
  if (Array.isArray(v)) return cat([Uint8Array.from(head(4, v.length)), ...v.map(cbor)]);
  if (v instanceof Map) {
    const parts: Uint8Array[] = [Uint8Array.from(head(5, v.size))];
    for (const [k, val] of v) parts.push(cbor(k), cbor(val));
    return cat(parts);
  }
  throw new Error("cbor: unsupported");
}

const cat = (...p: Uint8Array[]): Uint8Array => {
  const out: Uint8Array = new Uint8Array(p.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of p) { out.set(x, o); o += x.length; }
  return out;
};
const sha = async (d: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", d));
const b64u = (b: Uint8Array): string => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const u32 = (n: number): Uint8Array => Uint8Array.from([(n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255]);

function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v: Uint8Array = b.slice(i);
    if (v[0] & 0x80) v = cat(Uint8Array.from([0]), v);
    return cat(Uint8Array.from([0x02, v.length]), v);
  };
  const body = cat(int(raw.slice(0, 32)), int(raw.slice(32)));
  return cat(Uint8Array.from([0x30, body.length]), body);
}

export class SoftAuthenticator {
  credentialId = crypto.getRandomValues(new Uint8Array(32));
  private key: CryptoKeyPair;
  private x: Uint8Array;
  private y: Uint8Array;
  private rpId: string;
  private constructor(key: CryptoKeyPair, x: Uint8Array, y: Uint8Array, rpId: string) {
    this.key = key; this.x = x; this.y = y; this.rpId = rpId;
  }

  static async create(rpId = "tessh.dev"): Promise<SoftAuthenticator> {
    const key = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const raw = new Uint8Array((await crypto.subtle.exportKey("raw", key.publicKey)) as ArrayBuffer);
    return new SoftAuthenticator(key, raw.slice(1, 33), raw.slice(33, 65), rpId);
  }

  private clientData(type: string, challenge: Uint8Array, origin: string): Uint8Array {
    return enc.encode(JSON.stringify({ type, challenge: b64u(challenge), origin, crossOrigin: false }));
  }

  async register(challenge: Uint8Array, origin = "https://tessh.dev"): Promise<{ clientDataJSON: Uint8Array; attestationObject: Uint8Array }> {
    const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, this.x], [-3, this.y]]));
    const credLen = Uint8Array.from([this.credentialId.length >> 8, this.credentialId.length & 255]);
    const authData = cat(await sha(enc.encode(this.rpId)), Uint8Array.from([0x45]), u32(0), new Uint8Array(16), credLen, this.credentialId, cose);
    const attestationObject = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return { clientDataJSON: this.clientData("webauthn.create", challenge, origin), attestationObject };
  }

  async assert(
    challenge: Uint8Array,
    opts: { origin?: string; signCount?: number; flags?: number; userHandle?: Uint8Array } = {},
  ): Promise<{ clientDataJSON: Uint8Array; authenticatorData: Uint8Array; signature: Uint8Array }> {
    const clientDataJSON = this.clientData("webauthn.get", challenge, opts.origin ?? "https://tessh.dev");
    const authenticatorData = cat(await sha(enc.encode(this.rpId)), Uint8Array.from([opts.flags ?? 0x05]), u32(opts.signCount ?? 1));
    const signed = cat(authenticatorData, await sha(clientDataJSON));
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.key.privateKey, signed));
    return { clientDataJSON, authenticatorData, signature: rawToDer(raw) };
  }

  /** COSE public key, as the server stores it. */
  coseKey(): Uint8Array {
    return cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, this.x], [-3, this.y]]));
  }
}
