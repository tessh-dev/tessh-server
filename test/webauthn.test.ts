import { describe, expect, it } from "vitest";
import { PASSKEY_ORIGINS, boundChallenge, decodeCBOR, verifyAssertion, verifyRegistration, WebAuthnError } from "../src/webauthn.ts";
import { SoftAuthenticator, cbor } from "./webauthn-helpers.ts";

const RP = "tessh.dev";
const chal = (): Uint8Array => crypto.getRandomValues(new Uint8Array(32));

async function code(p: Promise<unknown>): Promise<string> {
  try { await p; return "ok"; } catch (e) { return e instanceof WebAuthnError ? e.code : `other:${e}`; }
}

async function setup() {
  const a = await SoftAuthenticator.create();
  const c = chal();
  const reg = await verifyRegistration({ ...(await a.register(c)), expectedChallenge: c, rpId: RP });
  return { a, publicKey: reg.publicKey };
}

describe("webauthn", () => {
  it("registration round-trips", async () => {
    const a = await SoftAuthenticator.create();
    const c = chal();
    const r = await verifyRegistration({ ...(await a.register(c)), expectedChallenge: c, rpId: RP });
    expect(Array.from(r.credentialId)).toEqual(Array.from(a.credentialId));
    expect(Array.from(r.publicKey)).toEqual(Array.from(a.coseKey()));
    expect(r.signCount).toBe(0);
  });

  it("assertion verifies", async () => {
    const { a, publicKey } = await setup();
    const c = chal();
    const r = await verifyAssertion({ ...(await a.assert(c)), publicKey, expectedChallenge: c, rpId: RP, storedSignCount: 0 });
    expect(r.signCount).toBe(1);
  });

  it("rejects wrong challenge", async () => {
    const { a, publicKey } = await setup();
    const r = await a.assert(chal());
    expect(await code(verifyAssertion({ ...r, publicKey, expectedChallenge: chal(), rpId: RP, storedSignCount: 0 }))).toBe("bad_challenge");
  });

  it("rejects wrong origin", async () => {
    const { a, publicKey } = await setup();
    const c = chal();
    const r = await a.assert(c, { origin: "https://evil.dev" });
    expect(await code(verifyAssertion({ ...r, publicKey, expectedChallenge: c, rpId: RP, storedSignCount: 0 }))).toBe("bad_origin");
  });

  it("accepts a listed android:apk-key-hash origin, refuses an unlisted one", async () => {
    const droid = "android:apk-key-hash:irLdAOTRfAmpthzq9PS_QXOphbguWInPVeQ23YoI-Gc";
    const other = "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const origins = [...PASSKEY_ORIGINS, droid];
    const a = await SoftAuthenticator.create();
    const c = chal();
    const reg = await verifyRegistration({ ...(await a.register(c, droid)), expectedChallenge: c, rpId: RP, origins });
    const c2 = chal();
    const ok = await verifyAssertion({ ...(await a.assert(c2, { origin: droid })), publicKey: reg.publicKey, expectedChallenge: c2, rpId: RP, origins, storedSignCount: 0 });
    expect(ok.signCount).toBe(1);
    const c3 = chal();
    expect(await code(verifyAssertion({ ...(await a.assert(c3, { origin: other })), publicKey: reg.publicKey, expectedChallenge: c3, rpId: RP, origins, storedSignCount: 0 }))).toBe("bad_origin");
    // With the default list only the website counts.
    const c4 = chal();
    expect(await code(verifyRegistration({ ...(await a.register(c4, droid)), expectedChallenge: c4, rpId: RP }))).toBe("bad_origin");
  });

  it("allows only https://tessh.dev", () => {
    expect(PASSKEY_ORIGINS).toEqual(["https://tessh.dev"]);
  });

  it("rejects wrong rp hash", async () => {
    const { publicKey } = await setup();
    const other = await SoftAuthenticator.create("other.dev");
    const c = chal();
    const r = await other.assert(c);
    expect(await code(verifyAssertion({ ...r, publicKey, expectedChallenge: c, rpId: RP, storedSignCount: 0 }))).toBe("bad_rp");
  });

  it("rejects missing user verification", async () => {
    const { a, publicKey } = await setup();
    const c = chal();
    const r = await a.assert(c, { flags: 0x01 });
    expect(await code(verifyAssertion({ ...r, publicKey, expectedChallenge: c, rpId: RP, storedSignCount: 0 }))).toBe("no_user");
  });

  it("rejects tampered authenticator data", async () => {
    const { a, publicKey } = await setup();
    const c = chal();
    const r = await a.assert(c);
    r.authenticatorData[36] ^= 1;
    expect(await code(verifyAssertion({ ...r, publicKey, expectedChallenge: c, rpId: RP, storedSignCount: 0 }))).toBe("bad_signature");
  });

  it("rejects webauthn.get client data at registration", async () => {
    const a = await SoftAuthenticator.create();
    const c = chal();
    const reg = await a.register(c);
    const get = await a.assert(c);
    expect(await code(verifyRegistration({ clientDataJSON: get.clientDataJSON, attestationObject: reg.attestationObject, expectedChallenge: c, rpId: RP }))).toBe("bad_client_data");
  });

  it("enforces sign count", async () => {
    const { a, publicKey } = await setup();
    const run = async (stored: number, n: number) => {
      const c = chal();
      const r = await a.assert(c, { signCount: n });
      return code(verifyAssertion({ ...r, publicKey, expectedChallenge: c, rpId: RP, storedSignCount: stored }));
    };
    expect(await run(5, 5)).toBe("sign_count");
    expect(await run(0, 0)).toBe("ok");
    expect(await run(5, 6)).toBe("ok");
  });

  it("boundChallenge is SHA-256 of the concatenation", async () => {
    const nonce = chal();
    const enc = new TextEncoder();
    const parts = [enc.encode("tessh webauthn v1"), enc.encode("https://tessh.dev"), nonce];
    const buf = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let o = 0;
    for (const p of parts) { buf.set(p, o); o += p.length; }
    const expected = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    expect(Array.from(await boundChallenge("https://tessh.dev", nonce))).toEqual(Array.from(expected));
  });

  it("boundChallenge matches the fixed cross-language vector", async () => {
    // Same vector as Swift's PasskeyCryptoTests.fixedVectors; computed independently with openssl / hashlib.
    const nonce = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const hex = Array.from(await boundChallenge("https://api.tessh.dev", nonce), (b) => b.toString(16).padStart(2, "0")).join("");
    expect(hex).toBe("d40843d0d74d875600b601158593590fee8934acd4fe9cb95c62d2a008ba0f3d");
  });

  it("decodeCBOR rejects trailing bytes", () => {
    expect(() => decodeCBOR(Uint8Array.from([0x01, 0x02]))).toThrow();
    expect(decodeCBOR(Uint8Array.from([0x20]))).toBe(-1);
  });

  it("rejects an off-curve key at registration", async () => {
    const a = await SoftAuthenticator.create();
    const c = chal();
    const reg = await a.register(c);
    const bad = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(32).fill(1)], [-3, new Uint8Array(32).fill(2)]]));
    const att = decodeCBOR(reg.attestationObject) as Map<string, unknown>;
    const ad = att.get("authData") as Uint8Array;
    const head = ad.slice(0, 55 + a.credentialId.length);
    const authData = new Uint8Array(head.length + bad.length);
    authData.set(head); authData.set(bad, head.length);
    const attestationObject = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    expect(await code(verifyRegistration({ clientDataJSON: reg.clientDataJSON, attestationObject, expectedChallenge: c, rpId: RP }))).toBe("bad_algorithm");
  });

  it("rejects an off-curve stored key at assertion", async () => {
    const { a } = await setup();
    const c = chal();
    const bad = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(32).fill(1)], [-3, new Uint8Array(32).fill(2)]]));
    const r = await a.assert(c);
    expect(await code(verifyAssertion({ ...r, publicKey: bad, expectedChallenge: c, rpId: RP, storedSignCount: 0 }))).toBe("bad_algorithm");
  });
});
