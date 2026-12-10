import { describe, expect, it, vi } from "vitest";
import vectorFile from "./fixtures/sharing-key.json" with { type: "json" };
import { backupBytes } from "../src/backup.ts";
import { deleteUserStatements } from "../src/accounts.ts";
import { Database } from "../src/db.ts";
import { isSharingUpgrade, parseSharingRecord, sharingKeyFields } from "../src/sharing-key.ts";
import { migrate } from "../src/migrate.ts";
import { MIGRATIONS, env } from "./harness.ts";
import { b64, bytes, call, registerUser } from "./helpers.ts";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const V = vectorFile;
const uniq = () => `${crypto.randomUUID().slice(0, 8)}@sharing.test`;
const unhex = (s: string) => Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16)));
const b64url = (u: Uint8Array) => b64(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
/** The raw bytes of a reject case as a string, BOM kept; null when they are not valid UTF-8. */
function decodeRaw(inputB64: string): string | null {
  try {
    const raw = Uint8Array.from(atob(inputB64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    return null;
  }
}
const SEALED = b64(bytes(80, 9));
const SIG_PREFIX = new TextEncoder().encode(V.labels.recordSignature);

/** The `ssh-ed25519 <b64>` line for a raw 32-byte public key. */
function sshLine(raw: Uint8Array): string {
  const t = new TextEncoder().encode("ssh-ed25519");
  const blob = new Uint8Array(4 + t.length + 4 + 32);
  const dv = new DataView(blob.buffer);
  dv.setUint32(0, t.length);
  blob.set(t, 4);
  dv.setUint32(4 + t.length, 32);
  blob.set(raw, 8 + t.length);
  return `ssh-ed25519 ${b64(blob)}`;
}

const SIGNER = sshLine(unhex(V.inputs.signerPublicKeyHex));
// A published test vector (spec vectors), not a real key.
const SEED = unhex(V.inputs.signingSeedHex);

async function signWith(seed: Uint8Array, record: string): Promise<string> {
  const pkcs8 = new Uint8Array([...unhex("302e020100300506032b657004220420"), ...seed]);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const msg = new Uint8Array([...SIG_PREFIX, ...new TextEncoder().encode(record)]);
  return b64url(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, msg)));
}

/** A registered account whose signer is the vector signer, so the vector signatures verify. */
async function account(signer = SIGNER) {
  const u = await registerUser(uniq());
  await env.DB.prepare("UPDATE users SET signer_public_key = ? WHERE id = ?").bind(signer, u.userId).run();
  return u;
}

async function freshP256(): Promise<Uint8Array> {
  const k = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as import("node:crypto").webcrypto.CryptoKeyPair;
  return new Uint8Array((await crypto.subtle.exportKey("raw", k.publicKey)) as ArrayBuffer);
}

const recordOf = (p256: Uint8Array, mlkem?: Uint8Array) =>
  `{${mlkem ? `"mlkem":"${b64url(mlkem)}",` : ""}"p256":"${b64url(p256)}","v":1}`;

/** A record made by the vector signer over a fresh P-256 point. */
async function signedFresh(mlkem?: Uint8Array) {
  const record = recordOf(await freshP256(), mlkem);
  return { sharingPublicKey: record, sharingKeySig: await signWith(SEED, record), encryptedSharingKey: SEALED };
}

const hybrid = { encryptedSharingKey: SEALED, sharingPublicKey: V.record, sharingKeySig: V.recordSig };
const p256Only = { encryptedSharingKey: SEALED, sharingPublicKey: V.recordP256Only, sharingKeySig: V.recordP256OnlySig };
const put = (body: unknown, token?: string) => call("PUT", "/v1/account/sharing-key", body, token);
const get = (token?: string) => call("GET", "/v1/account/sharing-key", undefined, token);

describe("parseSharingRecord and isSharingUpgrade", () => {
  it("parses the vector records", () => {
    const h = parseSharingRecord(V.record);
    expect(h.p256).toHaveLength(65);
    expect(h.p256[0]).toBe(4);
    expect(h.mlkem).toHaveLength(1184);
    const p = parseSharingRecord(V.recordP256Only);
    expect(p.mlkem).toBeNull();
    expect(Array.from(p.p256)).toEqual(Array.from(h.p256));
  });

  it("refuses every vector reject that is valid UTF-8 (the on-curve check is the route's)", () => {
    for (const r of V.rejects as any[]) {
      if (r.name === "p256 not on the curve") continue;
      const text: string | null = r.input ?? decodeRaw(r.inputB64);
      if (text === null) continue;
      expect(() => parseSharingRecord(text), r.name).toThrow();
    }
  });

  it("matches the upgrade cases", () => {
    for (const c of V.upgradeCases) expect(isSharingUpgrade(c.old, c.new), c.name).toBe(c.upgrade);
  });
});

describe("sharingKeyFields", () => {
  it("maps columns to the wire names, null when absent", () => {
    expect(sharingKeyFields({ encrypted_sharing_key: null, sharing_public_key: null, sharing_key_sig: null })).toEqual({
      encryptedSharingKey: null, sharingPublicKey: null, sharingKeySig: null,
    });
    expect(sharingKeyFields({ encrypted_sharing_key: "a", sharing_public_key: V.recordP256Only, sharing_key_sig: "c" })).toEqual({
      encryptedSharingKey: "a", sharingPublicKey: V.recordP256Only, sharingKeySig: "c",
    });
  });

  it("all null when the stored record no longer parses", () => {
    expect(sharingKeyFields({ encrypted_sharing_key: "a", sharing_public_key: "b", sharing_key_sig: "c" })).toEqual({
      encryptedSharingKey: null, sharingPublicKey: null, sharingKeySig: null,
    });
  });
});

describe("GET and PUT /v1/account/sharing-key", () => {
  it("404 not_found before any PUT, the three fields after", async () => {
    const { token } = await account();
    const none = await get(token);
    expect(none.status).toBe(404);
    expect(((await none.json()) as any).error).toBe("not_found");
    const r = await put(hybrid, token);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual(hybrid);
    const g = await get(token);
    expect(g.status).toBe(200);
    expect(await g.json()).toEqual(hybrid);
  });

  it("an identical PUT is 200 and changes nothing", async () => {
    const { token } = await account();
    expect((await put(hybrid, token)).status).toBe(200);
    expect((await put(hybrid, token)).status).toBe(200);
    expect(await (await get(token)).json()).toEqual(hybrid);
  });

  it("a P-256-only key upgrades to hybrid with the same p256", async () => {
    const { token } = await account();
    expect((await put(p256Only, token)).status).toBe(200);
    const sealed2 = b64(bytes(90, 3));
    const r = await put({ ...hybrid, encryptedSharingKey: sealed2 }, token);
    expect(r.status).toBe(200);
    expect(await (await get(token)).json()).toEqual({ ...hybrid, encryptedSharingKey: sealed2 });
  });

  it("a different p256 is 409 sharing_key_exists and the first key stays", async () => {
    const { token } = await account();
    expect((await put(p256Only, token)).status).toBe(200);
    const other = await signedFresh();
    const r = await put(other, token);
    expect(r.status).toBe(409);
    expect(((await r.json()) as any).error).toBe("sharing_key_exists");
    expect(await (await get(token)).json()).toEqual(p256Only);
  });

  it("hybrid then P-256-only (a downgrade) is 409", async () => {
    const { token } = await account();
    expect((await put(hybrid, token)).status).toBe(200);
    const r = await put(p256Only, token);
    expect(r.status).toBe(409);
    expect(((await r.json()) as any).error).toBe("sharing_key_exists");
    expect(await (await get(token)).json()).toEqual(hybrid);
  });

  it("a signature by another signer is 400 and nothing is stored", async () => {
    const { token } = await account(sshLine(unhex((V.verify as any[]).find((v) => v.name === "other signer").signerHex)));
    const r = await put(hybrid, token);
    expect(r.status).toBe(400);
    expect((await get(token)).status).toBe(404);
  });

  it("a corrupted signature is 400", async () => {
    const { token } = await account();
    const sig = hybrid.sharingKeySig;
    const bad = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
    expect((await put({ ...hybrid, sharingKeySig: bad }, token)).status).toBe(400);
    expect((await put({ ...hybrid, sharingKeySig: sig.slice(0, -4) }, token)).status).toBe(400);
  });

  it("refuses every string vector reject and the valid UTF-8 raw ones, even when signed", async () => {
    const { token } = await account();
    for (const r of V.rejects as any[]) {
      const text: string | null = r.input ?? decodeRaw(r.inputB64);
      if (text === null) continue;
      const res = await put({ encryptedSharingKey: SEALED, sharingPublicKey: text, sharingKeySig: await signWith(SEED, text) }, token);
      expect(res.status, r.name).toBe(400);
    }
    expect((await get(token)).status).toBe(404);
  });

  it("refuses specific non-canonical shapes", async () => {
    const { token } = await account();
    const rec = V.recordP256Only;
    const cases: Record<string, string> = {
      "extra space": rec.replace(",", ", "),
      "keys out of order": `{"v":1,${rec.slice(1, -",\"v\":1}".length)}}`,
      "v 2": rec.replace('"v":1', '"v":2'),
      "duplicate p256": rec.replace('{', `{"p256":"${"A".repeat(87)}",`),
      "not an object": '"x"',
    };
    for (const [name, text] of Object.entries(cases)) {
      const res = await put({ encryptedSharingKey: SEALED, sharingPublicKey: text, sharingKeySig: await signWith(SEED, text) }, token);
      expect(res.status, name).toBe(400);
    }
  });

  it("refuses wrong lengths, an off-curve point and padded base64url, even when signed", async () => {
    const { token } = await account();
    const good = await freshP256();
    const sign = async (record: string) => ({ encryptedSharingKey: SEALED, sharingPublicKey: record, sharingKeySig: await signWith(SEED, record) });
    expect((await put(await sign(recordOf(good.slice(0, 64))), token)).status).toBe(400);
    expect((await put(await sign(recordOf(bytes(65, 4))), token)).status).toBe(400); // first byte 4, off curve
    expect((await put(await sign(recordOf(good, bytes(1183)) ), token)).status).toBe(400);
    expect((await put(await sign(recordOf(good, bytes(1185))), token)).status).toBe(400);
    expect((await put(await sign(`{"p256":"${b64(good).replace(/\+/g, "-").replace(/\//g, "_")}","v":1}`), token)).status).toBe(400);
    expect((await get(token)).status).toBe(404);
  });

  it("refuses a bad encryptedSharingKey: over 4096 characters, empty, not base64", async () => {
    const { token } = await account();
    const sealedBig = b64(bytes(3075, 1)); // 4100 characters
    expect(sealedBig.length).toBeGreaterThan(4096);
    expect((await put({ ...hybrid, encryptedSharingKey: sealedBig }, token)).status).toBe(400);
    expect((await put({ ...hybrid, encryptedSharingKey: "" }, token)).status).toBe(400);
    expect((await put({ ...hybrid, encryptedSharingKey: "###" }, token)).status).toBe(400);
    // 3,072 bytes is exactly 4,096 characters: accepted. 3,073 bytes is 4,100: refused.
    const atCap = b64(bytes(3072, 1));
    expect(atCap.length).toBe(4096);
    expect((await put({ ...hybrid, encryptedSharingKey: b64(bytes(3073, 1)) }, token)).status).toBe(400);
    expect((await put({ ...hybrid, encryptedSharingKey: atCap }, token)).status).toBe(200);
  });

  it("refuses missing fields and non-string values", async () => {
    const { token } = await account();
    for (const body of [{}, { ...hybrid, sharingPublicKey: 5 }, { ...hybrid, sharingKeySig: null }, { sharingPublicKey: V.record }, [] ]) {
      expect((await put(body, token)).status).toBe(400);
    }
  });

  it("needs a bearer token", async () => {
    expect((await put(hybrid)).status).toBe(401);
    expect((await get()).status).toBe(401);
    expect((await put(hybrid, "tsk_nope")).status).toBe(401);
  });

  it("two concurrent first PUTs with different keys: one 200, one 409, GET returns the 200 one", async () => {
    for (let i = 0; i < 5; i++) {
      const { token } = await account();
      const a = await signedFresh();
      const b = await signedFresh();
      const [ra, rb] = await Promise.all([put(a, token), put(b, token)]);
      expect([ra.status, rb.status].sort()).toEqual([200, 409]);
      const winner = ra.status === 200 ? a : b;
      expect(await (await get(token)).json()).toEqual(winner);
    }
  });

  it("two parallel identical upgrades are both 200", async () => {
    for (let i = 0; i < 5; i++) {
      const { token } = await account();
      expect((await put(p256Only, token)).status).toBe(200);
      const [a, b] = await Promise.all([put(hybrid, token), put(hybrid, token)]);
      expect([a.status, b.status]).toEqual([200, 200]);
      expect(await (await get(token)).json()).toEqual(hybrid);
    }
  });

  it("two parallel different upgrades: one 200, one 409, GET returns the 200 one", async () => {
    for (let i = 0; i < 5; i++) {
      const { token } = await account();
      expect((await put(p256Only, token)).status).toBe(200);
      const p256 = parseSharingRecord(V.recordP256Only).p256;
      const mk = async (fill: number) => {
        const record = recordOf(p256, bytes(1184, fill));
        return { sharingPublicKey: record, sharingKeySig: await signWith(SEED, record), encryptedSharingKey: SEALED };
      };
      const a = await mk(1);
      const b = await mk(2);
      const [ra, rb] = await Promise.all([put(a, token), put(b, token)]);
      expect([ra.status, rb.status].sort()).toEqual([200, 409]);
      expect(await (await get(token)).json()).toEqual(ra.status === 200 ? a : b);
    }
  });

  it("a suspended account can read its sharing key but not write it, like /v1/account", async () => {
    const { token, userId } = await account();
    expect((await put(p256Only, token)).status).toBe(200);
    await env.DB.prepare("UPDATE users SET suspended_at = ? WHERE id = ?").bind(new Date().toISOString(), userId).run();
    expect((await call("GET", "/v1/account", undefined, token)).status).toBe(200);
    expect((await get(token)).status).toBe(200);
    const w = await put(hybrid, token);
    expect(w.status).toBe(403);
    expect(((await w.json()) as any).error).toBe("account_suspended");
    expect(await (await get(token)).json()).toEqual(p256Only);
  });

  it("a suspended account with no key reads 404, not 403", async () => {
    const { token, userId } = await account();
    await env.DB.prepare("UPDATE users SET suspended_at = ? WHERE id = ?").bind(new Date().toISOString(), userId).run();
    expect((await get(token)).status).toBe(404);
  });

  it("a corrupt stored record reads as none, logs one line without it, and a PUT replaces it", async () => {
    const email = uniq();
    const u = await registerUser(email);
    await env.DB.prepare("UPDATE users SET signer_public_key = ? WHERE id = ?").bind(SIGNER, u.userId).run();
    await env.DB.prepare(
      "UPDATE users SET encrypted_sharing_key = 'stored-sealed', sharing_public_key = 'stored-garbage', sharing_key_sig = 'stored-sig' WHERE id = ?",
    ).bind(u.userId).run();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const acct = await call("GET", "/v1/account", undefined, u.token);
      expect(acct.status).toBe(200);
      expect(((await acct.json()) as any).sharingKey).toBe("none");
      const login = await call("POST", "/v1/login", { email, authKey: b64(bytes(32, 1)), device: { name: "Test Mac", platform: "macos" } });
      expect(login.status).toBe(200);
      expect(await login.json()).toMatchObject({ encryptedSharingKey: null, sharingPublicKey: null, sharingKeySig: null });
      expect((await get(u.token)).status).toBe(404);
      expect(warn).toHaveBeenCalled();
      for (const args of warn.mock.calls) expect(args.join(" ")).not.toMatch(/stored-/);
    } finally {
      warn.mockRestore();
    }
    // A client publishes again: the unparseable record is replaced, then the usual first-write-wins rules hold.
    expect((await put(p256Only, u.token)).status).toBe(200);
    expect(await (await get(u.token)).json()).toEqual(p256Only);
    expect((await put(await signedFresh(), u.token)).status).toBe(409);
  });

  it("two different PUTs over a corrupt stored record: exactly one lands", async () => {
    const { token, userId } = await account();
    await env.DB.prepare("UPDATE users SET sharing_public_key = 'garbage' WHERE id = ?").bind(userId).run();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const other = await signedFresh();
      const statuses = (await Promise.all([put(p256Only, token), put(other, token)])).map((r) => r.status).sort();
      expect(statuses).toEqual([200, 409]);
      const row = await env.DB.prepare("SELECT sharing_public_key FROM users WHERE id = ?").bind(userId).first<any>();
      expect([V.recordP256Only, other.sharingPublicKey]).toContain(row.sharing_public_key);
    } finally {
      warn.mockRestore();
    }
  });

  it("another account's token never reads or writes this account's key", async () => {
    const a = await account();
    const b = await account();
    expect((await put(hybrid, a.token)).status).toBe(200);
    expect((await get(b.token)).status).toBe(404);
    // b writes its own, a's stays untouched.
    expect((await put(p256Only, b.token)).status).toBe(200);
    expect(await (await get(b.token)).json()).toEqual(p256Only);
    expect(await (await get(a.token)).json()).toEqual(hybrid);
    const rowA = await env.DB.prepare("SELECT sharing_public_key FROM users WHERE id = ?").bind(a.userId).first<any>();
    expect(rowA.sharing_public_key).toBe(V.record);
  });
});

describe("responses carry the sharing key", () => {
  it("GET /v1/account reports none, then p256, then hybrid", async () => {
    const { token } = await account();
    const sk = async () => ((await (await call("GET", "/v1/account", undefined, token)).json()) as any).sharingKey;
    expect(await sk()).toBe("none");
    await put(p256Only, token);
    expect(await sk()).toBe("p256");
    await put(hybrid, token);
    expect(await sk()).toBe("hybrid");
  });

  it("login returns null fields before and the stored fields after", async () => {
    const email = uniq();
    const u = await registerUser(email);
    await env.DB.prepare("UPDATE users SET signer_public_key = ? WHERE id = ?").bind(SIGNER, u.userId).run();
    const login = () =>
      call("POST", "/v1/login", { email, authKey: b64(bytes(32, 1)), device: { name: "Test Mac", platform: "macos" } }).then((r) => r.json() as Promise<any>);
    const before = await login();
    expect(before).toMatchObject({ encryptedSharingKey: null, sharingPublicKey: null, sharingKeySig: null });
    expect((await put(hybrid, u.token)).status).toBe(200);
    expect(await login()).toMatchObject(hybrid);
  });
});

describe("on this server", () => {
  it("an UPDATE through the db shim reports its changed-row count", async () => {
    const { userId } = await account();
    const upd = (id: string) => env.DB.prepare("UPDATE users SET sharing_key_sig = 'x' WHERE id = ? AND sharing_public_key IS NULL").bind(id).run();
    expect((await upd(userId)).meta.changes).toBe(1);
    expect((await upd("no-such-user")).meta.changes).toBe(0);
    await env.DB.prepare("UPDATE users SET sharing_public_key = 'k' WHERE id = ?").bind(userId).run();
    expect((await upd(userId)).meta.changes).toBe(0);
  });

  it("the migration adds three nullable columns, and applying twice is a no-op", () => {
    const d = new Database(":memory:");
    expect(migrate(d, MIGRATIONS)).toContain("0011_sharing_key.sql");
    expect(migrate(d, MIGRATIONS)).toEqual([]);
    const cols = d.sqlite.prepare("SELECT name, \"notnull\" AS nn FROM pragma_table_info('users')").all() as { name: string; nn: number }[];
    for (const c of ["encrypted_sharing_key", "sharing_public_key", "sharing_key_sig"]) {
      expect(cols.find((x) => x.name === c)?.nn, c).toBe(0);
    }
  });

  it("a backup copy of the database contains the stored sharing key", async () => {
    const { token, userId } = await account();
    expect((await put(hybrid, token)).status).toBe(200);
    const dir = mkdtempSync(join(tmpdir(), "tessh-sharing-"));
    try {
      const file = join(dir, "restored.db");
      writeFileSync(file, backupBytes(env));
      const restored = new DatabaseSync(file, { readOnly: true });
      const row = restored
        .prepare("SELECT encrypted_sharing_key AS e, sharing_public_key AS p, sharing_key_sig AS s FROM users WHERE id = ?")
        .get(userId) as { e: string; p: string; s: string };
      restored.close();
      expect({ encryptedSharingKey: row.e, sharingPublicKey: row.p, sharingKeySig: row.s }).toEqual(hybrid);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("removing the account (the panel's and the API's shared path) removes its key with the row", async () => {
    const a = await account();
    const b = await account();
    expect((await put(hybrid, a.token)).status).toBe(200);
    expect((await put(p256Only, b.token)).status).toBe(200);
    await env.DB.batch(deleteUserStatements(env, a.userId));
    const left = (id: string) => env.DB.prepare("SELECT sharing_public_key FROM users WHERE id = ?").bind(id).first<{ sharing_public_key: string }>();
    expect(await left(a.userId)).toBeNull();
    expect((await left(b.userId))?.sharing_public_key).toBe(V.recordP256Only);
    expect((await get(a.token)).status).toBe(401);
  });

  it("the vector signatures verify to their stated outcome", async () => {
    const b64u = (s: string) => Buffer.from(s, "base64url");
    for (const v of V.verify as any[]) {
      const key = await crypto.subtle.importKey("raw", unhex(v.signerHex), { name: "Ed25519" }, false, ["verify"]);
      const msg = Buffer.concat([SIG_PREFIX, new TextEncoder().encode(v.record)]);
      expect(await crypto.subtle.verify({ name: "Ed25519" }, key, b64u(v.sig), msg), v.name).toBe(v.valid);
    }
  });
});
