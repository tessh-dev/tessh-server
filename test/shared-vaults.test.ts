import { describe, expect, it } from "vitest";
import { SHARED_LIMITS } from "../src/limits.ts";
import { Database, type Statement } from "../src/db.ts";
import { pullShared, readVaultRows } from "../src/shared-vaults.ts";
import { migrate } from "../src/migrate.ts";
import { type SettingKey, saveSetting } from "../src/settings.ts";
import { MIGRATIONS, env } from "./harness.ts";
import { call, registerUser, uuid } from "./helpers.ts";

type Json = any;

/** A vault 52 bytes under the default budget: one 100-character blob takes it over. */
const NEAR_FULL = SHARED_LIMITS.vaultBytes - 52;

const item = (blob = "QUJD", id = uuid()) => ({ id, deleted: false, blob });
const create = (token: string, id: unknown) => call("POST", "/v1/shared/vaults", { id }, token);
const remove = (token: string, id: string) => call("DELETE", `/v1/shared/vaults/${id}`, undefined, token);
const pullRaw = (token: string, query = "") => call("GET", `/v1/sync${query}`, undefined, token);
const pull = async (token: string, query = ""): Promise<Json> => (await pullRaw(token, query)).json();
const push = (token: string, body: unknown) => call("POST", "/v1/sync", body, token);
const pushJ = async (token: string, body: unknown): Promise<Json> => (await push(token, body)).json();

async function makeVault(token: string, id = uuid()): Promise<string> {
  const res = await create(token, id);
  expect(res.status).toBe(201);
  return id;
}

/** Rows for a second member are seeded straight into the database: no route can add one yet. */
async function addMember(vault: string, userId: string, role: "owner" | "edit" | "view"): Promise<void> {
  await env.DB.prepare("INSERT INTO shared_members (id, vault_id, user_id, role, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(uuid(), vault, userId, role, new Date().toISOString())
    .run();
}

/** Seeds `n` rows straight into a vault (versions 1..n) and moves its cursor and counters to match. */
async function seedRows(vault: string, n: number, keyVersion = 1, blob = "QQ=="): Promise<void> {
  await env.DB.prepare(
    `WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < ?2)
     INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version)
     SELECT ?1, printf('00000000-0000-4000-8000-%012d', i), i, 0, ?3, length(?3), ?4 FROM s`,
  ).bind(vault, n, blob, keyVersion).run();
  await env.DB.prepare(
    `UPDATE shared_vaults SET cursor = ?2, bytes = (SELECT SUM(size) FROM shared_items WHERE vault_id = ?1),
       item_count = (SELECT COUNT(*) FROM shared_items WHERE vault_id = ?1) WHERE id = ?1`,
  ).bind(vault, n).run();
}

async function rosterId(vault: string): Promise<string> {
  const { rosterItemId } = await import("../src/shared-vaults.ts");
  return rosterItemId(vault);
}

describe("shared vaults: make", () => {
  it("create_returnsOwnerMember", async () => {
    const { token, userId } = await registerUser("sv-c1@x.com");
    const id = uuid();
    const res = await create(token, id.toUpperCase());
    expect(res.status).toBe(201);
    const text = await res.text();
    const b = JSON.parse(text);
    expect(Object.keys(b)).toEqual(["vault", "memberId", "role", "keyVersion"]);
    expect(b.vault).toBe(id);
    expect(b.role).toBe("owner");
    expect(b.keyVersion).toBe(1);
    expect(b.memberId).toMatch(/^[0-9a-f-]{36}$/);
    expect(text).not.toContain(userId);
    const m = await env.DB.prepare("SELECT id, user_id, role FROM shared_members WHERE vault_id = ?").bind(id).first<any>();
    expect(m).toEqual({ id: b.memberId, user_id: userId, role: "owner" });
    const v = await env.DB.prepare("SELECT home_user_id, cursor, key_version, rekey_needed, members_version, bytes, item_count FROM shared_vaults WHERE id = ?")
      .bind(id).first<any>();
    expect(v).toEqual({ home_user_id: userId, cursor: 0, key_version: 1, rekey_needed: 0, members_version: 1, bytes: 0, item_count: 0 });
  });

  it("create_isIdempotentForTheMaker", async () => {
    const { token } = await registerUser("sv-c2@x.com");
    const id = uuid();
    const first = await create(token, id);
    expect(first.status).toBe(201);
    const a = await first.json();
    const again = await create(token, id);
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual(a);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_members WHERE vault_id = ?").bind(id).first<{ n: number }>();
    expect(n!.n).toBe(1);
  });

  it("create_idOfAnotherAccount_is409", async () => {
    const a = await registerUser("sv-c3a@x.com");
    const b = await registerUser("sv-c3b@x.com");
    const id = await makeVault(a.token);
    const res = await create(b.token, id);
    expect(res.status).toBe(409);
    expect(((await res.json()) as Json).error).toBe("vault_exists");
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_members WHERE vault_id = ?").bind(id).first<{ n: number }>();
    expect(n!.n).toBe(1);
  });

  it("create_sixth_is403", async () => {
    const { token } = await registerUser("sv-c4@x.com");
    for (let i = 0; i < 5; i++) await makeVault(token);
    const res = await create(token, uuid());
    expect(res.status).toBe(403);
    expect(((await res.json()) as Json).error).toBe("shared_vault_limit");
  });

  it("create_concurrentAtLimit_neverExceedsFive", async () => {
    const { token, userId } = await registerUser("sv-c5@x.com");
    for (let i = 0; i < 4; i++) await makeVault(token);
    const results = await Promise.all([1, 2, 3, 4].map(() => create(token, uuid())));
    const statuses = results.map((r) => r.status).sort();
    expect(statuses).toEqual([201, 403, 403, 403]);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_vaults WHERE home_user_id = ?").bind(userId).first<{ n: number }>();
    expect(n!.n).toBe(5);
    const m = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_members WHERE user_id = ?").bind(userId).first<{ n: number }>();
    expect(m!.n).toBe(5);
  });

  it("create_badId_is400", async () => {
    const { token } = await registerUser("sv-c6@x.com");
    for (const id of ["abc", "", 5, null, uuid() + "x", "../x"]) {
      expect((await create(token, id)).status).toBe(400);
    }
    expect((await call("POST", "/v1/shared/vaults", [], token)).status).toBe(400);
    expect((await create("", uuid())).status).toBe(401);
  });

  it("create_suspended_is403", async () => {
    const { token, userId } = await registerUser("sv-c7@x.com");
    const id = await makeVault(token);
    await env.DB.prepare("UPDATE users SET suspended_at = ? WHERE id = ?").bind(new Date().toISOString(), userId).run();
    for (const res of [
      await create(token, uuid()),
      await remove(token, id),
      await pullRaw(token, `?vaults=${id}:0:0`),
      await push(token, { items: [], shared: [{ vault: id, keyVersion: 1, items: [] }] }),
    ]) {
      expect(res.status).toBe(403);
      expect(((await res.json()) as Json).error).toBe("account_suspended");
    }
  });
});

describe("shared vaults: pull", () => {
  it("pull_withoutVaults_isByteIdenticalToLegacy", async () => {
    const { token, userId } = await registerUser("sv-p1@x.com");
    await push(token, { items: [item("QUE="), item("QkI=")] });
    const before = await (await pullRaw(token)).text();
    const beforeSince = await (await pullRaw(token, "?since=1")).text();
    const v = await makeVault(token);
    await makeVault(token);
    expect((await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] })).status).toBe(200);
    const after = await (await pullRaw(token)).text();
    expect(after).toBe(before);
    expect(await (await pullRaw(token, "?since=1")).text()).toBe(beforeSince);
    const parsed = JSON.parse(after);
    expect(Object.keys(parsed)).toEqual(["items", "cursor", "hasMore"]);
    expect(Object.keys(parsed.items[0])).toEqual(["id", "version", "deleted", "blob"]);
    expect(after).not.toContain(userId);
  });

  it("pull_listsItemsFromCursor", async () => {
    const { token, userId } = await registerUser("sv-p2@x.com");
    const v = await makeVault(token);
    const a = item("QUE="), b = item("QkI="), c = item("Qw==");
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [a, b] }] });
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [c] }] });
    const res = await pullRaw(token, `?since=0&vaults=${v}:1:1`);
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).not.toContain(userId);
    const p = JSON.parse(text);
    expect(Object.keys(p)).toEqual(["items", "cursor", "hasMore", "shared"]);
    expect(Object.keys(p.shared)).toEqual(["vaults", "gone"]);
    expect(p.shared.gone).toEqual([]);
    const sv = p.shared.vaults[0];
    expect(Object.keys(sv)).toEqual([
      "id", "memberId", "role", "keyVersion", "lowestKeyVersion", "rekeyNeeded", "membersVersion", "home", "handoverTo",
      "wrappedKey", "wrappedKeyVersion", "items", "cursor", "hasMore",
    ]);
    expect(sv).toMatchObject({ id: v, role: "owner", keyVersion: 1, lowestKeyVersion: 1, rekeyNeeded: false, membersVersion: 1, cursor: 3, hasMore: false });
    expect(sv.items).toEqual([
      { id: b.id, version: 2, deleted: false, blob: "QkI=", keyVersion: 1 },
      { id: c.id, version: 3, deleted: false, blob: "Qw==", keyVersion: 1 },
    ]);
    // Past the end: no items, cursor stays where asked.
    const end = (await pull(token, `?vaults=${v}:3:1`)).shared.vaults[0];
    expect(end).toMatchObject({ items: [], cursor: 3, hasMore: false });
  });

  it("pull_unlistedMembership_arrivesFromZero", async () => {
    const { token } = await registerUser("sv-p3@x.com");
    const [v1, v2] = [await makeVault(token), await makeVault(token)];
    await push(token, { items: [], shared: [{ vault: v1, keyVersion: 1, items: [item()] }, { vault: v2, keyVersion: 1, items: [item(), item()] }] });
    const p = await pull(token, `?vaults=${v1}:1:1`);
    const byId = Object.fromEntries(p.shared.vaults.map((x: Json) => [x.id, x]));
    expect(byId[v1].items).toEqual([]);
    expect(byId[v2].items.length).toBe(2);
    expect(byId[v2].cursor).toBe(2);
    expect(p.shared.vaults.map((x: Json) => x.id)).toEqual([v1, v2].sort());
  });

  it("pull_emptyVaultsParam_listsAll", async () => {
    const { token } = await registerUser("sv-p4@x.com");
    const ids = [await makeVault(token), await makeVault(token), await makeVault(token)];
    const p = await pull(token, "?vaults=");
    expect(p.shared.vaults.map((x: Json) => x.id)).toEqual([...ids].sort());
    expect(p.shared.gone).toEqual([]);
    // An account with no vault still gets the key, with empty lists.
    const other = await registerUser("sv-p4b@x.com");
    expect((await pull(other.token, "?vaults=")).shared).toEqual({ vaults: [], gone: [] });
  });

  it("pull_unknownOrForeignVault_isGone", async () => {
    const a = await registerUser("sv-p5a@x.com");
    const b = await registerUser("sv-p5b@x.com");
    const foreign = await makeVault(a.token);
    await push(a.token, { items: [], shared: [{ vault: foreign, keyVersion: 1, items: [item()] }] });
    const random = uuid();
    const one = await (await pullRaw(b.token, `?vaults=${foreign}:0:1`)).text();
    const two = await (await pullRaw(b.token, `?vaults=${random}:0:1`)).text();
    expect(JSON.parse(one).shared).toEqual({ vaults: [], gone: [foreign] });
    expect(JSON.parse(two).shared).toEqual({ vaults: [], gone: [random] });
    expect(one.replace(foreign, "X")).toBe(two.replace(random, "X"));
  });

  it("pull_totalSharedItemsCappedAt500", async () => {
    const { token } = await registerUser("sv-p6@x.com");
    const [v1, v2] = [await makeVault(token), await makeVault(token)].sort();
    await seedRows(v1, 400);
    await seedRows(v2, 400);
    const p = await pull(token, "?vaults=");
    const [a, b] = p.shared.vaults;
    expect([a.id, b.id]).toEqual([v1, v2]);
    expect(a.items.length).toBe(400);
    expect(a.hasMore).toBe(false);
    expect(a.cursor).toBe(400);
    expect(b.items.length).toBe(100);
    expect(b.hasMore).toBe(true);
    expect(b.cursor).toBe(100);
    const p2 = await pull(token, `?vaults=${v1}:${a.cursor}:1,${v2}:${b.cursor}:1`);
    const [a2, b2] = p2.shared.vaults;
    expect(a2.items.length).toBe(0);
    expect(b2.items.length).toBe(300);
    expect(b2.hasMore).toBe(false);
    expect(b2.cursor).toBe(400);
    // A vault reached with no budget left says hasMore with its asked cursor (this id sorts last).
    const v3 = await makeVault(token, "ffffffff-ffff-4fff-8fff-ffffffffffff");
    await seedRows(v3, 1);
    const p3 = await pull(token, `?vaults=${v3}:0:1`);
    expect(p3.shared.vaults.map((x: Json) => x.id)).toEqual([v1, v2, v3]);
    expect(p3.shared.vaults.reduce((s: number, x: Json) => s + x.items.length, 0)).toBe(500);
    expect(p3.shared.vaults[2]).toMatchObject({ items: [], cursor: 0, hasMore: true });
  });

  it("pull_lowestKeyVersion", async () => {
    const { token } = await registerUser("sv-p7@x.com");
    const v = await makeVault(token);
    expect((await pull(token, "?vaults=")).shared.vaults[0].lowestKeyVersion).toBe(1);
    await env.DB.prepare("UPDATE shared_vaults SET key_version = 3 WHERE id = ?").bind(v).run();
    expect((await pull(token, "?vaults=")).shared.vaults[0].lowestKeyVersion).toBe(3);
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 3, items: [item()] }] });
    await env.DB.prepare(
      "INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version) VALUES (?, ?, 50, 0, 'QQ==', 4, 2), (?, ?, 51, 1, NULL, 0, 1)",
    ).bind(v, uuid(), v, uuid()).run();
    const sv = (await pull(token, "?vaults=")).shared.vaults[0];
    expect(sv.keyVersion).toBe(3);
    expect(sv.lowestKeyVersion).toBe(2);
  });

  it("pull_badVaultsParam_is400", async () => {
    const { token } = await registerUser("sv-p8@x.com");
    const id = uuid();
    const many = Array.from({ length: 21 }, () => `${uuid()}:0:1`).join(",");
    for (const q of [
      many,
      `${id}:0:1,${id}:2:1`,
      `${id}:0:1,${id.toUpperCase()}:2:1`,
      `${id}:x:1`,
      `${id}:0:y`,
      `${id}:-1:1`,
      `${id}:1.5:1`,
      `${id}:0`,
      `${id}:0:1:2:3`,
      `${id}:0:1:z`,
      `nope:0:1`,
      `${id}:1234567890123456:1`,
      `${id}::1`,
      `${id}:0:1,`,
    ]) {
      expect((await pullRaw(token, `?vaults=${encodeURIComponent(q)}`)).status, q).toBe(400);
    }
    expect((await pullRaw(token, `?vaults=${Array.from({ length: 20 }, () => `${uuid()}:0:1`).join(",")}`)).status).toBe(200);
  });
});

describe("shared vaults: push", () => {
  it("push_withoutShared_isByteIdenticalToLegacy", async () => {
    // Account A homes vaults with rows in them; account B has none. The same old-style pushes answer the same text.
    const a = await registerUser("sv-s1a@x.com");
    const b = await registerUser("sv-s1b@x.com");
    await makeVault(a.token);
    const v = await makeVault(a.token);
    await push(a.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] });
    const ids = ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"];
    for (const body of [{ items: [item("QUE=", ids[0])] }, { items: [] }, { items: [item("QkI=", ids[1]), item("Qw==", ids[0])] }]) {
      const ta = await (await push(a.token, body)).text();
      const tb = await (await push(b.token, body)).text();
      expect(ta).toBe(tb);
      expect(Object.keys(JSON.parse(ta))).toEqual(["versions", "cursor"]);
      expect(ta).not.toContain(a.userId);
    }
    expect(await (await push(a.token, { items: [] })).text()).toBe('{"versions":{},"cursor":3}');
  });

  it("push_writesRowsWithKeyVersion_andOwnCursor", async () => {
    const { token } = await registerUser("sv-s2@x.com");
    await push(token, { items: [item(), item(), item()] });
    const v = await makeVault(token);
    await env.DB.prepare("UPDATE shared_vaults SET key_version = 2 WHERE id = ?").bind(v).run();
    const a = item("QUE="), b = { id: uuid(), deleted: true, blob: null }, p = item("UA==");
    const res = await push(token, { items: [p], shared: [{ vault: v, keyVersion: 2, items: [a, b] }] });
    expect(res.status).toBe(200);
    const r = (await res.json()) as Json;
    expect(Object.keys(r)).toEqual(["versions", "cursor", "shared"]);
    expect(r.versions).toEqual({ [p.id]: 4 });
    expect(r.cursor).toBe(4);
    expect(r.shared).toEqual([{ vault: v, versions: { [a.id]: 1, [b.id]: 2 }, cursor: 2 }]);
    const rows = await env.DB.prepare("SELECT id, version, deleted, blob, size, key_version FROM shared_items WHERE vault_id = ? ORDER BY version")
      .bind(v).all<any>();
    expect(rows.results).toEqual([
      { id: a.id, version: 1, deleted: 0, blob: "QUE=", size: 4, key_version: 2 },
      { id: b.id, version: 2, deleted: 1, blob: null, size: 0, key_version: 2 },
    ]);
    const vr = await env.DB.prepare("SELECT cursor, bytes, item_count FROM shared_vaults WHERE id = ?").bind(v).first<any>();
    expect(vr).toEqual({ cursor: 2, bytes: 4, item_count: 1 });
    // Shared rows never show in the personal pull.
    expect((await pull(token)).items.map((x: Json) => x.id)).not.toContain(a.id);
  });

  it("push_emptyEntry", async () => {
    const { token } = await registerUser("sv-s3@x.com");
    const v = await makeVault(token);
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] });
    const r = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [] }] });
    expect(r).toEqual({ versions: {}, cursor: 0, shared: [{ vault: v, versions: {}, cursor: 2 }] });
  });

  it("push_notMember", async () => {
    const a = await registerUser("sv-s4a@x.com");
    const b = await registerUser("sv-s4b@x.com");
    const foreign = await makeVault(a.token);
    const random = uuid();
    const r = await pushJ(b.token, {
      items: [item()],
      shared: [{ vault: foreign, keyVersion: 1, items: [item()] }, { vault: random, keyVersion: 1, items: [] }],
    });
    expect(r.shared).toEqual([{ vault: foreign, error: "not_member" }, { vault: random, error: "not_member" }]);
    expect(r.cursor).toBe(1);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_items WHERE vault_id = ?").bind(foreign).first<{ n: number }>();
    expect(n!.n).toBe(0);
  });

  it("push_viewer_isForbidden", async () => {
    const a = await registerUser("sv-s5a@x.com");
    const b = await registerUser("sv-s5b@x.com");
    const v = await makeVault(a.token);
    await addMember(v, b.userId, "view");
    const r = await pushJ(b.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(r.shared).toEqual([{ vault: v, error: "forbidden" }]);
    // A viewer still reads it.
    const p = await pull(b.token, "?vaults=");
    expect(p.shared.vaults[0]).toMatchObject({ id: v, role: "view" });
    const vr = await env.DB.prepare("SELECT cursor FROM shared_vaults WHERE id = ?").bind(v).first<any>();
    expect(vr.cursor).toBe(0);
  });

  it("push_rosterIdByEditor_isForbidden_byOwner_isWritten", async () => {
    const a = await registerUser("sv-s6a@x.com");
    const b = await registerUser("sv-s6b@x.com");
    const v = await makeVault(a.token);
    await addMember(v, b.userId, "edit");
    const rid = await rosterId(v);
    const roster = { id: rid, deleted: false, blob: "Uk9TVEVS" };
    const byEditor = await pushJ(b.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), roster] }] });
    expect(byEditor.shared).toEqual([{ vault: v, error: "forbidden" }]);
    const editorOk = await pushJ(b.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(editorOk.shared[0].cursor).toBe(1);
    const byOwner = await pushJ(a.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ ...roster, id: rid.toUpperCase() }] }] });
    expect(byOwner.shared).toEqual([{ vault: v, versions: { [rid]: 2 }, cursor: 2 }]);
  });

  it("rosterItemId matches the vectors", async () => {
    expect(await rosterId("3f2a0b1c-4d5e-4f60-8172-93a4b5c6d7e8")).toBe("23644814-5564-5de8-8fad-710394c5f46d");
    expect(await rosterId("00000000-0000-4000-8000-000000000002")).toBe("40da6180-a992-5403-a6f5-abaf7c5dbdb7");
    expect(await rosterId("3F2A0B1C-4D5E-4F60-8172-93A4B5C6D7E8")).toBe("23644814-5564-5de8-8fad-710394c5f46d");
  });

  it("push_staleKeyVersion_isRekey", async () => {
    const { token } = await registerUser("sv-s7@x.com");
    const v = await makeVault(token);
    await env.DB.prepare("UPDATE shared_vaults SET key_version = 2 WHERE id = ?").bind(v).run();
    for (const kv of [1, 3]) {
      const r = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: kv, items: [item()] }] });
      expect(r.shared).toEqual([{ vault: v, error: "rekey" }]);
    }
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_items WHERE vault_id = ?").bind(v).first<{ n: number }>();
    expect(n!.n).toBe(0);
  });

  it("push_vaultOverBudget_reportsEntryError_personalStillWritten (bytes)", async () => {
    const { token, userId } = await registerUser("sv-s8@x.com");
    const [full, ok] = [await makeVault(token), await makeVault(token)];
    await env.DB.prepare(
      `INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version) VALUES (?, ?, 1, 0, 'x', ${NEAR_FULL}, 1)`,
    ).bind(full, uuid()).run();
    await env.DB.prepare(`UPDATE shared_vaults SET cursor = 1, bytes = ${NEAR_FULL}, item_count = 1 WHERE id = ?`).bind(full).run();
    const p = item("UA=="), s = item("QUE=");
    const res = await push(token, {
      items: [p],
      shared: [{ vault: full, keyVersion: 1, items: [item("A".repeat(100))] }, { vault: ok, keyVersion: 1, items: [s] }],
    });
    expect(res.status).toBe(200);
    const r = (await res.json()) as Json;
    expect(r.versions).toEqual({ [p.id]: 1 });
    expect(r.shared).toEqual([{ vault: full, error: "quota_exceeded" }, { vault: ok, versions: { [s.id]: 1 }, cursor: 1 }]);
    const fr = await env.DB.prepare("SELECT cursor, bytes, item_count FROM shared_vaults WHERE id = ?").bind(full).first<any>();
    expect(fr).toEqual({ cursor: 1, bytes: NEAR_FULL, item_count: 1 });
    const pi = await env.DB.prepare("SELECT version FROM items WHERE user_id = ? AND id = ?").bind(userId, p.id).first<any>();
    expect(pi.version).toBe(1);
  });

  it("push_vaultOverBudget_reportsEntryError_personalStillWritten (items)", async () => {
    const { token, userId } = await registerUser("sv-s9@x.com");
    const v = await makeVault(token);
    await seedRows(v, SHARED_LIMITS.vaultItems, 1, "QQ==");
    const p = item();
    const r = await pushJ(token, { items: [p], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(r.shared).toEqual([{ vault: v, error: "quota_exceeded" }]);
    expect(r.versions).toEqual({ [p.id]: 1 });
    // Replacing an existing row does not add to the count.
    const same = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id: "00000000-0000-4000-8000-000000000001", deleted: true, blob: null }] }] });
    expect(same.shared[0].cursor).toBe(SHARED_LIMITS.vaultItems + 1);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE user_id = ?").bind(userId).first<{ n: number }>();
    expect(n!.n).toBe(1);
  });

  it("push_personalQuotaFails_writesNothingShared", async () => {
    const { token, userId } = await registerUser("sv-s10@x.com");
    const v = await makeVault(token);
    await env.DB.prepare("INSERT INTO items (user_id, id, version, deleted, blob, size) VALUES (?, ?, 1, 0, 'x', 1073741800)").bind(userId, uuid()).run();
    await env.DB.prepare("UPDATE users SET cursor = 1 WHERE id = ?").bind(userId).run();
    const res = await push(token, { items: [item("A".repeat(100))], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(res.status).toBe(413);
    expect(((await res.json()) as Json).error).toBe("quota_exceeded");
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_items WHERE vault_id = ?").bind(v).first<{ n: number }>();
    expect(n!.n).toBe(0);
    const vr = await env.DB.prepare("SELECT cursor FROM shared_vaults WHERE id = ?").bind(v).first<any>();
    expect(vr.cursor).toBe(0);
  });

  it("push_replacingARowFreesItsBytes", async () => {
    const { token } = await registerUser("sv-s11@x.com");
    const v = await makeVault(token);
    const id = uuid();
    await env.DB.prepare(
      `INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version) VALUES (?, ?, 1, 0, 'x', ${NEAR_FULL}, 1)`,
    ).bind(v, id).run();
    await env.DB.prepare(`UPDATE shared_vaults SET cursor = 1, bytes = ${NEAR_FULL}, item_count = 1 WHERE id = ?`).bind(v).run();
    const r = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id, deleted: false, blob: "A".repeat(1000) }] }] });
    expect(r.shared).toEqual([{ vault: v, versions: { [id]: 2 }, cursor: 2 }]);
    const vr = await env.DB.prepare("SELECT bytes, item_count FROM shared_vaults WHERE id = ?").bind(v).first<any>();
    expect(vr).toEqual({ bytes: 1000, item_count: 1 });
  });

  it("push_validation_is400", async () => {
    const { token } = await registerUser("sv-s12@x.com");
    const v = await makeVault(token);
    const entry = (over: Record<string, unknown> = {}) => ({ vault: uuid(), keyVersion: 1, items: [], ...over });
    const bad: unknown[] = [
      Array.from({ length: 21 }, () => entry()),
      [entry({ items: Array.from({ length: 300 }, () => item()) }), entry({ items: Array.from({ length: 201 }, () => item()) })],
      [entry({ vault: v }), entry({ vault: v.toUpperCase() })],
      [entry({ items: [item("A".repeat(65_537))] })],
      [entry({ items: Array.from({ length: 501 }, () => item()) })],
      [entry({ vault: "nope" })],
      [entry({ keyVersion: 0 })],
      [entry({ keyVersion: 1.5 })],
      [entry({ keyVersion: "1" })],
      [entry({ items: "x" })],
      [entry({ items: [{ id: uuid(), deleted: false, blob: null }] })],
      [(() => { const x = item(); return entry({ items: [x, x] }); })()],
      [null],
      "x",
      null,
      {},
    ];
    for (const shared of bad) {
      expect((await push(token, { items: [item()], shared })).status).toBe(400);
    }
    // A failing shape writes nothing personal either.
    expect((await pushJ(token, { items: [] })).cursor).toBe(0);
    const okAtLimit = [entry({ vault: v, items: Array.from({ length: 300 }, () => item()) }), entry({ items: Array.from({ length: 200 }, () => item()) })];
    expect((await push(token, { items: [], shared: okAtLimit })).status).toBe(200);
  });
});

describe("shared vaults: delete", () => {
  it("delete_removesEverything_thenPullSaysGone", async () => {
    const { token } = await registerUser("sv-d1@x.com");
    const v = await makeVault(token);
    const keep = await makeVault(token);
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }, { vault: keep, keyVersion: 1, items: [item()] }] });
    await env.DB.prepare(
      "INSERT INTO shared_invites (id, vault_id, role, redeem_hash, preview_blob, key_blob, key_version, expires_at, created_by) VALUES (?, ?, 'edit', 'h', 'p', 'k', 1, '2099-01-01', 'm')",
    ).bind(uuid(), v).run();
    const res = await remove(token, v.toUpperCase());
    expect(res.status).toBe(204);
    for (const t of ["shared_items", "shared_members", "shared_invites"]) {
      const n = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE vault_id = ?`).bind(v).first<{ n: number }>();
      expect(n!.n, t).toBe(0);
    }
    expect(await env.DB.prepare("SELECT id FROM shared_vaults WHERE id = ?").bind(v).first()).toBeNull();
    const p = await pull(token, `?vaults=${v}:2:1,${keep}:0:1`);
    expect(p.shared.gone).toEqual([v]);
    expect(p.shared.vaults.map((x: Json) => x.id)).toEqual([keep]);
    expect(p.shared.vaults[0].items.length).toBe(1);
    expect((await remove(token, v)).status).toBe(404);
    // The id can be made again (it is free) and counts toward the limit only once.
    expect((await create(token, v)).status).toBe(201);
  });

  it("delete_byNonMember_is404", async () => {
    const a = await registerUser("sv-d2a@x.com");
    const b = await registerUser("sv-d2b@x.com");
    const v = await makeVault(a.token);
    const foreign = await remove(b.token, v);
    const random = await remove(b.token, uuid());
    expect(foreign.status).toBe(404);
    expect(random.status).toBe(404);
    expect(await foreign.json()).toEqual(await random.json());
    expect((await remove(b.token, "nope")).status).toBe(404);
    expect((await remove(b.token, "%E0%A4%A")).status).toBe(404);
    expect(await env.DB.prepare("SELECT id FROM shared_vaults WHERE id = ?").bind(v).first()).not.toBeNull();
  });

  it("delete_byEditor_is403", async () => {
    const a = await registerUser("sv-d3a@x.com");
    const b = await registerUser("sv-d3b@x.com");
    const v = await makeVault(a.token);
    await addMember(v, b.userId, "edit");
    const res = await remove(b.token, v);
    expect(res.status).toBe(403);
    expect(((await res.json()) as Json).error).toBe("forbidden");
    expect(await env.DB.prepare("SELECT id FROM shared_vaults WHERE id = ?").bind(v).first()).not.toBeNull();
  });

  it("deleteAccount_removesHomedVaults", async () => {
    const a = await registerUser("sv-d4a@x.com");
    const b = await registerUser("sv-d4b@x.com");
    const mine = await makeVault(a.token);
    const theirs = await makeVault(b.token);
    await addMember(mine, b.userId, "edit");
    await addMember(theirs, a.userId, "edit");
    await push(a.token, { items: [], shared: [{ vault: mine, keyVersion: 1, items: [item()] }, { vault: theirs, keyVersion: 1, items: [item()] }] });
    expect((await call("DELETE", "/v1/account", { authKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" }, a.token)).status).toBe(204);
    expect(await env.DB.prepare("SELECT id FROM shared_vaults WHERE id = ?").bind(mine).first()).toBeNull();
    for (const t of ["shared_items", "shared_members"]) {
      const n = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE vault_id = ?`).bind(mine).first<{ n: number }>();
      expect(n!.n, t).toBe(0);
    }
    const left = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_members WHERE user_id = ?").bind(a.userId).first<{ n: number }>();
    expect(left!.n).toBe(0);
    expect(await env.DB.prepare("SELECT id FROM shared_vaults WHERE id = ?").bind(theirs).first()).not.toBeNull();
    const items = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_items WHERE vault_id = ?").bind(theirs).first<{ n: number }>();
    expect(items!.n).toBe(1);
    const p = await pull(b.token, `?vaults=${mine}:0:1`);
    expect(p.shared.gone).toEqual([mine]);
    expect(p.shared.vaults.map((x: Json) => x.id)).toEqual([theirs]);
  });

  it("anotherAccountsToken_neverReadsOrWritesAVault", async () => {
    const a = await registerUser("sv-d5a@x.com");
    const b = await registerUser("sv-d5b@x.com");
    const v = await makeVault(a.token);
    await push(a.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item("U0VDUkVU")] }] });
    const pulled = await (await pullRaw(b.token, `?vaults=${v}:0:1`)).text();
    expect(pulled).not.toContain("U0VDUkVU");
    expect(JSON.parse(pulled).shared).toEqual({ vaults: [], gone: [v] });
    expect(JSON.parse(await (await pullRaw(b.token, "?vaults=")).text()).shared).toEqual({ vaults: [], gone: [] });
    const pushed = await pushJ(b.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(pushed.shared).toEqual([{ vault: v, error: "not_member" }]);
    expect((await remove(b.token, v)).status).toBe(404);
    const rows = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_items WHERE vault_id = ?").bind(v).first<{ n: number }>();
    expect(rows!.n).toBe(1);
    const ap = await (await pullRaw(a.token, "?vaults=")).text();
    expect(ap).not.toContain(a.userId);
    expect(ap).toContain("U0VDUkVU");
  });
});

/** An env whose DB counts every statement prepared (each `.first`/`.all`/`.run` runs one; a batch is one transaction). */
function countingEnv() {
  const counter = { statements: 0, calls: 0 };
  const DB = {
    prepare: (sql: string) => {
      counter.statements++;
      counter.calls++;
      return env.DB.prepare(sql);
    },
    batch: (s: Statement[]) => env.DB.batch(s),
  };
  return { counter, env: { ...env, DB } as any };
}

describe("shared vaults: follow-ups", () => {
  it("readVaultRows_nonMember_getsNoRows_evenWhenAskedDirectly", async () => {
    const a = await registerUser("sv-f1a@x.com");
    const b = await registerUser("sv-f1b@x.com");
    const v = await makeVault(a.token);
    await push(a.token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] });
    expect((await readVaultRows(env as any, a.userId, v, 0, 2, 500)).length).toBe(2);
    expect(await readVaultRows(env as any, b.userId, v, 0, 2, 500)).toEqual([]);
    // The member row goes between the membership read and the row read: still nothing.
    await env.DB.prepare("DELETE FROM shared_members WHERE vault_id = ? AND user_id = ?").bind(v, a.userId).run();
    expect(await readVaultRows(env as any, a.userId, v, 0, 2, 500)).toEqual([]);
  });

  it("pull_costs_oneStatementForAVaultWithNothingToPull", async () => {
    const { token, userId } = await registerUser("sv-f2@x.com");
    const v = await makeVault(token);
    await push(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] });
    const c1 = countingEnv();
    const r1 = await pullShared(c1.env, userId, [{ id: v, cursor: 2, membersVersion: 1 }]);
    expect(c1.counter.statements).toBe(1);
    expect(r1.vaults[0]).toMatchObject({ items: [], cursor: 2, hasMore: false });
    const c2 = countingEnv();
    const r2 = await pullShared(c2.env, userId, [{ id: v, cursor: 0, membersVersion: 1 }]);
    expect(c2.counter.statements).toBe(2);
    expect(r2.vaults[0]).toMatchObject({ cursor: 2, hasMore: false });
  });

  it("pull_paging_noProbeOnceBudgetIsUsed", async () => {
    const { token, userId } = await registerUser("sv-f3@x.com");
    const v1 = await makeVault(token, "10000000-0000-4000-8000-000000000001");
    const v2 = await makeVault(token, "10000000-0000-4000-8000-000000000002");
    const v3 = await makeVault(token, "10000000-0000-4000-8000-000000000003");
    await seedRows(v1, 400);
    await seedRows(v2, 400);
    await seedRows(v3, 1);
    const c = countingEnv();
    const r = await pullShared(c.env, userId, []);
    // Membership + v1 + v2; v3 is reported from its cursor without a rows query. Unlisted vaults also read their
    // members and invites (2 each).
    expect(c.counter.statements).toBe(12);
    expect(r.vaults.map((x) => [x.items.length, x.cursor, x.hasMore])).toEqual([[400, 400, false], [100, 100, true], [0, 0, true]]);
    const r2 = await pullShared(env as any, userId, [
      { id: v1, cursor: 400, membersVersion: 1 }, { id: v2, cursor: 100, membersVersion: 1 }, { id: v3, cursor: 0, membersVersion: 1 },
    ]);
    expect(r2.vaults.map((x) => [x.items.length, x.cursor, x.hasMore])).toEqual([[0, 400, false], [300, 400, false], [1, 1, false]]);
  });

  it("lowestKeyVersion_subqueryUsesThePartialIndex", async () => {
    const plan = await env.DB.prepare(
      "EXPLAIN QUERY PLAN SELECT MIN(key_version) FROM shared_items WHERE vault_id = ? AND blob IS NOT NULL",
    ).bind(uuid()).all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail).join(" | ")).toContain("shared_items_kv");
  });

  it("pull_repeatedVaultsParam_is400", async () => {
    const { token } = await registerUser("sv-f4@x.com");
    const res = await pullRaw(token, `?vaults=${uuid()}:0:1&vaults=${uuid()}:0:1`);
    expect(res.status).toBe(400);
    expect(((await res.json()) as Json).error).toBe("invalid_request");
    expect((await pullRaw(token, "?vaults=&vaults=")).status).toBe(400);
  });

  it("push_exactByteBoundary", async () => {
    const { token } = await registerUser("sv-f5@x.com");
    const v = await makeVault(token);
    await env.DB.prepare(
      "INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version) VALUES (?, ?, 1, 0, 'x', ?, 1)",
    ).bind(v, uuid(), SHARED_LIMITS.vaultBytes - 100).run();
    await env.DB.prepare("UPDATE shared_vaults SET cursor = 1 WHERE id = ?").bind(v).run();
    const id = uuid();
    const ok = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id, deleted: false, blob: "A".repeat(100) }] }] });
    expect(ok.shared).toEqual([{ vault: v, versions: { [id]: 2 }, cursor: 2 }]);
    expect((await env.DB.prepare("SELECT bytes FROM shared_vaults WHERE id = ?").bind(v).first<any>()).bytes).toBe(SHARED_LIMITS.vaultBytes);
    const over = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [{ id, deleted: false, blob: "A".repeat(101) }] }] });
    expect(over.shared).toEqual([{ vault: v, error: "quota_exceeded" }]);
  });

  it("push_exactItemBoundary", async () => {
    const { token } = await registerUser("sv-f6@x.com");
    const v = await makeVault(token);
    await seedRows(v, SHARED_LIMITS.vaultItems - 1);
    const ok = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(ok.shared[0].cursor).toBe(SHARED_LIMITS.vaultItems);
    expect((await env.DB.prepare("SELECT item_count FROM shared_vaults WHERE id = ?").bind(v).first<any>()).item_count).toBe(SHARED_LIMITS.vaultItems);
    const over = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
    expect(over.shared).toEqual([{ vault: v, error: "quota_exceeded" }]);
  });

  it("create_parallelSameId_oneAccount_201and200_twoAccounts_201and409", async () => {
    const a = await registerUser("sv-f7a@x.com");
    const b = await registerUser("sv-f7b@x.com");
    const id = uuid();
    const same = await Promise.all([create(a.token, id), create(a.token, id)]);
    expect(same.map((r) => r.status).sort()).toEqual([200, 201]);
    const [x, y] = await Promise.all(same.map((r) => r.json()));
    expect(x).toEqual(y);
    const id2 = uuid();
    const two = await Promise.all([create(a.token, id2), create(b.token, id2)]);
    expect(two.map((r) => r.status).sort()).toEqual([201, 409]);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_members WHERE vault_id = ?").bind(id2).first<{ n: number }>();
    expect(n!.n).toBe(1);
  });
});

describe("on this server", () => {
  const SHARED_KEYS: SettingKey[] = ["shared_vault_bytes", "shared_vault_items", "shared_vaults_per_account"];
  const clearShared = () => env.DB.prepare(`DELETE FROM settings WHERE key IN (${SHARED_KEYS.map(() => "?").join(", ")})`).bind(...SHARED_KEYS).run();

  it("limits_comeFromSettings", async () => {
    try {
      const { token } = await registerUser("sv-l1@x.com");
      saveSetting(env, "shared_vaults_per_account", "1");
      const v = await makeVault(token);
      const second = await create(token, uuid());
      expect(second.status).toBe(403);
      expect(await second.json()).toMatchObject({ error: "shared_vault_limit", limit: 1 });
      // The maker repeating its own id is still answered at the limit.
      expect((await create(token, v)).status).toBe(200);

      saveSetting(env, "shared_vault_items", "2");
      const two = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item(), item()] }] });
      expect(two.shared[0].cursor).toBe(2);
      const third = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] });
      expect(third.shared).toEqual([{ vault: v, error: "quota_exceeded" }]);
      saveSetting(env, "shared_vault_items", "-1");
      expect((await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item()] }] })).shared[0].cursor).toBe(3);

      saveSetting(env, "shared_vault_bytes", "20");
      // Three 4-character rows are in: 12 bytes. A 12-character blob takes the vault to 24.
      const over = await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item("QUJDREVGR0hJ")] }] });
      expect(over.shared).toEqual([{ vault: v, error: "quota_exceeded" }]);
      expect((await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item("QUJD")] }] })).shared[0].cursor).toBe(4);
      saveSetting(env, "shared_vault_bytes", "-1");
      expect((await pushJ(token, { items: [], shared: [{ vault: v, keyVersion: 1, items: [item("QUJDREVGR0hJ")] }] })).shared[0].cursor).toBe(5);

      // Back to the defaults: the account may make vaults up to five again.
      await clearShared();
      for (let i = 0; i < SHARED_LIMITS.vaultsPerAccount - 1; i++) await makeVault(token);
      expect(await (await create(token, uuid())).json()).toMatchObject({ error: "shared_vault_limit", limit: SHARED_LIMITS.vaultsPerAccount });
    } finally {
      await clearShared();
    }
  });

  it("a stored vaults-per-account value above the per-request cap behaves as the cap", async () => {
    try {
      const { token } = await registerUser("sv-l2@x.com");
      env.DB.prepare("INSERT INTO settings (key, value) VALUES ('shared_vaults_per_account', '50') ON CONFLICT(key) DO UPDATE SET value = excluded.value").execSync();
      for (let i = 0; i < SHARED_LIMITS.vaultsPerRequest; i++) await makeVault(token);
      const over = await create(token, uuid());
      expect(over.status).toBe(403);
      expect(await over.json()).toMatchObject({ error: "shared_vault_limit", limit: SHARED_LIMITS.vaultsPerRequest });
    } finally {
      await clearShared();
    }
  });

  it("the shared limit settings take -1 (no limit) for the budget and a positive number for each", () => {
    try {
      for (const [k, v] of [
        ["shared_vault_bytes", "0"], ["shared_vault_bytes", "-5"], ["shared_vault_bytes", "1.5"], ["shared_vault_bytes", "abc"],
        ["shared_vault_items", "0"], ["shared_vault_items", "-2"], ["shared_vault_items", ""],
        ["shared_vaults_per_account", "0"], ["shared_vaults_per_account", "-1"], ["shared_vaults_per_account", "x"],
        ["shared_vaults_per_account", "21"], ["shared_vaults_per_account", "50"],
      ] as [SettingKey, string][]) {
        expect(() => saveSetting(env, k, v), `${k}=${v}`).toThrow(expect.objectContaining({ code: "invalid_request", status: 400 }));
      }
      saveSetting(env, "shared_vault_bytes", "-1");
      saveSetting(env, "shared_vault_items", "100");
      saveSetting(env, "shared_vaults_per_account", "20");
      saveSetting(env, "shared_vaults_per_account", "12");
      const rows = env.DB.prepare("SELECT key, value FROM settings WHERE key LIKE 'shared_%' ORDER BY key").execSync<{ key: string; value: string }>().results;
      expect(rows).toEqual([
        { key: "shared_vault_bytes", value: "-1" },
        { key: "shared_vault_items", value: "100" },
        { key: "shared_vaults_per_account", value: "12" },
      ]);
    } finally {
      env.DB.prepare("DELETE FROM settings WHERE key LIKE 'shared_%'").execSync();
    }
  });

  it("the migration adds the five tables, and applying twice is a no-op", () => {
    const d = new Database(":memory:");
    expect(migrate(d, MIGRATIONS)).toContain("0012_shared_vaults.sql");
    expect(migrate(d, MIGRATIONS)).toEqual([]);
    const names = (d.sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'shared_%' ORDER BY name").all() as { name: string }[]).map((r) => r.name);
    expect(names).toEqual(["shared_invites", "shared_items", "shared_members", "shared_redeem_attempts", "shared_roster_versions", "shared_vaults"]);
    d.close();
  });
});
