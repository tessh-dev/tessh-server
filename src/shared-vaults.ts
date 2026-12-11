/**
 * Shared vaults (spec/sync-protocol.md § Shared spaces › Routes). A shared vault is its own item space with its own
 * cursor, key version and budget. This server makes and deletes vaults and syncs their rows inside GET/POST /v1/sync;
 * who is in a vault (invites, roles, key changes, hand over) is in shared-members.ts.
 *
 * Every read and write checks membership by the signed-in account. A non-member gets exactly what a missing vault
 * gets. User ids never go on the wire: members are named by their own random member id.
 */
import { authenticate, sha256Hex } from "./auth.ts";
import type { Statement } from "./db.ts";
import { HttpError, json, readJSON } from "./http.ts";
import type { Env } from "./index.ts";
import { SHARED_LIMITS, SHARED_LIMIT_SQL } from "./limits.ts";
import { vaultExtras, type VaultExtras } from "./shared-members.ts";
import { type NewItem, PAGE, UUID, invalid, parseItems } from "./sync.ts";

const NUM = /^\d{1,15}$/;

/** Roster versions kept per vault, and how many times the live-item limit a vault may hold in rows (tombstones included). */
const ROSTER_VERSIONS_KEPT = 100;
const TOTAL_ROW_FACTOR = 3;

const notFound = () => new HttpError("not_found", 404, "No such shared vault");

export interface SharedVaultAnswer extends VaultExtras {
  id: string;
  memberId: string;
  role: string;
  keyVersion: number;
  lowestKeyVersion: number;
  rekeyNeeded: boolean;
  membersVersion: number;
  items: { id: string; version: number; deleted: boolean; blob: string | null; keyVersion: number | null }[];
  cursor: number;
  hasMore: boolean;
}

type EntryResult = { vault: string; versions: Record<string, number>; cursor: number } | { vault: string; error: string };

/** `"tessh/v1/shared-roster-id|" + lowercase vault uuid`, SHA-256, first 16 bytes, version 5 and RFC 4122 variant. */
export async function rosterItemId(vaultId: string): Promise<string> {
  const hex = (await sha256Hex(`tessh/v1/shared-roster-id|${vaultId.toLowerCase()}`)).slice(0, 32).split("");
  hex[12] = "5";
  hex[16] = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  const h = hex.join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * `vaults=<id>:<cursor>:<membersVersion>[:<keyVersion>],…`: 0 to 20 entries, ids unique, the numbers 1 to 15 digits.
 * A three-number entry means key version 0.
 */
export function parseVaultsParam(raw: string): { id: string; cursor: number; membersVersion: number; keyVersion: number }[] {
  if (raw === "") return [];
  const parts = raw.split(",");
  if (parts.length > SHARED_LIMITS.vaultsPerRequest) throw invalid(`At most ${SHARED_LIMITS.vaultsPerRequest} vaults per request`);
  const seen = new Set<string>();
  return parts.map((p) => {
    const f = p.split(":");
    if ((f.length !== 3 && f.length !== 4) || !UUID.test(f[0]) || !f.slice(1).every((x) => NUM.test(x))) {
      throw invalid("vaults must be <id>:<cursor>:<membersVersion>[:<keyVersion>],…");
    }
    const id = f[0].toLowerCase();
    if (seen.has(id)) throw invalid("Duplicate vault id");
    seen.add(id);
    return { id, cursor: Number(f[1]), membersVersion: Number(f[2]), keyVersion: f.length === 4 ? Number(f[3]) : 0 };
  });
}

type RowOut = SharedVaultAnswer["items"][number];

/**
 * Rows of one vault with `since < version <= upTo`, at most `limit`, scoped by membership in SQL: a caller who is not a
 * member gets no rows whatever the JS side believes.
 */
export async function readVaultRows(env: Env, userId: string, vaultId: string, since: number, upTo: number, limit: number): Promise<RowOut[]> {
  const { results } = await env.DB.prepare(
    `SELECT id, version, deleted, blob, key_version FROM shared_items
     WHERE vault_id = ?1 AND version > ?2 AND version <= ?3
       AND EXISTS (SELECT 1 FROM shared_members WHERE vault_id = ?1 AND user_id = ?4)
     ORDER BY version LIMIT ?5`,
  )
    .bind(vaultId, since, upTo, userId, limit)
    .all<{ id: string; version: number; deleted: number; blob: string | null; key_version: number | null }>();
  return results.map((r) => ({ id: r.id, version: r.version, deleted: r.deleted === 1, blob: r.blob, keyVersion: r.key_version }));
}

/**
 * Every vault the caller is a member of (ascending by id), listed or not; an unlisted one is read from cursor 0.
 * At most PAGE shared rows in all, filled in vault order. `gone`: listed ids the caller is not a member of.
 * One membership query (with each vault's cursor), then one row query only for a vault with something past its
 * cursor while row budget is left. Rows are read up to the cursor seen in the membership query, so `hasMore` is
 * simply `cursor > last returned`.
 */
export async function pullShared(
  env: Env,
  userId: string,
  asked: (Omit<ReturnType<typeof parseVaultsParam>[number], "keyVersion"> & { keyVersion?: number })[],
): Promise<{ vaults: SharedVaultAnswer[]; gone: string[] }> {
  // `lowest` uses the partial index shared_items_kv (vault_id, key_version) WHERE blob IS NOT NULL.
  const { results: mine } = await env.DB.prepare(
    `SELECT v.id, m.id AS member_id, m.role, v.cursor, v.key_version, v.rekey_needed, v.members_version,
            (SELECT MIN(key_version) FROM shared_items WHERE vault_id = v.id AND blob IS NOT NULL) AS lowest,
            v.handover_to, m.wrapped_key, m.wrapped_key_version,
            (SELECT hm.id FROM shared_members hm WHERE hm.vault_id = v.id AND hm.user_id = v.home_user_id) AS home
     FROM shared_members m JOIN shared_vaults v ON v.id = m.vault_id WHERE m.user_id = ? ORDER BY v.id`,
  )
    .bind(userId)
    .all<{ id: string; member_id: string; role: string; cursor: number; key_version: number; rekey_needed: number; members_version: number; lowest: number | null;
      handover_to: string | null; wrapped_key: string | null; wrapped_key_version: number | null; home: string | null }>();
  const since = new Map(asked.map((x) => [x.id, x.cursor]));
  const known = new Map(asked.map((x) => [x.id, x]));
  let budget = PAGE;
  const vaults: SharedVaultAnswer[] = [];
  for (const v of mine) {
    const from = since.get(v.id) ?? 0;
    const items = budget > 0 && v.cursor > from ? await readVaultRows(env, userId, v.id, from, v.cursor, budget) : [];
    budget -= items.length;
    const cursor = items.length ? items[items.length - 1].version : from;
    vaults.push({
      id: v.id,
      memberId: v.member_id,
      role: v.role,
      keyVersion: v.key_version,
      lowestKeyVersion: v.lowest ?? v.key_version,
      rekeyNeeded: v.rekey_needed === 1,
      membersVersion: v.members_version,
      ...(await vaultExtras(env, v, v.role === "owner", known.get(v.id))),
      items,
      cursor,
      hasMore: v.cursor > cursor,
    });
  }
  const member = new Set(mine.map((v) => v.id));
  return { vaults, gone: asked.filter((x) => !member.has(x.id)).map((x) => x.id) };
}

/**
 * `shared:[{vault, keyVersion, items}]`: at most 20 entries, vaults unique, at most PAGE items across all entries,
 * each item validated like a personal one. Anything else is 400 for the whole request.
 */
export function parseSharedPush(body: unknown): { vault: string; keyVersion: number; items: NewItem[] }[] {
  const raw = (body as Record<string, unknown>).shared;
  if (!Array.isArray(raw)) throw invalid("shared must be an array");
  if (raw.length > SHARED_LIMITS.vaultsPerRequest) throw invalid(`At most ${SHARED_LIMITS.vaultsPerRequest} vaults per request`);
  const seen = new Set<string>();
  let total = 0;
  return raw.map((e) => {
    if (typeof e !== "object" || e === null || Array.isArray(e)) throw invalid("Invalid shared entry");
    const { vault, keyVersion } = e as Record<string, unknown>;
    if (typeof vault !== "string" || !UUID.test(vault)) throw invalid("vault must be a UUID");
    const id = vault.toLowerCase();
    if (seen.has(id)) throw invalid("Duplicate vault");
    seen.add(id);
    if (typeof keyVersion !== "number" || !Number.isSafeInteger(keyVersion) || keyVersion < 1) {
      throw invalid("keyVersion must be a positive integer");
    }
    const items = parseItems(e);
    total += items.length;
    if (total > PAGE) throw invalid(`At most ${PAGE} shared items per push`);
    return { vault: id, keyVersion, items };
  });
}

/** Each entry in order, in its own transaction. One entry's error never affects another entry. */
export async function pushShared(env: Env, userId: string, entries: ReturnType<typeof parseSharedPush>): Promise<EntryResult[]> {
  const out: EntryResult[] = [];
  for (const e of entries) out.push(e.items.length === 0 ? await emptyEntry(env, userId, e.vault) : await writeEntry(env, userId, e));
  return out;
}

async function emptyEntry(env: Env, userId: string, vault: string): Promise<EntryResult> {
  const v = await env.DB.prepare(
    "SELECT v.cursor FROM shared_vaults v JOIN shared_members m ON m.vault_id = v.id AND m.user_id = ? WHERE v.id = ?",
  )
    .bind(userId, vault)
    .first<{ cursor: number }>();
  return v ? { vault, versions: {}, cursor: v.cursor } : { vault, error: "not_member" };
}

/**
 * One batch, the shape of writeItems: bump the vault cursor only when the key version is current and the caller
 * may write (owner, or editor not touching the roster id); write rows with versions derived from the bumped cursor
 * (NULL, so NOT NULL rolls back, when the caller may not write); recount the vault; a guard row that violates a CHECK
 * when the vault is over its own budget.
 */
async function writeEntry(env: Env, userId: string, e: { vault: string; keyVersion: number; items: NewItem[] }): Promise<EntryResult> {
  const n = e.items.length;
  const roster = await rosterItemId(e.vault);
  const rosterBlob = e.items.find((it) => it.id === roster && !it.deleted && it.blob)?.blob ?? null;
  // The roster row and the vault row itself are the owners' to write.
  const touchesRoster = e.items.some((it) => it.id === roster || it.id === e.vault) ? 1 : 0;
  // Limits come from settings (SHARED_LIMIT_SQL), read by the guard inside the same transaction.
  const may = `id = ?1 AND key_version = ?2 AND EXISTS (SELECT 1 FROM shared_members WHERE vault_id = ?1 AND user_id = ?3
    AND (role = 'owner' OR (role = 'edit' AND ?4 = 0)))`;
  const stmts = [
    env.DB.prepare(`UPDATE shared_vaults SET cursor = cursor + ?5 WHERE ${may} RETURNING cursor`)
      .bind(e.vault, e.keyVersion, userId, touchesRoster, n),
    ...e.items.map((it, i) =>
      env.DB.prepare(
        `INSERT INTO shared_items (vault_id, id, version, deleted, blob, size, key_version)
         VALUES (?1, ?5, (SELECT cursor FROM shared_vaults WHERE ${may}) - ?6, ?7, ?8, ?9, ?2)
         ON CONFLICT (vault_id, id) DO UPDATE SET version = excluded.version, deleted = excluded.deleted,
           blob = excluded.blob, size = excluded.size, key_version = excluded.key_version`,
      ).bind(e.vault, e.keyVersion, userId, touchesRoster, it.id, n - 1 - i, it.deleted ? 1 : 0, it.blob, it.size),
    ),
    // A roster write is a membership change: bump the version and keep the roster under it, in this transaction.
    ...(rosterBlob === null
      ? []
      : [
          env.DB.prepare("UPDATE shared_vaults SET members_version = members_version + 1 WHERE id = ?").bind(e.vault),
          env.DB.prepare(
            "INSERT INTO shared_roster_versions (vault_id, version, roster, key_version) SELECT id, members_version, ?2, ?3 FROM shared_vaults WHERE id = ?1",
          ).bind(e.vault, rosterBlob, e.keyVersion),
          // Only the newest 100 versions are kept.
          env.DB.prepare(
            `DELETE FROM shared_roster_versions WHERE vault_id = ?1 AND version < (
               SELECT MIN(version) FROM (SELECT version FROM shared_roster_versions WHERE vault_id = ?1 ORDER BY version DESC LIMIT ${ROSTER_VERSIONS_KEPT}))`,
          ).bind(e.vault),
        ]),
    env.DB.prepare(
      `UPDATE shared_vaults SET bytes = (SELECT COALESCE(SUM(size), 0) FROM shared_items WHERE vault_id = ?1),
         item_count = (SELECT COUNT(*) FROM shared_items WHERE vault_id = ?1 AND deleted = 0) WHERE id = ?1`,
    ).bind(e.vault),
    env.DB.prepare(
      `INSERT INTO quota_guard (ok) SELECT 0 FROM shared_vaults WHERE id = ?1
         AND (bytes > ${SHARED_LIMIT_SQL.vaultBytes} OR item_count > ${SHARED_LIMIT_SQL.vaultItems}
           OR (SELECT COUNT(*) FROM shared_items WHERE vault_id = ?1) > ${TOTAL_ROW_FACTOR} * ${SHARED_LIMIT_SQL.vaultItems})`,
    ).bind(e.vault),
  ];
  let res;
  try {
    res = await env.DB.batch(stmts);
  } catch (err) {
    const m = String(err);
    if (m.includes("NOT NULL")) return { vault: e.vault, error: await whyRefused(env, userId, e.vault, e.keyVersion, touchesRoster === 1) };
    if (m.includes("quota_guard") || m.includes("CHECK constraint")) return { vault: e.vault, error: "quota_exceeded" };
    throw err;
  }
  const cursor = (res[0].results[0] as { cursor: number } | undefined)?.cursor;
  if (cursor === undefined) return { vault: e.vault, error: await whyRefused(env, userId, e.vault, e.keyVersion, touchesRoster === 1) };
  const versions: Record<string, number> = {};
  e.items.forEach((it, i) => (versions[it.id] = cursor - (n - 1 - i)));
  return { vault: e.vault, versions, cursor };
}

/** The write was refused inside the batch: re-read to say why. Membership first, so a non-member learns nothing. */
async function whyRefused(env: Env, userId: string, vault: string, keyVersion: number, touchesRoster: boolean): Promise<string> {
  const r = await env.DB.prepare(
    "SELECT v.key_version, m.role FROM shared_vaults v JOIN shared_members m ON m.vault_id = v.id AND m.user_id = ? WHERE v.id = ?",
  )
    .bind(userId, vault)
    .first<{ key_version: number; role: string }>();
  if (!r) return "not_member";
  if (r.role === "view" || (r.role !== "owner" && touchesRoster)) return "forbidden";
  // A state change between the batch and this read (a role change, say) also lands here: pull and retry.
  return "rekey";
}

async function createVault(req: Request, env: Env): Promise<Response> {
  const a = await authenticate(req, env);
  const b = await readJSON<unknown>(req);
  if (typeof b !== "object" || b === null || Array.isArray(b)) throw invalid("Invalid body");
  const raw = (b as Record<string, unknown>).id;
  if (typeof raw !== "string" || !UUID.test(raw)) throw invalid("id must be a UUID");
  const id = raw.toLowerCase();
  const now = new Date().toISOString();
  // Both guarded in SQL (the limit read from settings in the same transaction), so parallel makes at the limit leave
  // exactly that many vaults.
  const [made] = await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO shared_vaults (id, home_user_id, created_at) SELECT ?2, ?1, ?3
       WHERE (SELECT COUNT(*) FROM shared_vaults WHERE home_user_id = ?1) < ${SHARED_LIMIT_SQL.vaultsPerAccount}
         AND (SELECT COUNT(*) FROM shared_members WHERE user_id = ?1) < ${SHARED_LIMIT_SQL.vaultsJoined}
         AND NOT EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?2)`,
    ).bind(a.userId, id, now),
    env.DB.prepare(
      `INSERT INTO shared_members (id, vault_id, user_id, role, created_at) SELECT ?3, ?2, ?1, 'owner', ?4
       WHERE EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?2 AND home_user_id = ?1)
         AND NOT EXISTS (SELECT 1 FROM shared_members WHERE vault_id = ?2)`,
    ).bind(a.userId, id, crypto.randomUUID(), now),
  ]);
  const r = await env.DB.prepare(
    `SELECT v.home_user_id, v.key_version, m.id AS member_id, m.role FROM shared_vaults v
     LEFT JOIN shared_members m ON m.vault_id = v.id AND m.user_id = ?2 WHERE v.id = ?1`,
  )
    .bind(id, a.userId)
    .first<{ home_user_id: string; key_version: number; member_id: string | null; role: string | null }>();
  if (!r) {
    const l = await env.DB.prepare(
      `SELECT ${SHARED_LIMIT_SQL.vaultsPerAccount} AS n, (SELECT COUNT(*) FROM shared_vaults WHERE home_user_id = ?1) AS homed,
              ${SHARED_LIMIT_SQL.vaultsJoined} AS joined_max`,
    )
      .bind(a.userId)
      .first<{ n: number; homed: number; joined_max: number }>();
    if (l && l.homed < l.n) throw new HttpError("joined_limit", 403, "This account is in as many shared vaults as it can be", { limit: l.joined_max });
    throw new HttpError("shared_vault_limit", 403, "This account has made as many shared vaults as it can", { limit: l?.n ?? SHARED_LIMITS.vaultsPerAccount });
  }
  if (r.home_user_id !== a.userId || r.member_id === null || r.role !== "owner") {
    throw new HttpError("vault_exists", 409, "That vault id is taken");
  }
  return json({ vault: id, memberId: r.member_id, role: "owner", keyVersion: r.key_version }, made.meta.changes ? 201 : 200);
}

async function deleteVault(req: Request, env: Env, raw: string): Promise<Response> {
  const a = await authenticate(req, env);
  if (!UUID.test(raw)) throw notFound();
  const id = raw.toLowerCase();
  const m = await env.DB.prepare("SELECT role FROM shared_members WHERE vault_id = ? AND user_id = ?").bind(id, a.userId).first<{ role: string }>();
  if (!m) throw notFound();
  if (m.role !== "owner") throw new HttpError("forbidden", 403, "Only an owner can delete a shared vault");
  try {
    await env.DB.batch([
      // Still an owner inside the transaction, or nothing is deleted.
      env.DB.prepare(
        "INSERT INTO quota_guard (ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM shared_members WHERE vault_id = ? AND user_id = ? AND role = 'owner')",
      ).bind(id, a.userId),
      ...["shared_items", "shared_invites", "shared_roster_versions", "shared_members"].map((t) => env.DB.prepare(`DELETE FROM ${t} WHERE vault_id = ?`).bind(id)),
      env.DB.prepare("DELETE FROM shared_vaults WHERE id = ?").bind(id),
    ]);
  } catch (e) {
    const s = String(e);
    if (s.includes("quota_guard") || s.includes("CHECK constraint")) throw notFound();
    throw e;
  }
  return new Response(null, { status: 204 });
}

/** For DELETE /v1/account (and the admin delete): vaults the account homes, with their rows, members, invites; then its member rows elsewhere. */
export function deleteHomedVaultsStatements(env: Env, userId: string): Statement[] {
  const homed = "SELECT id FROM shared_vaults WHERE home_user_id = ?";
  return [
    ...["shared_items", "shared_invites", "shared_roster_versions", "shared_members"].map((t) =>
      env.DB.prepare(`DELETE FROM ${t} WHERE vault_id IN (${homed})`).bind(userId),
    ),
    env.DB.prepare("DELETE FROM shared_vaults WHERE home_user_id = ?").bind(userId),
    // Vaults the account leaves behind need a key change, and a hand over offered to it lapses.
    env.DB.prepare(
      `UPDATE shared_vaults SET rekey_needed = 1, members_version = members_version + 1,
         handover_to = CASE WHEN handover_to IN (SELECT id FROM shared_members WHERE user_id = ?1) THEN NULL ELSE handover_to END
       WHERE id IN (SELECT vault_id FROM shared_members WHERE user_id = ?1)`,
    ).bind(userId),
    env.DB.prepare("DELETE FROM shared_invites WHERE vault_id IN (SELECT vault_id FROM shared_members WHERE user_id = ?)").bind(userId),
    env.DB.prepare("DELETE FROM shared_redeem_attempts WHERE subject = ?").bind(`u:${userId}`),
    env.DB.prepare("DELETE FROM shared_members WHERE user_id = ?").bind(userId),
  ];
}

export async function sharedVaultRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (pathname === "/v1/shared/vaults" && req.method === "POST") return createVault(req, env);
  const m = /^\/v1\/shared\/vaults\/([^/]+)$/.exec(pathname);
  if (m && req.method === "DELETE") return deleteVault(req, env, m[1]);
  return null;
}
