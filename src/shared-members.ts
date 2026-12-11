/**
 * Who is in a shared vault (spec/sync-protocol.md § Shared spaces): invite links, joining, roles, removal and leaving,
 * key changes (`rekey`), and handing the home over. Rows and rosters travel in /v1/sync (shared-vaults.ts).
 *
 * Every route checks membership by the signed-in account first; a non-member gets exactly what a missing vault gets.
 * User ids never go on the wire: people are named by their member id. Invite secrets, join records and keys are
 * stored as given and never logged.
 */
import { authenticate, sha256Hex, timingSafeEqualHex } from "./auth.ts";
import { HttpError, clientIP, json, limitKey, readJSON } from "./http.ts";
import type { Env } from "./index.ts";
import { SHARED_LIMITS, SHARED_LIMIT_SQL } from "./limits.ts";
import { ed25519Blob } from "./sshsig.ts";
import { sharingKeyFields } from "./sharing-key.ts";
import { UUID } from "./sync.ts";

const bad = (msg: string) => new HttpError("bad_request", 400, msg);
const notFound = () => new HttpError("not_found", 404, "No such shared vault");
const forbidden = (msg: string) => new HttpError("forbidden", 403, msg);
const notAvailable = () => new HttpError("not_available", 404, "This invite is not available");

const MAX_PREVIEW = 4096;
const MAX_KEY_BLOB = 32768;
const MAX_JOIN_RECORD = 8192;
const MAX_WRAPPED_KEY = 8192;
const MAX_WRAPS = SHARED_LIMITS.vaultMembers;
const HOUR = 60 * 60 * 1000;

const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const B64URL = (len: number) => new RegExp(`^[A-Za-z0-9_-]{${len}}$`);
const SIG_RE = B64URL(86);
const TOKEN_RE = B64URL(43);
const HASH_RE = /^[0-9a-f]{64}$/;

// ---- Sync answer ----

export interface VaultExtras {
  home: string | null;
  handoverTo: string | null;
  wrappedKey: string | null;
  wrappedKeyVersion: number | null;
  members?: MemberOut[];
  /** Every roster version above the one the device holds, ascending, at most 50; sent with `members`. */
  rosterChain?: { version: number; roster: string; keyVersion: number }[];
  invites?: { id: string; role: string; expiresAt: string; createdBy: string }[];
}

interface MemberOut {
  memberId: string;
  email: string;
  role: string;
  signerPublicKey: string | null;
  sharingPublicKey: string | null;
  sharingKeySig: string | null;
  joinRecord: string | null;
  joinKeyVersion: number | null;
  inviteId: string | null;
  inviteSig: string | null;
}

interface VaultPullRow {
  id: string;
  key_version: number;
  members_version: number;
  handover_to: string | null;
  wrapped_key: string | null;
  wrapped_key_version: number | null;
  home: string | null;
}

/** The member-related fields of one vault in the sync answer, for a member who holds `asked` (or nothing). */
export async function vaultExtras(
  env: Env,
  v: VaultPullRow,
  isOwner: boolean,
  asked: { membersVersion: number; keyVersion?: number } | undefined,
): Promise<VaultExtras> {
  const out: VaultExtras = { home: v.home, handoverTo: v.handover_to, wrappedKey: null, wrappedKeyVersion: null };
  if (v.wrapped_key !== null && v.wrapped_key_version !== null && v.wrapped_key_version > (asked?.keyVersion ?? 0)) {
    out.wrappedKey = v.wrapped_key;
    out.wrappedKeyVersion = v.wrapped_key_version;
  }
  if ((asked?.membersVersion ?? 0) === v.members_version) return out;
  const { results } = await env.DB.prepare(
    `SELECT m.id, m.role, m.join_record, m.join_key_version, m.invite_id, m.invite_sig, u.email, u.signer_public_key,
            u.encrypted_sharing_key, u.sharing_public_key, u.sharing_key_sig
     FROM shared_members m JOIN users u ON u.id = m.user_id WHERE m.vault_id = ? ORDER BY m.id`,
  )
    .bind(v.id)
    .all<{
      id: string; role: string; join_record: string | null; join_key_version: number | null; invite_id: string | null; invite_sig: string | null;
      email: string; signer_public_key: string; encrypted_sharing_key: string | null; sharing_public_key: string | null; sharing_key_sig: string | null;
    }>();
  out.members = results.map((r) => {
    const key = sharingKeyFields(r);
    const blob = ed25519Blob(r.signer_public_key);
    return {
      memberId: r.id,
      email: r.email,
      role: r.role,
      signerPublicKey: blob ? Buffer.from(blob.subarray(blob.length - 32)).toString("base64url") : null,
      sharingPublicKey: key.sharingPublicKey,
      sharingKeySig: key.sharingKeySig,
      joinRecord: r.join_record,
      joinKeyVersion: r.join_key_version,
      inviteId: r.invite_id,
      inviteSig: r.invite_sig,
    };
  });
  const chain = await env.DB.prepare(
    "SELECT version, roster, key_version FROM shared_roster_versions WHERE vault_id = ? AND version > ? ORDER BY version LIMIT 50",
  )
    .bind(v.id, asked?.membersVersion ?? 0)
    .all<{ version: number; roster: string; key_version: number }>();
  out.rosterChain = chain.results.map((r) => ({ version: r.version, roster: r.roster, keyVersion: r.key_version }));
  if (isOwner) {
    const inv = await env.DB.prepare(
      "SELECT id, role, expires_at, created_by FROM shared_invites WHERE vault_id = ? AND expires_at > ? ORDER BY expires_at, id",
    )
      .bind(v.id, new Date().toISOString())
      .all<{ id: string; role: string; expires_at: string; created_by: string }>();
    out.invites = inv.results.map((i) => ({ id: i.id, role: i.role, expiresAt: i.expires_at, createdBy: i.created_by }));
  }
  return out;
}

// ---- Helpers ----

function object(b: unknown): Record<string, unknown> {
  if (typeof b !== "object" || b === null || Array.isArray(b)) throw bad("Invalid body");
  return b as Record<string, unknown>;
}

function uuidParam(raw: string): string | null {
  return UUID.test(raw) ? raw.toLowerCase() : null;
}

function base64Field(v: unknown, name: string, max: number): string {
  if (typeof v !== "string" || v.length === 0 || v.length > max || v.length % 4 !== 0 || !B64.test(v)) throw bad(`Invalid ${name}`);
  return v;
}

function uuidField(v: unknown, name: string): string {
  if (typeof v !== "string" || !UUID.test(v)) throw bad(`${name} must be a UUID`);
  return v.toLowerCase();
}

function versionField(v: unknown, name: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 1) throw bad(`${name} must be a positive integer`);
  return v;
}

interface Me {
  userId: string;
  memberId: string;
  role: string;
  home: boolean;
}

/** The caller's membership in a vault, or the same 404 a missing vault gives. */
async function membership(env: Env, userId: string, vault: string): Promise<Me> {
  const r = await env.DB.prepare(
    `SELECT m.id, m.role, v.home_user_id FROM shared_members m JOIN shared_vaults v ON v.id = m.vault_id
     WHERE m.vault_id = ? AND m.user_id = ?`,
  )
    .bind(vault, userId)
    .first<{ id: string; role: string; home_user_id: string }>();
  if (!r) throw notFound();
  return { userId, memberId: r.id, role: r.role, home: r.home_user_id === userId };
}

async function ownerOf(env: Env, userId: string, vault: string, what: string): Promise<Me> {
  const me = await membership(env, userId, vault);
  if (me.role !== "owner") throw forbidden(`Only an owner can ${what}`);
  return me;
}

/** Trips quota_guard's CHECK, rolling the whole batch back, when `cond` (a SELECT-able predicate) holds. */
const abortIf = (env: Env, cond: string, ...params: (string | number)[]) =>
  env.DB.prepare(`INSERT INTO quota_guard (ok) SELECT 0 WHERE ${cond}`).bind(...params);

const guardTripped = (e: unknown) => {
  const s = String(e);
  return s.includes("quota_guard") || s.includes("CHECK constraint");
};

const bump = (env: Env, vault: string) => env.DB.prepare("UPDATE shared_vaults SET members_version = members_version + 1 WHERE id = ?").bind(vault);

// ---- Invites ----

async function createInvite(req: Request, env: Env, rawVault: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  const b = object(await readJSON<unknown>(req));
  if (!vault) throw notFound();
  const me = await ownerOf(env, a.userId, vault, "make an invite");
  const id = uuidField(b.id, "id");
  if (b.role !== "edit" && b.role !== "view") throw bad("role must be edit or view");
  const role = b.role;
  if (typeof b.redeemHash !== "string" || !HASH_RE.test(b.redeemHash)) throw bad("Invalid redeemHash");
  const preview = base64Field(b.previewBlob, "previewBlob", MAX_PREVIEW);
  const keyBlob = base64Field(b.keyBlob, "keyBlob", MAX_KEY_BLOB);
  const keyVersion = versionField(b.keyVersion, "keyVersion");
  if (typeof b.inviteSig !== "string" || !SIG_RE.test(b.inviteSig)) throw bad("Invalid inviteSig");
  const now = new Date();
  const created = now.toISOString();
  const expires = new Date(now.getTime() + SHARED_LIMITS.inviteLifetimeMs).toISOString();
  const [, ins] = await env.DB.batch([
    // Expired invites go on the way: they count for nothing and are never shown.
    env.DB.prepare("DELETE FROM shared_invites WHERE vault_id = ? AND expires_at <= ?").bind(vault, created),
    env.DB.prepare(
      `INSERT INTO shared_invites (id, vault_id, role, redeem_hash, preview_blob, key_blob, key_version, expires_at, created_by, invite_sig, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
       WHERE EXISTS (SELECT 1 FROM shared_members WHERE id = ?9 AND vault_id = ?2 AND role = 'owner')
         AND EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?2 AND key_version = ?7)
         AND NOT EXISTS (SELECT 1 FROM shared_invites WHERE id = ?1)
         AND (SELECT COUNT(*) FROM shared_invites WHERE vault_id = ?2 AND expires_at > ?11) < ${SHARED_LIMITS.invitesPerVault}`,
    ).bind(id, vault, role, b.redeemHash, preview, keyBlob, keyVersion, expires, me.memberId, b.inviteSig, created),
    env.DB.prepare(
      `UPDATE shared_vaults SET members_version = members_version + 1
       WHERE id = ?1 AND EXISTS (SELECT 1 FROM shared_invites WHERE id = ?2 AND vault_id = ?1 AND created_at = ?3)`,
    ).bind(vault, id, created),
  ]);
  if (ins.meta.changes > 0) return json({ id, expiresAt: expires }, 201);
  const same = await env.DB.prepare("SELECT vault_id, created_by, expires_at, redeem_hash FROM shared_invites WHERE id = ?")
    .bind(id)
    .first<{ vault_id: string; created_by: string; expires_at: string; redeem_hash: string }>();
  if (same) {
    if (same.vault_id === vault && same.created_by === me.memberId && same.redeem_hash === b.redeemHash) return json({ id, expiresAt: same.expires_at });
    throw new HttpError("invite_exists", 409, "That invite id is taken");
  }
  const v = await env.DB.prepare("SELECT key_version FROM shared_vaults WHERE id = ?").bind(vault).first<{ key_version: number }>();
  if (!v) throw notFound();
  if (v.key_version !== keyVersion) throw new HttpError("rekey", 409, "The key changed, pull and try again");
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM shared_invites WHERE vault_id = ? AND expires_at > ?").bind(vault, created).first<{ n: number }>();
  if ((n?.n ?? 0) >= SHARED_LIMITS.invitesPerVault) throw new HttpError("invite_limit", 403, "This vault has as many waiting invites as it can", { limit: SHARED_LIMITS.invitesPerVault });
  // Nothing explains the refusal: another request changed the vault in between.
  throw new HttpError("conflict", 409, "Try again");
}

async function cancelInvite(req: Request, env: Env, rawId: string): Promise<Response> {
  const a = await authenticate(req, env);
  const id = uuidParam(rawId);
  const inv = id ? await env.DB.prepare("SELECT vault_id FROM shared_invites WHERE id = ?").bind(id).first<{ vault_id: string }>() : null;
  if (!id || !inv) throw notFound();
  await ownerOf(env, a.userId, inv.vault_id, "cancel an invite");
  await env.DB.batch([
    env.DB.prepare("UPDATE shared_vaults SET members_version = members_version + 1 WHERE id = ?1 AND EXISTS (SELECT 1 FROM shared_invites WHERE id = ?2)").bind(inv.vault_id, id),
    env.DB.prepare("DELETE FROM shared_invites WHERE id = ?").bind(id),
  ]);
  return new Response(null, { status: 204 });
}

/**
 * One row per subject per attempt, written before anything else is checked; rows older than an hour go in the same
 * request. Over the limit is 429 whatever the attempt would have been.
 */
async function rateLimit(req: Request, env: Env, userId: string): Promise<void> {
  const now = Date.now();
  const at = new Date(now).toISOString();
  const cutoff = new Date(now - HOUR).toISOString();
  const ip = clientIP(req);
  const subjects: [string, number][] = [[`u:${userId}`, SHARED_LIMITS.attemptsPerAccount]];
  if (ip !== "unknown") subjects.push([`ip:${limitKey(ip)}`, SHARED_LIMITS.attemptsPerAddress]);
  const res = await env.DB.batch([
    env.DB.prepare("DELETE FROM shared_redeem_attempts WHERE at < ?").bind(cutoff),
    ...subjects.map(([s]) => env.DB.prepare("INSERT INTO shared_redeem_attempts (subject, at) VALUES (?, ?)").bind(s, at)),
    ...subjects.map(([s]) => env.DB.prepare("SELECT COUNT(*) AS n FROM shared_redeem_attempts WHERE subject = ? AND at >= ?").bind(s, cutoff)),
  ]);
  subjects.forEach(([, max], i) => {
    if ((res[1 + subjects.length + i].results[0] as { n: number }).n > max) {
      throw new HttpError("rate_limited", 429, "Too many attempts, try again later", undefined, { "retry-after": "3600" });
    }
  });
}

interface InviteRow {
  id: string;
  vault_id: string;
  role: string;
  key_version: number;
  expires_at: string;
  preview_blob: string;
  key_blob: string;
}

const DUMMY_HASH = "0".repeat(64);

/** The invite when the id exists, the token matches and it has not expired; anything else is the one "not available" answer. */
async function usableInvite(env: Env, rawId: string, token: unknown): Promise<InviteRow> {
  const id = uuidParam(rawId);
  let hash = DUMMY_HASH;
  if (typeof token === "string" && TOKEN_RE.test(token)) hash = await sha256Hex(Buffer.from(token, "base64url"));
  const r = id
    ? await env.DB.prepare("SELECT id, vault_id, role, key_version, expires_at, preview_blob, key_blob, redeem_hash FROM shared_invites WHERE id = ?")
        .bind(id)
        .first<InviteRow & { redeem_hash: string }>()
    : null;
  const match = timingSafeEqualHex(hash, r?.redeem_hash ?? DUMMY_HASH);
  if (!r || !match || hash === DUMMY_HASH || r.expires_at <= new Date().toISOString()) throw notAvailable();
  return r;
}

async function preview(req: Request, env: Env, rawId: string): Promise<Response> {
  const a = await authenticate(req, env);
  await rateLimit(req, env, a.userId);
  const b = object(await readJSON<unknown>(req));
  const inv = await usableInvite(env, rawId, b.redeemToken);
  return json({ vault: inv.vault_id, role: inv.role, keyVersion: inv.key_version, expiresAt: inv.expires_at, previewBlob: inv.preview_blob, keyBlob: inv.key_blob });
}

/** The refusals a redeem can give once the invite is usable, in the order they are checked. */
async function redeemRefusal(env: Env, userId: string, inv: InviteRow, memberId: string): Promise<HttpError | null> {
  const r = await env.DB.prepare(
    `SELECT EXISTS (SELECT 1 FROM shared_members WHERE vault_id = ?1 AND user_id = ?2) AS already,
            (SELECT sharing_public_key FROM users WHERE id = ?2) AS key,
            (SELECT COUNT(*) FROM shared_members WHERE vault_id = ?1) AS people, ${SHARED_LIMIT_SQL.vaultMembers} AS max_people,
            (SELECT COUNT(*) FROM shared_members WHERE user_id = ?2) AS joined, ${SHARED_LIMIT_SQL.vaultsJoined} AS max_joined,
            EXISTS (SELECT 1 FROM shared_members WHERE id = ?3) AS taken`,
  )
    .bind(inv.vault_id, userId, memberId)
    .first<{ already: number; key: string | null; people: number; max_people: number; joined: number; max_joined: number; taken: number }>();
  if (!r) return notAvailable();
  if (r.already) return new HttpError("already_member", 409, "You are already in this vault");
  if (!r.key) return new HttpError("sharing_key_missing", 409, "Make your sharing key first");
  if (r.people >= r.max_people) return new HttpError("member_limit", 403, "This vault is full", { limit: r.max_people });
  if (r.joined >= r.max_joined) return new HttpError("joined_limit", 403, "This account is in as many shared vaults as it can be", { limit: r.max_joined });
  if (r.taken) return new HttpError("member_exists", 409, "That member id is taken");
  return null;
}

async function redeem(req: Request, env: Env, rawId: string): Promise<Response> {
  const a = await authenticate(req, env);
  await rateLimit(req, env, a.userId);
  const b = object(await readJSON<unknown>(req));
  const inv = await usableInvite(env, rawId, b.redeemToken);
  const memberId = uuidField(b.memberId, "memberId");
  const joinRecord = base64Field(b.joinRecord, "joinRecord", MAX_JOIN_RECORD);
  const refused = await redeemRefusal(env, a.userId, inv, memberId);
  if (refused) throw refused;
  const now = new Date().toISOString();
  // One transaction. The insert carries the invite's own conditions, so a used, cancelled or expired invite inserts
  // nothing; the delete and the version bump only follow when this very redeem inserted the member.
  let res;
  try {
    res = await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO shared_members (id, vault_id, user_id, role, join_record, join_key_version, invite_id, invite_sig, created_at)
         SELECT ?2, i.vault_id, ?3, i.role, ?4, i.key_version, i.id, i.invite_sig, ?5 FROM shared_invites i
         WHERE i.id = ?1 AND i.expires_at > ?5
           AND (SELECT COUNT(*) FROM shared_members WHERE vault_id = i.vault_id) < ${SHARED_LIMIT_SQL.vaultMembers}
           AND (SELECT COUNT(*) FROM shared_members WHERE user_id = ?3) < ${SHARED_LIMIT_SQL.vaultsJoined}`,
      ).bind(inv.id, memberId, a.userId, joinRecord, now),
      env.DB.prepare(
        "UPDATE shared_vaults SET members_version = members_version + 1 WHERE id = ?1 AND EXISTS (SELECT 1 FROM shared_members WHERE id = ?2 AND invite_id = ?3)",
      ).bind(inv.vault_id, memberId, inv.id),
      env.DB.prepare("DELETE FROM shared_invites WHERE id = ?1 AND EXISTS (SELECT 1 FROM shared_members WHERE id = ?2 AND invite_id = ?1)").bind(inv.id, memberId),
    ]);
  } catch (e) {
    // A unique constraint: the account or the member id was taken between the check and the insert.
    if (!String(e).includes("UNIQUE")) throw e;
    throw (await redeemRefusal(env, a.userId, inv, memberId)) ?? notAvailable();
  }
  if (res[0].meta.changes === 0) throw (await redeemRefusal(env, a.userId, inv, memberId)) ?? notAvailable();
  return json({ vault: inv.vault_id, memberId, role: inv.role, keyVersion: inv.key_version }, 201);
}

// ---- Members ----

const ROLES = new Set(["owner", "edit", "view"]);

async function target(env: Env, vault: string, memberId: string | null): Promise<{ id: string; role: string; user_id: string; home: boolean }> {
  const r = memberId
    ? await env.DB.prepare(
        `SELECT m.id, m.role, m.user_id, (v.home_user_id = m.user_id) AS home FROM shared_members m
         JOIN shared_vaults v ON v.id = m.vault_id WHERE m.vault_id = ? AND m.id = ?`,
      )
        .bind(vault, memberId)
        .first<{ id: string; role: string; user_id: string; home: number }>()
    : null;
  if (!r) throw notFound();
  return { ...r, home: r.home === 1 };
}

async function changeRole(req: Request, env: Env, rawVault: string, rawMember: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  const b = object(await readJSON<unknown>(req));
  if (!vault) throw notFound();
  const me = await ownerOf(env, a.userId, vault, "change a role");
  const t = await target(env, vault, uuidParam(rawMember));
  if (typeof b.role !== "string" || !ROLES.has(b.role)) throw bad("role must be owner, edit or view");
  if (t.home && b.role !== "owner") throw new HttpError("home_owner", 403, "The home member stays an owner");
  await env.DB.batch([
    // Still an owner, and the target is not the home member being demoted, inside the transaction.
    abortIf(
      env,
      `NOT EXISTS (SELECT 1 FROM shared_members WHERE id = ?1 AND role = 'owner')
         OR (?3 <> 'owner' AND EXISTS (SELECT 1 FROM shared_members m JOIN shared_vaults v ON v.id = m.vault_id WHERE m.id = ?2 AND m.user_id = v.home_user_id))`,
      me.memberId, t.id, b.role,
    ),
    env.DB.prepare("UPDATE shared_members SET role = ? WHERE id = ? AND vault_id = ?").bind(b.role, t.id, vault),
    env.DB.prepare(
      `UPDATE shared_vaults SET members_version = members_version + 1,
         handover_to = CASE WHEN handover_to = ?2 AND ?3 <> 'owner' THEN NULL ELSE handover_to END WHERE id = ?1`,
    ).bind(vault, t.id, b.role),
  ]).catch((e) => {
    if (guardTripped(e)) throw forbidden("Only an owner can change a role, and the home member stays an owner");
    throw e;
  });
  return json({ memberId: t.id, role: b.role });
}

async function removeMember(req: Request, env: Env, rawVault: string, rawMember: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  if (!vault) throw notFound();
  const me = await membership(env, a.userId, vault);
  const mid = uuidParam(rawMember);
  if (mid !== me.memberId && me.role !== "owner") throw forbidden("Only an owner can remove someone");
  const t = await target(env, vault, mid);
  if (t.home) throw new HttpError("home_owner", 403, "The home member can't be removed or leave");
  await env.DB.batch([
    // Still a member, and still allowed to do this, inside the transaction.
    abortIf(
      env,
      `NOT EXISTS (SELECT 1 FROM shared_members WHERE id = ?1 AND vault_id = ?2)
         OR NOT EXISTS (SELECT 1 FROM shared_members WHERE id = ?3 AND vault_id = ?2 AND (id = ?1 OR role = 'owner'))
         OR EXISTS (SELECT 1 FROM shared_members m JOIN shared_vaults v ON v.id = m.vault_id WHERE m.id = ?1 AND m.user_id = v.home_user_id)`,
      t.id, vault, me.memberId,
    ),
    env.DB.prepare(
      `UPDATE shared_vaults SET rekey_needed = 1, members_version = members_version + 1,
         handover_to = CASE WHEN handover_to = ?2 THEN NULL ELSE handover_to END WHERE id = ?1`,
    ).bind(vault, t.id),
    env.DB.prepare("DELETE FROM shared_invites WHERE vault_id = ?").bind(vault),
    env.DB.prepare("DELETE FROM shared_members WHERE id = ? AND vault_id = ?").bind(t.id, vault),
  ]).catch((e) => {
    if (guardTripped(e)) throw notFound();
    throw e;
  });
  return new Response(null, { status: 204 });
}

// ---- Key change ----

async function rekey(req: Request, env: Env, rawVault: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  const b = object(await readJSON<unknown>(req));
  if (!vault) throw notFound();
  const me = await ownerOf(env, a.userId, vault, "change the key");
  const from = versionField(b.fromVersion, "fromVersion");
  const to = versionField(b.toVersion, "toVersion");
  if (to !== from + 1) throw bad("toVersion must be fromVersion + 1");
  if (!Array.isArray(b.wraps) || b.wraps.length === 0 || b.wraps.length > MAX_WRAPS) throw bad("wraps must be a non-empty list");
  const seen = new Set<string>();
  const wraps = b.wraps.map((w: unknown) => {
    const o = object(w);
    const memberId = uuidField(o.memberId, "memberId");
    if (seen.has(memberId)) throw bad("Duplicate memberId");
    seen.add(memberId);
    if (typeof o.wrappedKey !== "string" || o.wrappedKey.length === 0 || o.wrappedKey.length > MAX_WRAPPED_KEY) throw bad("Invalid wrappedKey");
    return { memberId, wrappedKey: o.wrappedKey };
  });
  const v = await env.DB.prepare("SELECT key_version FROM shared_vaults WHERE id = ?").bind(vault).first<{ key_version: number }>();
  if (!v) throw notFound();
  if (v.key_version !== from) throw new HttpError("rekey_conflict", 409, "The key already changed, pull and try again");
  const ids = wraps.map((w) => w.memberId);
  const { results } = await env.DB.prepare(`SELECT id FROM shared_members WHERE vault_id = ? AND id IN (${ids.map(() => "?").join(",")})`)
    .bind(vault, ...ids)
    .all<{ id: string }>();
  if (results.length !== ids.length) throw new HttpError("unknown_member", 400, "A wrapped key is for someone who is not in this vault");
  try {
    await env.DB.batch([
      abortIf(
        env,
        `NOT EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?1 AND key_version = ?2)
           OR NOT EXISTS (SELECT 1 FROM shared_members WHERE id = ?3 AND vault_id = ?1 AND role = 'owner')
           OR (SELECT COUNT(*) FROM shared_members WHERE vault_id = ?1 AND id IN (${ids.map((_, i) => `?${i + 4}`).join(",")})) <> ${ids.length}`,
        vault, from, me.memberId, ...ids,
      ),
      ...wraps.map((w) =>
        env.DB.prepare("UPDATE shared_members SET wrapped_key = ?, wrapped_key_version = ? WHERE id = ? AND vault_id = ?").bind(w.wrappedKey, to, w.memberId, vault),
      ),
      env.DB.prepare("UPDATE shared_vaults SET key_version = ?2, rekey_needed = 0, members_version = members_version + 1 WHERE id = ?1").bind(vault, to),
      env.DB.prepare("DELETE FROM shared_invites WHERE vault_id = ?").bind(vault),
    ]);
  } catch (e) {
    if (!guardTripped(e)) throw e;
    // Lost a race: say what changed.
    const now = await env.DB.prepare(
      `SELECT v.key_version, (SELECT role FROM shared_members WHERE id = ?2) AS role,
              (SELECT COUNT(*) FROM shared_members WHERE vault_id = ?1 AND id IN (${ids.map((_, i) => `?${i + 3}`).join(",")})) AS listed
       FROM shared_vaults v WHERE v.id = ?1`,
    )
      .bind(vault, me.memberId, ...ids)
      .first<{ key_version: number; role: string | null; listed: number }>();
    if (!now || now.role === null) throw notFound();
    if (now.role !== "owner") throw forbidden("Only an owner can change the key");
    if (now.key_version !== from) throw new HttpError("rekey_conflict", 409, "The key already changed, pull and try again");
    throw new HttpError("unknown_member", 400, "A wrapped key is for someone who is not in this vault");
  }
  return json({ keyVersion: to });
}

// ---- Hand over ----

async function offerHandover(req: Request, env: Env, rawVault: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  const b = object(await readJSON<unknown>(req));
  if (!vault) throw notFound();
  const me = await membership(env, a.userId, vault);
  if (!me.home) throw forbidden("Only the home member can hand over a vault");
  const t = await target(env, vault, uuidField(b.memberId, "memberId"));
  if (t.id === me.memberId) throw bad("Choose someone else");
  if (t.role !== "owner") throw new HttpError("not_owner", 403, "Only an owner can take over a vault");
  const res = await env.DB.batch([
    abortIf(env, "NOT EXISTS (SELECT 1 FROM shared_members WHERE id = ?1 AND vault_id = ?2 AND role = 'owner')", t.id, vault),
    env.DB.prepare("UPDATE shared_vaults SET handover_to = ?2, members_version = members_version + 1 WHERE id = ?1 AND home_user_id = ?3").bind(vault, t.id, a.userId),
  ]).catch((e) => {
    if (guardTripped(e)) throw new HttpError("not_owner", 403, "Only an owner can take over a vault");
    throw e;
  });
  if (res[1].meta.changes === 0) throw forbidden("Only the home member can hand over a vault");
  return new Response(null, { status: 204 });
}

async function clearHandover(req: Request, env: Env, rawVault: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  if (!vault) throw notFound();
  const me = await membership(env, a.userId, vault);
  const v = await env.DB.prepare("SELECT handover_to FROM shared_vaults WHERE id = ?").bind(vault).first<{ handover_to: string | null }>();
  if (!me.home && v?.handover_to !== me.memberId) throw forbidden("Only the home member or the person offered it can do this");
  if (v?.handover_to) {
    await env.DB.batch([
      env.DB.prepare("UPDATE shared_vaults SET handover_to = NULL, members_version = members_version + 1 WHERE id = ? AND handover_to IS NOT NULL").bind(vault),
    ]);
  }
  return new Response(null, { status: 204 });
}

async function acceptHandover(req: Request, env: Env, rawVault: string): Promise<Response> {
  const a = await authenticate(req, env);
  const vault = uuidParam(rawVault);
  if (!vault) throw notFound();
  const me = await membership(env, a.userId, vault);
  const v = await env.DB.prepare("SELECT handover_to FROM shared_vaults WHERE id = ?").bind(vault).first<{ handover_to: string | null }>();
  if (!v || v.handover_to !== me.memberId || me.role !== "owner") throw forbidden("No hand over is waiting for you");
  try {
    await env.DB.batch([
      abortIf(
        env,
        `NOT EXISTS (SELECT 1 FROM shared_vaults WHERE id = ?1 AND handover_to = ?2)
           OR (SELECT COUNT(*) FROM shared_vaults WHERE home_user_id = ?3) >= ${SHARED_LIMIT_SQL.vaultsPerAccount}`,
        vault, me.memberId, a.userId,
      ),
      env.DB.prepare("UPDATE shared_vaults SET home_user_id = ?2, handover_to = NULL, members_version = members_version + 1 WHERE id = ?1").bind(vault, a.userId),
    ]);
  } catch (e) {
    if (!guardTripped(e)) throw e;
    const l = await env.DB.prepare(`SELECT ${SHARED_LIMIT_SQL.vaultsPerAccount} AS n, (SELECT COUNT(*) FROM shared_vaults WHERE home_user_id = ?) AS homed`)
      .bind(a.userId)
      .first<{ n: number; homed: number }>();
    if (l && l.homed >= l.n) throw new HttpError("shared_vault_limit", 403, "This account has made as many shared vaults as it can", { limit: l.n });
    throw forbidden("No hand over is waiting for you");
  }
  return json({ home: me.memberId });
}

// ---- Routing ----

export async function sharedMemberRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  let r: RegExpExecArray | null;
  if ((r = /^\/v1\/shared\/vaults\/([^/]+)\/invites$/.exec(pathname)) && m === "POST") return createInvite(req, env, r[1]);
  if ((r = /^\/v1\/shared\/invites\/([^/]+)$/.exec(pathname)) && m === "DELETE") return cancelInvite(req, env, r[1]);
  if ((r = /^\/v1\/shared\/invites\/([^/]+)\/(preview|redeem)$/.exec(pathname)) && m === "POST") {
    return r[2] === "preview" ? preview(req, env, r[1]) : redeem(req, env, r[1]);
  }
  if ((r = /^\/v1\/shared\/vaults\/([^/]+)\/members\/([^/]+)$/.exec(pathname))) {
    if (m === "PUT") return changeRole(req, env, r[1], r[2]);
    if (m === "DELETE") return removeMember(req, env, r[1], r[2]);
  }
  if ((r = /^\/v1\/shared\/vaults\/([^/]+)\/rekey$/.exec(pathname)) && m === "POST") return rekey(req, env, r[1]);
  if ((r = /^\/v1\/shared\/vaults\/([^/]+)\/handover$/.exec(pathname))) {
    if (m === "POST") return offerHandover(req, env, r[1]);
    if (m === "DELETE") return clearHandover(req, env, r[1]);
  }
  if ((r = /^\/v1\/shared\/vaults\/([^/]+)\/handover\/accept$/.exec(pathname)) && m === "POST") return acceptHandover(req, env, r[1]);
  return null;
}
