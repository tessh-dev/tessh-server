// The owner panel's "Use the Tessh app": instead of typing the master password, the panel shows a code and four check
// words, the owner types the code in their app (Account → Sign in a new device, the usual approval lookup), checks the
// words and approves with a fresh password or passkey check. The panel's poll then signs the browser in (`login`) or
// hands it a one-use grant the backup download takes in place of the password (`backup`). Approval stands in for
// two-step: it needs the owner's signed-in device and a fresh check there.
// Spec: docs/superpowers/specs/2026-12-04-self-host-passkeys-design.md, "Owner panel: Sign in with the Tessh app".
import { obj } from "./accounts.ts";
import { newCode } from "./approval-code.ts";
import { authenticate, randomBase64Url32, sha256Hex, timingSafeEqualHex } from "./auth.ts";
import { HttpError, clientIP, json, limitKey, readJSON } from "./http.ts";
import type { Env } from "./index.ts";
import { createOwnerSession } from "./owner.ts";
import { limitByIp, requireReauth } from "./passkeys.ts";
import { browserName } from "./web/panel-views.ts";
import { WORDS } from "./words.ts";

export const PANEL_REQUEST_TTL_MS = 5 * 60_000;
export type PanelPurpose = "login" | "backup";
/** An approval that lands near the end still gets this long to be picked up. */
const HANDOVER_GRACE_MS = 60_000;
/** Pending sign-in requests one address can hold: a new one replaces its oldest. */
export const PER_ADDRESS = 3;
/** Pending backup requests (owner session only): a new one replaces the oldest. */
const BACKUP_PENDING = 3;
/**
 * A memory bound on pending sign-in requests across the server. Never a refusal: past it, room is made from the
 * addresses holding the most pending requests first (oldest first within each), so an owner's single request goes last
 * and no caller (signed in or not) can stop a new request being made.
 */
export const LOGIN_PENDING_MAX = 5000;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const POLL_TOKEN_RE = /^tpr_[A-Za-z0-9_-]{43}$/;
const GRANT_RE = /^tpg_[A-Za-z0-9_-]{43}$/;

const notFound = () => new HttpError("not_found", 404, "No such request");

/** Four words from the 2048-word list, 11 bits each from 44 fresh random bits. */
export function checkWords(): string[] {
  const b = crypto.getRandomValues(new Uint8Array(6));
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  n >>= 4n; // 48 bits → 44
  return [3, 2, 1, 0].map((i) => WORDS[Number((n >> BigInt(i * 11)) & 2047n)]);
}

async function ownerAccount(env: Env): Promise<{ id: string; email: string } | null> {
  const id = env.SETTINGS.ownerUserId;
  if (!id) return null;
  return env.DB.prepare("SELECT id, email FROM users WHERE id = ?").bind(id).first<{ id: string; email: string }>();
}

/**
 * Past LOGIN_PENDING_MAX - 1 pending sign-ins, deletes the surplus from the busiest addresses first, oldest first
 * within each. LIMIT is clamped at 0 (a negative LIMIT would mean no limit).
 */
const dropBusiest = (env: Env) =>
  env.DB.prepare(
    `DELETE FROM panel_requests WHERE id IN (
       SELECT p.id FROM panel_requests p
         JOIN (SELECT ip, COUNT(*) AS n FROM panel_requests WHERE status = 'pending' AND purpose = 'login' GROUP BY ip) c ON c.ip = p.ip
        WHERE p.status = 'pending' AND p.purpose = 'login'
        ORDER BY c.n DESC, p.created_at ASC, p.rowid ASC
        LIMIT max(0, (SELECT COUNT(*) FROM panel_requests WHERE status = 'pending' AND purpose = 'login') - ?))`,
  ).bind(LOGIN_PENDING_MAX - 1);

const sweep = (env: Env, nowIso: string) => env.DB.prepare("DELETE FROM panel_requests WHERE expires_at <= ?").bind(nowIso).run();

/**
 * Makes a request for the panel. The caller (panel.ts) has already checked it is a same-origin panel write, and for
 * `backup` that the browser holds an owner session. Needs the owner's Tessh account: it is what approves.
 */
export async function createPanelRequest(env: Env, req: Request, purpose: unknown): Promise<Response> {
  if (purpose !== "login" && purpose !== "backup") throw new HttpError("invalid_request", 400, "Invalid purpose");
  if (!(await ownerAccount(env))) throw new HttpError("not_found", 404, "Make your Tessh account first");
  // Sign-in requests are open to anyone: 20 a minute per address. A backup request already needs the owner's session.
  if (purpose === "login") limitByIp(req);
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  await sweep(env, nowIso);
  const ip = limitKey(clientIP(req));
  // Only pending rows count, and every cap makes room by dropping the oldest instead of refusing: approved, used and
  // denied rows can't crowd anyone out, and nobody can fill the table to lock the owner out of the panel.
  const dropOldest = (where: string, keep: number, ...args: string[]) =>
    env.DB.prepare(
      `DELETE FROM panel_requests WHERE id IN (SELECT id FROM panel_requests WHERE status = 'pending' AND ${where} ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)`,
    ).bind(...args, keep - 1);
  // Backup requests need the owner's session, so only their own cap applies: sign-ins never push them out.
  await env.DB.batch(
    purpose === "backup"
      ? [dropOldest("purpose = 'backup'", BACKUP_PENDING)]
      : [dropOldest("purpose = 'login' AND ip = ?", PER_ADDRESS, ip), dropBusiest(env)],
  );

  const id = crypto.randomUUID();
  const pollToken = "tpr_" + randomBase64Url32();
  const words = checkWords();
  const expiresAt = new Date(now + PANEL_REQUEST_TTL_MS).toISOString();
  const agent = (req.headers.get("user-agent") ?? "").slice(0, 200);
  // Codes are unique across live panel requests; a clash (1 in 2^40) just draws again.
  for (let attempt = 0; ; attempt++) {
    const code = newCode();
    try {
      await env.DB.prepare(
        `INSERT INTO panel_requests (id, code_hash, poll_hash, purpose, check_words, user_agent, ip, status, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
      )
        .bind(id, await sha256Hex(code.canonical), await sha256Hex(pollToken), purpose, words.join(" "), agent, ip, nowIso, expiresAt)
        .run();
      return json({ id, code: code.display, checkWords: words, pollToken, expiresAt });
    } catch (e) {
      if (attempt >= 2 || !/UNIQUE/.test(String((e as Error).message))) throw e;
    }
  }
}

/**
 * The browser's poll: `pending`, `denied`, `expired`, `used`, or `approved` exactly once. A `login` approval sets the
 * panel session cookie; a `backup` one returns `grant` for the download. Unknown id and wrong token look the same.
 */
export async function pollPanelRequest(env: Env, req: Request, b: Record<string, unknown>): Promise<Response> {
  if (typeof b.id !== "string" || !ID_RE.test(b.id) || typeof b.pollToken !== "string" || !POLL_TOKEN_RE.test(b.pollToken)) throw notFound();
  const r = await env.DB.prepare("SELECT id, poll_hash, purpose, status, expires_at FROM panel_requests WHERE id = ?")
    .bind(b.id)
    .first<{ id: string; poll_hash: string; purpose: PanelPurpose; status: string; expires_at: string }>();
  if (!r || !timingSafeEqualHex(await sha256Hex(b.pollToken), r.poll_hash)) throw notFound();
  const nowIso = new Date().toISOString();
  if (r.status === "denied" || r.status === "used") return json({ status: r.status });
  if (r.expires_at <= nowIso) return json({ status: "expired" });
  if (r.status !== "approved") return json({ status: "pending" });

  const owner = await ownerAccount(env);
  if (!owner) return json({ status: "expired" });
  const grant = r.purpose === "backup" ? "tpg_" + randomBase64Url32() : null;
  // Exactly once: only the poll that moves it from approved to used goes on.
  const took = await env.DB.prepare("UPDATE panel_requests SET status = 'used', grant_hash = ? WHERE id = ? AND status = 'approved' AND expires_at > ?")
    .bind(grant ? await sha256Hex(grant) : null, r.id, nowIso)
    .run();
  if (took.meta.changes !== 1) return json({ status: "used" });
  if (grant) return json({ status: "approved", grant });

  const cookie = await createOwnerSession(env, req);
  await env.DB.batch([
    // As a password sign-in does: the older admin login, if this server still had one, stops working now.
    env.DB.prepare("DELETE FROM owner"),
    auditStatement(env, owner.email, "panel_app_login", { browser: browserName(req.headers.get("user-agent") ?? "") }),
  ]);
  return json({ status: "approved" }, 200, { "set-cookie": cookie });
}

/** Takes a backup grant from an approved `backup` request, once. 401 when it is unknown, used or expired. */
export async function redeemBackupGrant(env: Env, grant: unknown): Promise<void> {
  const refused = () => new HttpError("invalid_credentials", 401, "That approval has been used or has expired. Start again.");
  if (typeof grant !== "string" || !GRANT_RE.test(grant)) throw refused();
  const r = await env.DB.prepare(
    "UPDATE panel_requests SET grant_hash = NULL WHERE grant_hash = ? AND purpose = 'backup' AND status = 'used' AND expires_at > ?",
  )
    .bind(await sha256Hex(grant), new Date().toISOString())
    .run();
  if (r.meta.changes !== 1) throw refused();
}

export function auditStatement(env: Env, actor: string, action: string, detail: Record<string, unknown> = {}) {
  return env.DB.prepare("INSERT INTO admin_audit (at, actor, action, user_id, detail) VALUES (?, ?, ?, NULL, ?)").bind(
    new Date().toISOString(),
    actor,
    action,
    JSON.stringify(detail),
  );
}

/**
 * The approval lookup's fall-through (approvals.ts): a live panel request with this code, shaped like a device
 * approval with `kind: "panel"`, for the owner's own session only. Null for anyone else, so they get the usual 404.
 */
export async function lookupPanelRequest(env: Env, userId: string, canonical: string, nowIso: string) {
  if (!env.SETTINGS.ownerUserId || userId !== env.SETTINGS.ownerUserId) return null;
  const r = await env.DB.prepare(
    "SELECT id, purpose, check_words, user_agent, created_at, expires_at FROM panel_requests WHERE code_hash = ? AND status = 'pending' AND expires_at > ?",
  )
    .bind(await sha256Hex(canonical), nowIso)
    .first<{ id: string; purpose: PanelPurpose; check_words: string; user_agent: string; created_at: string; expires_at: string }>();
  if (!r) return null;
  return {
    kind: "panel" as const,
    purpose: r.purpose,
    requestId: r.id,
    deviceName: browserName(r.user_agent),
    devicePlatform: "web",
    city: null,
    country: null,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    publicKey: "",
    checkWords: r.check_words.split(" "),
  };
}

/** The owner's app, approving or denying a panel request: owner session only; anyone else gets not-found. */
async function decide(req: Request, env: Env, approve: boolean): Promise<Response> {
  const a = await authenticate(req, env);
  const b = obj(await readJSON(req), "body");
  if (typeof b.requestId !== "string" || !ID_RE.test(b.requestId) || a.userId !== env.SETTINGS.ownerUserId) throw notFound();
  const id = b.requestId;
  const row = await env.DB.prepare("SELECT expires_at FROM panel_requests WHERE id = ? AND status = 'pending' AND expires_at > ?")
    .bind(id, new Date().toISOString())
    .first<{ expires_at: string }>();
  if (!row) throw notFound();
  // The fresh check: password auth key or a passkey assertion, as for device approval.
  if (approve) await requireReauth(env, req, a.userId, b);
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  const r = approve
    ? await env.DB.prepare("UPDATE panel_requests SET status = 'approved', expires_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?")
        .bind(new Date(Math.max(Date.parse(row.expires_at), now + HANDOVER_GRACE_MS)).toISOString(), id, nowIso)
        .run()
    : await env.DB.prepare("UPDATE panel_requests SET status = 'denied' WHERE id = ? AND status = 'pending' AND expires_at > ?").bind(id, nowIso).run();
  if (r.meta.changes !== 1) throw notFound();
  return json({ ok: true });
}

/** `/v1/panel-requests/approve` and `/deny`. Returns null for any other path. */
export async function panelRequestRoutes(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (req.method !== "POST") return null;
  if (pathname === "/v1/panel-requests/approve") return decide(req, env, true);
  if (pathname === "/v1/panel-requests/deny") return decide(req, env, false);
  return null;
}
