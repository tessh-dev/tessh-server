import { HttpError } from "./http.ts";
import type { Env } from "./index.ts";

/** Built-in limits. Storage per person is the only one the owner can change (settings.default_bytes, or per account). */
export const DEFAULT_LIMITS = { bytes: 1_073_741_824, items: 100_000, devices: 50 };

/** The value stored in settings and in users.bytes_limit for "no limit". */
export const NO_LIMIT = -1;

export interface EffectiveLimits {
  bytes: number;
  items: number;
  devices: number;
  suspended: boolean;
}

/** The account's own limit, else the server default. A negative size (NO_LIMIT) means no limit. */
export function resolveLimits(r: { bytes_limit: number | null }, defaultBytes: number): EffectiveLimits {
  const b = r.bytes_limit ?? defaultBytes;
  return { bytes: b < 0 ? Infinity : b, items: DEFAULT_LIMITS.items, devices: DEFAULT_LIMITS.devices, suspended: false };
}

/** The one place effective limits come from. A missing account gets the defaults (callers 401 on their own). */
export async function effectiveLimits(env: Env, userId: string): Promise<EffectiveLimits> {
  const r = await env.DB.prepare(
    `SELECT u.suspended_at, u.bytes_limit, (SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'default_bytes') AS default_bytes
     FROM users u WHERE u.id = ?`,
  )
    .bind(userId)
    .first<{ suspended_at: string | null; bytes_limit: number | null; default_bytes: number | null }>();
  if (!r) return resolveLimits({ bytes_limit: null }, DEFAULT_LIMITS.bytes);
  return { ...resolveLimits(r, r.default_bytes ?? DEFAULT_LIMITS.bytes), suspended: r.suspended_at !== null };
}

/**
 * The same rule as resolveLimits, as SQL over `users u` (LIMIT_SQL.from). Used by the in-batch quota guard (so a
 * limit change lands even mid-request) and the owner's account lists. Keep the two in step.
 */
export const LIMIT_SQL = {
  from: "users u",
  bytes: `(SELECT CASE WHEN b < 0 THEN 9007199254740991 ELSE b END FROM (SELECT COALESCE(u.bytes_limit,
    (SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'default_bytes'), ${DEFAULT_LIMITS.bytes}) AS b))`,
  items: String(DEFAULT_LIMITS.items),
  devices: String(DEFAULT_LIMITS.devices),
};

/**
 * Shared vault limit defaults: each vault has its own budget (bytes are summed base64 blob lengths, items count
 * tombstones), separate from every member's personal allowance. `vaultsPerAccount` counts vaults an account homes (never more than `vaultsPerRequest`, so a client can always list them all);
 * `vaultsPerRequest` caps the vaults named in one sync request (`vaults=` or `shared`). The first three are the
 * defaults for the settings shared_vault_bytes, shared_vault_items and shared_vaults_per_account.
 */
export const SHARED_LIMITS = {
  vaultBytes: 1_073_741_824,
  vaultItems: 100_000,
  vaultsPerAccount: 5,
  vaultsPerRequest: 20,
  /** People in one vault, and vaults one account is in (homed ones included). Settings can lower them, never raise them. */
  vaultMembers: 25,
  vaultsJoined: 20,
  /** Unused invites per vault, and how long an invite lasts. */
  invitesPerVault: 10,
  inviteLifetimeMs: 7 * 24 * 60 * 60 * 1000,
  /** Preview and redeem attempts per hour. */
  attemptsPerAccount: 10,
  attemptsPerAddress: 30,
};

const setting = (key: string, fallback: number) => `COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key = '${key}'), ${fallback})`;
const orNoLimit = (sql: string) => `(SELECT CASE WHEN b < 0 THEN 9007199254740991 ELSE b END FROM (SELECT ${sql} AS b))`;

/**
 * The shared vault limits as SQL expressions over `settings`, so the guards read them inside their own transaction
 * (a change lands even mid-request). A negative budget (NO_LIMIT) means no limit.
 */
export const SHARED_LIMIT_SQL = {
  vaultBytes: orNoLimit(setting("shared_vault_bytes", SHARED_LIMITS.vaultBytes)),
  vaultItems: orNoLimit(setting("shared_vault_items", SHARED_LIMITS.vaultItems)),
  vaultsPerAccount: `(SELECT MIN(${setting("shared_vaults_per_account", SHARED_LIMITS.vaultsPerAccount)}, ${SHARED_LIMITS.vaultsPerRequest}))`,
  vaultMembers: `(SELECT MIN(${setting("shared_vault_members", SHARED_LIMITS.vaultMembers)}, ${SHARED_LIMITS.vaultMembers}))`,
  vaultsJoined: `(SELECT MIN(${setting("shared_vaults_joined", SHARED_LIMITS.vaultsJoined)}, ${SHARED_LIMITS.vaultsJoined}))`,
};

export const suspendedError =() => new HttpError("account_suspended", 403, "This account is suspended");

export async function assertNotSuspended(env: Env, userId: string): Promise<EffectiveLimits> {
  const l = await effectiveLimits(env, userId);
  if (l.suspended) throw suspendedError();
  return l;
}

/** Before a new session: not suspended, and room for one more device. */
export async function assertCanSignIn(env: Env, userId: string): Promise<void> {
  const l = await assertNotSuspended(env, userId);
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM devices WHERE user_id = ?").bind(userId).first<{ n: number }>();
  if ((n?.n ?? 0) >= l.devices) {
    throw new HttpError("device_limit", 403, "This account has reached its device limit", { limit: l.devices });
  }
}
