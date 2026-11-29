// The one-time setup code printed in the server log while the server is not set up. It proves the person
// finishing setup in the browser has access to the machine. Only a hash is kept, in memory, never stored.
import { createHash, randomInt } from "node:crypto";
import { HttpError } from "./http.ts";
import type { Env } from "./index.ts";
import { timingSafeEqual } from "./totp.ts";

export const SETUP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_LENGTH = 8;
const LIFETIME_MS = 24 * 60 * 60 * 1000;
const WINDOW_MS = 15 * 60 * 1000;
const MAX_WRONG = 5;
const MAX_WRONG_ALL = 50;
const MAX_TRACKED = 10_000;

const attempts = new Map<string, { count: number; since: number }>();
let global = { count: 0, since: 0 };

const normalise = (s: string) => s.toUpperCase().replace(/[-\s]/g, "");
const hashOf = (s: string) => createHash("sha256").update(s).digest("hex");

/** Forgets every IP's failed tries. */
export function resetSetupAttempts(): void {
  attempts.clear();
  global = { count: 0, since: 0 };
}

function prune(now: number): void {
  for (const [ip, a] of attempts) if (now - a.since > WINDOW_MS) attempts.delete(ip);
  // Map keeps insertion order: the first keys are the oldest.
  while (attempts.size >= MAX_TRACKED) attempts.delete(attempts.keys().next().value as string);
  if (now - global.since > WINDOW_MS) global = { count: 0, since: now };
}

/** How many IPs are being tracked. For tests. */
export const trackedAttempts = (): number => attempts.size;

/** Makes a fresh code, keeps its hash on `env` and returns it as `XXXX-XXXX`. Any earlier code stops working. */
export function issueSetupCode(env: Env, now = Date.now(), scope: "full" | "owner" = "full"): string {
  let raw = "";
  for (let i = 0; i < CODE_LENGTH; i++) raw += SETUP_ALPHABET[randomInt(SETUP_ALPHABET.length)];
  env.SETUP = { hash: hashOf(raw), expiresAt: now + LIFETIME_MS, scope };
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

const tooMany = (since: number, now: number) =>
  new HttpError("rate_limited", 429, "Too many wrong codes. Try again in 15 minutes.", undefined, {
    "retry-after": String(Math.max(1, Math.ceil((WINDOW_MS - (now - since)) / 1000))),
  });

/** Whether `input` is the live setup code (any case, dashes and spaces ignored). No limit: callers count failures. */
export function matchSetupCode(env: Env, input: string, now = Date.now()): "ok" | "expired" | "no" {
  const setup = env.SETUP;
  if (!setup) return "no";
  const ok = timingSafeEqual(hashOf(normalise(input)), setup.hash);
  if (!ok) return "no";
  return now > setup.expiresAt ? "expired" : "ok";
}

/** Throws unless `input` is the live setup code. Five wrong tries from one IP lock it out for 15 minutes. */
export function checkSetupCode(env: Env, input: string, ip: string, now = Date.now()): void {
  prune(now);
  const a = attempts.get(ip);
  if (a && a.count >= MAX_WRONG) throw tooMany(a.since, now);
  if (global.count >= MAX_WRONG_ALL) throw tooMany(global.since, now);
  const m = matchSetupCode(env, input, now);
  if (m === "expired") throw new HttpError("setup_code_wrong", 401, "This setup code has expired. Restart the server for a new one.");
  if (m === "ok") {
    attempts.delete(ip);
    return;
  }
  global.count++;
  attempts.set(ip, a ? { count: a.count + 1, since: a.since } : { count: 1, since: now });
  throw new HttpError("setup_code_wrong", 401, "That code isn't right. It's in the server's log, next to the setup link.");
}

/** `HK7PM4TR` from `HK7P-M4TR`: the form the setup link carries. */
export const compactCode = (code: string): string => normalise(code);

/**
 * What the log shows: the setup link (with the code after `#`, so it never reaches a proxy's access log) and the
 * code to type in the app. Without a known public address the link uses this machine's port.
 */
export function setupLogLines(code: string, origin: string | null, port = 8080, scope: "full" | "owner" = "full"): string[] {
  const base = origin ?? `http://localhost:${port}`;
  return [
    "",
    scope === "owner" ? "  Owner reset. Make a new owner account (works once, for 24 hours):" : "  Set up your Tessh server (works once, for 24 hours):",
    `    ${base}/start#${compactCode(code)}`,
    ...(origin ? [] : [`    (from another device, use this server's address instead of localhost:${port})`]),
    `  Or type this code in the Tessh app:  ${code}`,
    "",
  ];
}
