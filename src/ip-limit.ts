// A per-address limit for unauthenticated routes that write a row per call.
import { HttpError, clientIP, limitKey } from "./http.ts";

const RATE_LIMIT = 20;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_TRACKED = 10_000;

const hits = new Map<string, { count: number; since: number }>();
export const resetIpLimits = (): void => hits.clear();

/** 20 calls per minute per address. Skipped outside the HTTP server (no address). */
export function limitByIp(req: Request): void {
  const ip = clientIP(req);
  if (ip === "unknown") return;
  const key = limitKey(ip);
  const now = Date.now();
  const h = hits.get(key);
  if (h && now - h.since <= RATE_WINDOW_MS) {
    if (++h.count > RATE_LIMIT) throw new HttpError("rate_limited", 429, "Too many requests, try again in a minute");
    return;
  }
  // Expired windows are swept only when the map is full, so a call is O(1) otherwise.
  if (hits.size >= RATE_MAX_TRACKED) for (const [k, x] of hits) if (now - x.since > RATE_WINDOW_MS) hits.delete(k);
  while (hits.size >= RATE_MAX_TRACKED) hits.delete(hits.keys().next().value as string);
  hits.set(key, { count: 1, since: now });
}
