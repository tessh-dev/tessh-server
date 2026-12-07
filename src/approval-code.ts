// The 8-character codes a new device (or the owner panel) shows and the signed-in app types: Crockford base32, shown
// as `XXXX-XXXX`. Shared by device approval (approvals.ts) and the panel's app requests (panel-requests.ts).
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** 8 Crockford base32 characters from 40 random bits, shown as `XXXX-XXXX`. */
export function newCode(): { display: string; canonical: string } {
  const b = crypto.getRandomValues(new Uint8Array(5));
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  let s = "";
  for (let i = 7; i >= 0; i--) s += CROCKFORD[Number((n >> BigInt(i * 5)) & 31n)];
  return { display: `${s.slice(0, 4)}-${s.slice(4)}`, canonical: s };
}

/** Deliberately looser than the clients on non-ASCII input (JS case folding and `\s`). Uppercase, drop `-` and whitespace, O→0, I/L→1; null unless exactly 8 alphabet characters remain. */
export function canonicalCode(v: string): string | null {
  const s = v.toUpperCase().replace(/[-\s]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== 8 || [...s].some((c) => !CROCKFORD.includes(c))) return null;
  return s;
}
