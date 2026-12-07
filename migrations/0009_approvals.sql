-- Device approval, v1 and v2 (hybrid ML-KEM-768). A signed-in device hands a new device the vault key, sealed end to
-- end; the server stores public_key, kem_public_key, approver_public_key, kem_ciphertext and sealed_payload
-- opaquely. user_id is NULL for a request made for an unknown email: such a row can never be looked up.
-- code_hash = SHA-256 of the 8 canonical Crockford characters. poll_hash = SHA-256 of the poll token. token_hash is
-- the new device's session (created at approval); token_hash, sealed_payload, approver_public_key and kem_ciphertext
-- are wiped at handover (handed_over_at set, status 'expired').
-- kem_public_key: the new device's ML-KEM-768 key (base64url, 1184 bytes), NULL for a v1-only device.
-- kem_ciphertext: the approver's ML-KEM ciphertext (base64url, 1088 bytes), NULL when it sealed v1.
-- city and country stay NULL on a self-hosted server: it makes no outbound calls and reads no location.
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  poll_hash TEXT NOT NULL,
  token_hash TEXT,
  device_name TEXT NOT NULL,
  device_platform TEXT NOT NULL,
  public_key TEXT NOT NULL,
  kem_public_key TEXT,
  city TEXT,
  country TEXT,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | approved | denied | expired
  device_id TEXT,
  approver_device_id TEXT,
  sealed_payload TEXT,
  approver_public_key TEXT,
  kem_ciphertext TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  approved_at TEXT,
  handed_over_at TEXT
);
CREATE INDEX approvals_by_user_code ON approvals(user_id, code_hash);
CREATE INDEX approvals_by_expiry ON approvals(expires_at);
-- Start limit: 5 per email (hashed, so unknown emails are not kept in the clear) and 20 per IP per hour. at = ms.
CREATE TABLE approval_starts (email_hash TEXT NOT NULL, ip TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX approval_starts_by_email ON approval_starts(email_hash, at);
CREATE INDEX approval_starts_by_ip ON approval_starts(ip, at);
CREATE INDEX approval_starts_by_at ON approval_starts(at);
-- Lookup lock: 5 wrong codes per user in 10 minutes locks lookup for 10 minutes after the 5th. at = ms.
CREATE TABLE approval_lookup_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  at INTEGER NOT NULL
);
CREATE INDEX approval_lookup_failures_by_user ON approval_lookup_failures(user_id, at);
