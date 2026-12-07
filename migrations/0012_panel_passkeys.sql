-- Passkeys for the owner panel only (WebAuthn, ES256), made in a browser on the server's own address. Separate from
-- the app passkeys (passkeys, RP ID tessh.dev): no PRF, no vault key, they sign in to /admin and nothing else.
-- rp_id is the panel address's hostname when it was made; a passkey works only while that is still the address.
-- public_key is the base64 COSE key. name is the browser it was made in ("Safari on Mac"). Their challenges use
-- webauthn_challenges with purpose panel_register (user_id set) or panel_login (no user_id).
CREATE TABLE panel_passkeys (
  id TEXT PRIMARY KEY, -- base64url credential id
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX panel_passkeys_by_user ON panel_passkeys(user_id, rp_id);
