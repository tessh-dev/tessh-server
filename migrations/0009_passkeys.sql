-- Passkeys (WebAuthn, ES256). A passkey-only account keeps '' in users.auth_hash, salt, kdf and wrapped_vault_key.
-- public_key is the base64 COSE key; wrapped_vault_key is the vault key sealed under that passkey's PRF-derived key.
CREATE TABLE passkeys (
  id TEXT PRIMARY KEY, -- base64url credential id
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL,
  name TEXT NOT NULL,
  wrapped_vault_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX passkeys_by_user ON passkeys(user_id);
-- Single use, 5 minutes. purpose: register | login | reauth. A new-account register carries email + user_handle and no user_id.
CREATE TABLE webauthn_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  nonce TEXT NOT NULL,
  user_handle TEXT,
  email TEXT,
  expires_at TEXT NOT NULL
);
CREATE INDEX webauthn_challenges_by_expiry ON webauthn_challenges(expires_at);
ALTER TABLE users ADD COLUMN passkey_user_handle TEXT;
