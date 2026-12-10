-- Shared vaults: the account's sharing key (spec/sync-protocol.md, Sharing > Sharing key).
-- encrypted_sharing_key: the private half sealed under the vault key, stored opaquely (same encoding as encrypted_signing_key).
-- sharing_public_key: the canonical record string; sharing_key_sig: Ed25519 over it by the account's signing key (base64url).
-- All NULL until the first PUT /v1/account/sharing-key.
ALTER TABLE users ADD COLUMN encrypted_sharing_key TEXT;
ALTER TABLE users ADD COLUMN sharing_public_key TEXT;
ALTER TABLE users ADD COLUMN sharing_key_sig TEXT;
