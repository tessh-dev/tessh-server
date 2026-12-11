-- Shared vaults (spec/sync-protocol.md § Shared spaces). A shared vault is its own item space with its own cursor,
-- key version and budget (bytes and item_count are recomputed from shared_items on every write and checked by the
-- quota_guard row against the shared_vault_bytes and shared_vault_items settings).
-- Additive only: four new tables, nothing existing changes. Applied at start-up like every migration.
-- Dormant for now (created, never written beyond their defaults, read only to echo the defaults in the sync
-- answer): shared_vaults.rekey_needed, shared_vaults.members_version, shared_members.join_record,
-- shared_members.wrapped_key, shared_members.wrapped_key_version, and the whole shared_invites table.
-- shared_members.id is a random uuid: user ids never go on the wire.
CREATE TABLE shared_vaults (
  id TEXT PRIMARY KEY,
  home_user_id TEXT NOT NULL,
  cursor INTEGER NOT NULL DEFAULT 0,
  key_version INTEGER NOT NULL DEFAULT 1,
  rekey_needed INTEGER NOT NULL DEFAULT 0,
  members_version INTEGER NOT NULL DEFAULT 1,
  bytes INTEGER NOT NULL DEFAULT 0,
  item_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX shared_vaults_home ON shared_vaults (home_user_id);

CREATE TABLE shared_members (
  id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'edit', 'view')),
  join_record TEXT,
  wrapped_key TEXT,
  wrapped_key_version INTEGER,
  created_at TEXT NOT NULL,
  UNIQUE (vault_id, user_id)
);
CREATE INDEX shared_members_user ON shared_members (user_id);

CREATE TABLE shared_invites (
  id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL,
  role TEXT NOT NULL,
  redeem_hash TEXT NOT NULL,
  preview_blob TEXT NOT NULL,
  key_blob TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE INDEX shared_invites_vault ON shared_invites (vault_id);

CREATE TABLE shared_items (
  vault_id TEXT NOT NULL,
  id TEXT NOT NULL,
  version INTEGER NOT NULL,
  deleted INTEGER NOT NULL,
  blob TEXT,
  size INTEGER NOT NULL,
  key_version INTEGER,
  PRIMARY KEY (vault_id, id)
);
CREATE INDEX shared_items_version ON shared_items (vault_id, version);
-- lowestKeyVersion in the sync answer: MIN(key_version) over rows with a blob, read from this index, not a vault scan.
CREATE INDEX shared_items_kv ON shared_items (vault_id, key_version) WHERE blob IS NOT NULL;
