-- Shared vault members: invite links, join records, wrapped keys, hand over and redeem rate limiting.
-- Additive only: new nullable or defaulted columns and one new table. Applied at start-up like every migration.
--   shared_vaults.handover_to       member id offered the home, or NULL
--   shared_members.join_key_version key version the member's join record is sealed with
--   shared_members.invite_id        the invite the member redeemed
--   shared_members.invite_sig       that invite's owner signature, copied when it is redeemed
--   shared_invites.invite_sig       the owner's signature over the invite (vault, invite id, role)
--   shared_invites.created_at       when the invite was made (created_by holds the creating member id)
--   shared_redeem_attempts          one row per preview or redeem attempt and subject ("u:<user id>" or "ip:<address>")
ALTER TABLE shared_vaults ADD COLUMN handover_to TEXT;
ALTER TABLE shared_members ADD COLUMN join_key_version INTEGER;
ALTER TABLE shared_members ADD COLUMN invite_id TEXT;
ALTER TABLE shared_members ADD COLUMN invite_sig TEXT;
ALTER TABLE shared_invites ADD COLUMN invite_sig TEXT NOT NULL DEFAULT '';
ALTER TABLE shared_invites ADD COLUMN created_at TEXT NOT NULL DEFAULT '';

CREATE TABLE shared_redeem_attempts (
  subject TEXT NOT NULL,
  at TEXT NOT NULL
);
CREATE INDEX shared_redeem_attempts_subject ON shared_redeem_attempts (subject, at);

-- item_count now counts live rows only (tombstones no longer count toward a vault's item budget).
UPDATE shared_vaults SET item_count = (SELECT COUNT(*) FROM shared_items WHERE vault_id = shared_vaults.id AND deleted = 0);
