-- The owner panel's "Use the Tessh app": a sign-in or backup the owner approves from their app instead of typing the
-- password. code_hash = SHA-256 of the 8 canonical Crockford characters (looked up through /v1/approvals/lookup by the
-- owner only); poll_hash = SHA-256 of the browser's poll token; grant_hash = SHA-256 of a backup purpose's one-use
-- grant, set when the approved poll hands it over and cleared when the download takes it. check_words: four words,
-- space-separated. ip: the requesting address (limitKey), for the per-address cap. Rows live 5 minutes and are deleted
-- once expired.
CREATE TABLE panel_requests (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  poll_hash TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('login', 'backup')),
  check_words TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  ip TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'used')),
  grant_hash TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX panel_requests_by_expiry ON panel_requests(expires_at);
CREATE INDEX panel_requests_by_grant ON panel_requests(grant_hash);
CREATE INDEX panel_requests_by_ip ON panel_requests(ip, status);
