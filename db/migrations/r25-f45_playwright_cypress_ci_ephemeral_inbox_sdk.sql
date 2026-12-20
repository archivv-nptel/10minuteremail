-- R25-F45: Playwright/Cypress CI Ephemeral Inbox SDK
CREATE TABLE IF NOT EXISTS prod_r25_f45_ci_inboxes (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  run_id TEXT NOT NULL,
  framework TEXT NOT NULL DEFAULT 'playwright',
  inbox_address TEXT NOT NULL,
  filter_subject TEXT,
  wait_timeout_ms INTEGER NOT NULL DEFAULT 15000,
  auto_purge INTEGER NOT NULL DEFAULT 1,
  matched_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ready',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f45_tenant_run
  ON prod_r25_f45_ci_inboxes (tenant_id, run_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f45_usage (
  tenant_id TEXT PRIMARY KEY,
  total_inboxes_created INTEGER NOT NULL DEFAULT 0,
  total_messages_matched INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
