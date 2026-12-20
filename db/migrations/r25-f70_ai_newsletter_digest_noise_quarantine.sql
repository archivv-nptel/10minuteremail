-- R25-F70: AI Newsletter Digest & Noise Quarantine
CREATE TABLE IF NOT EXISTS prod_r25_f70_newsletter_digests (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  digest_title TEXT NOT NULL,
  source_alias TEXT NOT NULL,
  opt_in_enabled INTEGER NOT NULL DEFAULT 1,
  urgent_receipt_bypass INTEGER NOT NULL DEFAULT 0,
  item_count INTEGER NOT NULL DEFAULT 0,
  noise_reduction_pct INTEGER NOT NULL DEFAULT 80,
  summary_bullets_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'quarantined',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f70_tenant_status
  ON prod_r25_f70_newsletter_digests (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f70_usage (
  tenant_id TEXT PRIMARY KEY,
  total_digests_created INTEGER NOT NULL DEFAULT 0,
  total_items_rolled_up INTEGER NOT NULL DEFAULT 0,
  total_urgent_bypasses INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
