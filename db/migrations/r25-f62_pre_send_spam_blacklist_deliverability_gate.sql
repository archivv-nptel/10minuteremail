-- R25-F62: Pre-Send Spam/Blacklist Deliverability Gate
CREATE TABLE IF NOT EXISTS prod_r25_f62_presend_gates (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  template_name TEXT NOT NULL,
  sender_domain TEXT NOT NULL,
  spam_score INTEGER NOT NULL DEFAULT 0,
  block_threshold INTEGER NOT NULL DEFAULT 60,
  triggered_rules_json TEXT NOT NULL,
  allowlist_override INTEGER NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL DEFAULT 'pass',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f62_tenant_verdict
  ON prod_r25_f62_presend_gates (tenant_id, verdict, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f62_usage (
  tenant_id TEXT PRIMARY KEY,
  total_checks_run INTEGER NOT NULL DEFAULT 0,
  total_blocked INTEGER NOT NULL DEFAULT 0,
  total_overrides INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
