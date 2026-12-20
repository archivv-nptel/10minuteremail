-- R25-F63: Automated Bounce & Suppression List Sync
CREATE TABLE IF NOT EXISTS prod_r25_f63_suppressions (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  recipient_email TEXT NOT NULL,
  recipient_sha256 TEXT NOT NULL,
  bounce_class TEXT NOT NULL,
  dsn_code TEXT NOT NULL DEFAULT '5.1.1',
  reason TEXT NOT NULL DEFAULT 'Mailbox rejected',
  soft_strike_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'suppressed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f63_tenant_status
  ON prod_r25_f63_suppressions (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f63_usage (
  tenant_id TEXT PRIMARY KEY,
  total_bounces_ingested INTEGER NOT NULL DEFAULT 0,
  total_suppressed INTEGER NOT NULL DEFAULT 0,
  total_released INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
