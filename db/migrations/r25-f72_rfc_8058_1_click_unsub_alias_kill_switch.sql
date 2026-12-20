-- R25-F72: RFC 8058 1-Click Unsub & Alias Kill-Switch
CREATE TABLE IF NOT EXISTS prod_r25_f72_unsub_kills (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  alias_address TEXT NOT NULL,
  list_unsubscribe_url TEXT NOT NULL,
  rfc8058_post_status TEXT NOT NULL DEFAULT 'dispatched',
  smtp_reject_code INTEGER NOT NULL DEFAULT 550,
  soft_restore_until TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'killed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f72_tenant_status
  ON prod_r25_f72_unsub_kills (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f72_usage (
  tenant_id TEXT PRIMARY KEY,
  total_aliases_killed INTEGER NOT NULL DEFAULT 0,
  total_aliases_restored INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
