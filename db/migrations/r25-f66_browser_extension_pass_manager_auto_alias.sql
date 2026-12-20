-- R25-F66: Browser Extension & Pass-Manager Auto-Alias
CREATE TABLE IF NOT EXISTS prod_r25_f66_auto_aliases (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  site_domain TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT 'chrome_ext',
  generated_alias TEXT NOT NULL,
  pool_domain TEXT NOT NULL,
  fallback_applied INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f66_tenant_status
  ON prod_r25_f66_auto_aliases (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f66_usage (
  tenant_id TEXT PRIMARY KEY,
  total_aliases_generated INTEGER NOT NULL DEFAULT 0,
  total_fallback_pool_used INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
