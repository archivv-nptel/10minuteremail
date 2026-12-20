-- R25-F43: Leak-Attribution Alias Breach Radar
CREATE TABLE IF NOT EXISTS prod_r25_f43_breach_alerts (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  alias_address TEXT NOT NULL,
  bound_domain TEXT NOT NULL,
  observed_sender_domain TEXT NOT NULL,
  dkim_org_domain TEXT,
  mismatch_detected INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT 'low',
  killed_at TEXT,
  status TEXT NOT NULL DEFAULT 'monitoring',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f43_tenant_status
  ON prod_r25_f43_breach_alerts (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f43_usage (
  tenant_id TEXT PRIMARY KEY,
  total_scans INTEGER NOT NULL DEFAULT 0,
  total_leaks_flagged INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
