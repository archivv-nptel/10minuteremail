-- R25-F57: Regex & Catch-All Smart Alias Routing
CREATE TABLE IF NOT EXISTS prod_r25_f57_smart_aliases (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  rule_name TEXT NOT NULL,
  match_pattern TEXT NOT NULL,
  cidr_allowlist TEXT NOT NULL DEFAULT '0.0.0.0/0',
  action TEXT NOT NULL DEFAULT 'forward',
  destination TEXT NOT NULL,
  rate_limit_per_min INTEGER NOT NULL DEFAULT 120,
  match_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f57_tenant_status
  ON prod_r25_f57_smart_aliases (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f57_usage (
  tenant_id TEXT PRIMARY KEY,
  total_rules_created INTEGER NOT NULL DEFAULT 0,
  total_evaluations INTEGER NOT NULL DEFAULT 0,
  total_matches INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
