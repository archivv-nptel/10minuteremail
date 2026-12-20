-- R25-F78: Autonomous Edge-MX & Upstream Cost Router
CREATE TABLE IF NOT EXISTS prod_r25_f78_mx_routes (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  region TEXT NOT NULL,
  selected_provider TEXT NOT NULL,
  fallback_provider TEXT NOT NULL,
  dkim_key_id TEXT NOT NULL,
  health_score INTEGER NOT NULL DEFAULT 100,
  est_cost_per_1k_usd REAL NOT NULL DEFAULT 0.10,
  failover_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f78_tenant_status
  ON prod_r25_f78_mx_routes (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f78_usage (
  tenant_id TEXT PRIMARY KEY,
  total_routes_evaluated INTEGER NOT NULL DEFAULT 0,
  total_failovers INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
