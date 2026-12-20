-- R25-F41: Dual-Edge Cloudflare-Workers + Rust-SMTP
CREATE TABLE IF NOT EXISTS prod_r25_f41_edge_routes (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  route_name TEXT NOT NULL,
  primary_edge TEXT NOT NULL DEFAULT 'cf_worker',
  fallback_smtp_host TEXT NOT NULL,
  tls_mode TEXT NOT NULL DEFAULT 'tls_1_3_strict',
  mtasts_enforced INTEGER NOT NULL DEFAULT 1,
  max_latency_ms INTEGER NOT NULL DEFAULT 40,
  target_rps INTEGER NOT NULL DEFAULT 10000,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f41_tenant_status
  ON prod_r25_f41_edge_routes (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f41_usage (
  tenant_id TEXT PRIMARY KEY,
  total_requests INTEGER NOT NULL DEFAULT 0,
  total_failovers INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
