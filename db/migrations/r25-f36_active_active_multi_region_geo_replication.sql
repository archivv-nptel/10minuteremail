-- R25-F36: Active-Active Multi-Region Geo-Replication
-- ============================================================================
CREATE TABLE IF NOT EXISTS f36_regional_shard_directory (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  home_region TEXT NOT NULL,
  replica_regions_json TEXT NOT NULL,
  residency_policy TEXT NOT NULL,
  vector_clock_json TEXT NOT NULL,
  estimated_p95_ttfb_ms INTEGER NOT NULL,
  meets_ttfb_sla INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  audit_checksum TEXT NOT NULL,
  shard_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f36_geo_tenant_created ON f36_regional_shard_directory(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f36_geo_tenant_idem ON f36_regional_shard_directory(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f36_geo_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f36_ledger_tenant ON f36_geo_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
