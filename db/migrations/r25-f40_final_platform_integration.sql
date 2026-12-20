-- R25-F40: Final Platform Integration (P8 Aether Edge & Geo Suite)
-- ============================================================================
CREATE TABLE IF NOT EXISTS f40_platform_integration_links (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  platform_code TEXT NOT NULL,
  sdk_version TEXT NOT NULL,
  participating_repos_json TEXT NOT NULL,
  wired_capabilities_json TEXT NOT NULL,
  standalone_independent INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'integrated',
  audit_checksum TEXT NOT NULL,
  integration_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f40_plat_tenant_created ON f40_platform_integration_links(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f40_plat_tenant_idem ON f40_platform_integration_links(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f40_platform_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f40_ledger_tenant ON f40_platform_usage_ledger(tenant_id, created_at DESC);
