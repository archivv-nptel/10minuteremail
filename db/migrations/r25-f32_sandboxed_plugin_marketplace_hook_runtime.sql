-- R25-F32: Sandboxed Plugin & Marketplace Hook Runtime
-- ============================================================================
CREATE TABLE IF NOT EXISTS f32_installed_extensions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  plugin_slug TEXT NOT NULL,
  plugin_version TEXT NOT NULL,
  hook_event TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  sandbox_policy_json TEXT NOT NULL,
  cold_start_budget_ms INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'enabled',
  audit_checksum TEXT NOT NULL,
  plugin_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f32_plugin_tenant_created ON f32_installed_extensions(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f32_plugin_tenant_idem ON f32_installed_extensions(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f32_plugin_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f32_ledger_tenant ON f32_plugin_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
