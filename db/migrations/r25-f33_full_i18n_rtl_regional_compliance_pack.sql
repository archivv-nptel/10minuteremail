-- R25-F33: Full i18n, RTL & Regional Compliance Pack
-- ============================================================================
CREATE TABLE IF NOT EXISTS f33_i18n_override_bundles (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  locale TEXT NOT NULL,
  text_direction TEXT NOT NULL,
  compliance_region TEXT NOT NULL,
  messages_json TEXT NOT NULL,
  icu_placeholders_json TEXT NOT NULL,
  estimated_gzip_bytes INTEGER NOT NULL,
  meets_size_sla INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'published',
  audit_checksum TEXT NOT NULL,
  bundle_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f33_i18n_tenant_created ON f33_i18n_override_bundles(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f33_i18n_tenant_idem ON f33_i18n_override_bundles(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f33_i18n_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f33_ledger_tenant ON f33_i18n_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
