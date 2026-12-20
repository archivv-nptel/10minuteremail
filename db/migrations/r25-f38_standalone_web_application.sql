-- R25-F38: Standalone Web Application
-- ============================================================================
CREATE TABLE IF NOT EXISTS f38_standalone_web_workspaces (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  workspace_slug TEXT NOT NULL,
  enabled_routes_json TEXT NOT NULL,
  command_palette_enabled INTEGER NOT NULL DEFAULT 1,
  wcag_aa_verified INTEGER NOT NULL DEFAULT 1,
  onboarding_checklist_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  audit_checksum TEXT NOT NULL,
  workspace_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f38_web_tenant_created ON f38_standalone_web_workspaces(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f38_web_tenant_idem ON f38_standalone_web_workspaces(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f38_webapp_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f38_ledger_tenant ON f38_webapp_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
