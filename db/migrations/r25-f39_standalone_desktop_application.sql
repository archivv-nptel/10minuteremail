-- R25-F39: Standalone Desktop Application
-- ============================================================================
CREATE TABLE IF NOT EXISTS f39_desktop_sync_clients (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  os_platform TEXT NOT NULL,
  app_version TEXT NOT NULL,
  keychain_backend TEXT NOT NULL,
  global_hotkey TEXT NOT NULL,
  airgapped_mode INTEGER NOT NULL DEFAULT 0,
  local_delta_cursor INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'paired',
  audit_checksum TEXT NOT NULL,
  client_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f39_desk_tenant_created ON f39_desktop_sync_clients(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f39_desk_tenant_idem ON f39_desktop_sync_clients(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f39_desktop_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f39_ledger_tenant ON f39_desktop_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
