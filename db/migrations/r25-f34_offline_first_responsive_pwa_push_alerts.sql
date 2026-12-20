-- R25-F34: Offline-First Responsive PWA & Push Alerts
-- ============================================================================
CREATE TABLE IF NOT EXISTS f34_mobile_sync_cursors (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  device_id TEXT NOT NULL,
  sync_cursor INTEGER NOT NULL DEFAULT 0,
  pending_mutations_json TEXT NOT NULL,
  push_endpoint_hash TEXT NOT NULL,
  lighthouse_pwa_score INTEGER NOT NULL DEFAULT 98,
  status TEXT NOT NULL DEFAULT 'synced',
  audit_checksum TEXT NOT NULL,
  cursor_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f34_pwa_tenant_created ON f34_mobile_sync_cursors(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f34_pwa_tenant_idem ON f34_mobile_sync_cursors(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f34_pwa_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f34_ledger_tenant ON f34_pwa_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
