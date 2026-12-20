-- R25-F37: Cross-Org Federated Sharing & Data Marketplace
-- ============================================================================
CREATE TABLE IF NOT EXISTS f37_ecosystem_federation_links (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  partner_org_id TEXT NOT NULL,
  partner_domain TEXT NOT NULL,
  requested_capabilities_json TEXT NOT NULL,
  negotiated_capabilities_json TEXT NOT NULL,
  handshake_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  audit_checksum TEXT NOT NULL,
  federation_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f37_fed_tenant_created ON f37_ecosystem_federation_links(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f37_fed_tenant_idem ON f37_ecosystem_federation_links(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f37_federation_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f37_ledger_tenant ON f37_federation_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
