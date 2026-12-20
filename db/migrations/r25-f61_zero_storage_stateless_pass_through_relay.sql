-- R25-F61: Zero-Storage Stateless Pass-Through Relay
CREATE TABLE IF NOT EXISTS prod_r25_f61_stateless_relays (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  relay_name TEXT NOT NULL,
  upstream_mx_host TEXT NOT NULL,
  upstream_port INTEGER NOT NULL DEFAULT 587,
  tls_required INTEGER NOT NULL DEFAULT 1,
  persisted_body_bytes INTEGER NOT NULL DEFAULT 0,
  forwarded_count INTEGER NOT NULL DEFAULT 0,
  transient_451_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f61_tenant_status
  ON prod_r25_f61_stateless_relays (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f61_usage (
  tenant_id TEXT PRIMARY KEY,
  total_relays_configured INTEGER NOT NULL DEFAULT 0,
  total_messages_forwarded INTEGER NOT NULL DEFAULT 0,
  total_transient_451 INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
