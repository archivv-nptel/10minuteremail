-- R25-F71: Cryptographic ARC Sealing for Forwarding
CREATE TABLE IF NOT EXISTS prod_r25_f71_arc_seals (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  message_id TEXT NOT NULL,
  arc_domain TEXT NOT NULL,
  selector TEXT NOT NULL DEFAULT 'arc1',
  instance_index INTEGER NOT NULL DEFAULT 1,
  chain_validation TEXT NOT NULL DEFAULT 'none',
  upstream_auth_status TEXT NOT NULL DEFAULT 'pass',
  arc_seal_signature TEXT NOT NULL,
  arc_message_signature TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'sealed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f71_tenant_status
  ON prod_r25_f71_arc_seals (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f71_usage (
  tenant_id TEXT PRIMARY KEY,
  total_seals_issued INTEGER NOT NULL DEFAULT 0,
  total_upstream_failures_logged INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
