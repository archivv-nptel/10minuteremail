-- R25-F58: Ephemeral TTL & One-Time Burn Aliases
CREATE TABLE IF NOT EXISTS prod_r25_f58_burn_aliases (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  alias_address TEXT NOT NULL,
  ttl_seconds INTEGER NOT NULL DEFAULT 600,
  max_messages INTEGER NOT NULL DEFAULT 1,
  received_count INTEGER NOT NULL DEFAULT 0,
  expires_at_ms INTEGER NOT NULL,
  grace_extended_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f58_tenant_status
  ON prod_r25_f58_burn_aliases (tenant_id, status, expires_at_ms);

CREATE TABLE IF NOT EXISTS prod_r25_f58_usage (
  tenant_id TEXT PRIMARY KEY,
  total_aliases_minted INTEGER NOT NULL DEFAULT 0,
  total_aliases_burned INTEGER NOT NULL DEFAULT 0,
  total_hard_rejects INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
