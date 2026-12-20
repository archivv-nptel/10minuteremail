-- R25-F75: WORM Compliance Archival & FINRA Journal
CREATE TABLE IF NOT EXISTS prod_r25_f75_worm_archives (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  message_id TEXT NOT NULL,
  s3_bucket TEXT NOT NULL,
  object_lock_mode TEXT NOT NULL DEFAULT 'COMPLIANCE',
  retention_years INTEGER NOT NULL DEFAULT 7,
  retain_until TEXT NOT NULL,
  kms_key_id TEXT NOT NULL DEFAULT 'kms-r08-finra-worm',
  chain_prev_hash TEXT NOT NULL,
  chain_entry_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'locked',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f75_tenant_status
  ON prod_r25_f75_worm_archives (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f75_usage (
  tenant_id TEXT PRIMARY KEY,
  total_worm_entries INTEGER NOT NULL DEFAULT 0,
  total_siem_exports INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
