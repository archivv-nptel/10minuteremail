-- R25-F48: Automated DKIM Key-Rotation Orchestrator
CREATE TABLE IF NOT EXISTS prod_r25_f48_dkim_rotations (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain TEXT NOT NULL,
  active_selector TEXT NOT NULL,
  next_selector TEXT,
  algorithm TEXT NOT NULL DEFAULT 'ed25519',
  public_key_fingerprint TEXT NOT NULL,
  dns_txt_record TEXT NOT NULL,
  rotation_interval_days INTEGER NOT NULL DEFAULT 90,
  overlap_hours INTEGER NOT NULL DEFAULT 72,
  dual_sign_until TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f48_tenant_domain
  ON prod_r25_f48_dkim_rotations (tenant_id, domain, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f48_usage (
  tenant_id TEXT PRIMARY KEY,
  total_keys_managed INTEGER NOT NULL DEFAULT 0,
  total_rotations_completed INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
