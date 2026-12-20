-- R25-F60: Drop-In Resend & Postmark API Adapter
CREATE TABLE IF NOT EXISTS prod_r25_f60_api_dispatches (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  provider_dialect TEXT NOT NULL,
  from_address TEXT NOT NULL,
  to_addresses_json TEXT NOT NULL,
  subject TEXT NOT NULL,
  compat_warnings_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'accepted',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f60_tenant_dialect
  ON prod_r25_f60_api_dispatches (tenant_id, provider_dialect, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f60_usage (
  tenant_id TEXT PRIMARY KEY,
  total_dispatches INTEGER NOT NULL DEFAULT 0,
  total_resend_calls INTEGER NOT NULL DEFAULT 0,
  total_postmark_calls INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
