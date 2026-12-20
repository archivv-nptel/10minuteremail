-- R25-F44: Structured OTP & Magic-Link Extractor API
CREATE TABLE IF NOT EXISTS prod_r25_f44_otp_extractions (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  mailbox_address TEXT NOT NULL,
  otp_code TEXT,
  magic_link_url TEXT,
  confidence_bps INTEGER NOT NULL DEFAULT 0,
  extractor_mode TEXT NOT NULL DEFAULT 'deterministic',
  ttl_seconds INTEGER NOT NULL DEFAULT 300,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'extracted',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f44_tenant_mailbox
  ON prod_r25_f44_otp_extractions (tenant_id, mailbox_address, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f44_usage (
  tenant_id TEXT PRIMARY KEY,
  total_extractions INTEGER NOT NULL DEFAULT 0,
  total_otps_found INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
