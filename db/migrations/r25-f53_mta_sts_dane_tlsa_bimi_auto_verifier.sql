-- R25-F53: MTA-STS, DANE/TLSA & BIMI Auto-Verifier
CREATE TABLE IF NOT EXISTS prod_r25_f53_tls_bimi_checks (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain TEXT NOT NULL,
  mta_sts_mode TEXT NOT NULL DEFAULT 'none',
  mta_sts_valid INTEGER NOT NULL DEFAULT 0,
  dane_tlsa_valid INTEGER NOT NULL DEFAULT 0,
  bimi_svg_tiny_ps_valid INTEGER NOT NULL DEFAULT 0,
  vmc_days_until_expiry INTEGER NOT NULL DEFAULT 90,
  renewal_alert INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'verified',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f53_tenant_domain
  ON prod_r25_f53_tls_bimi_checks (tenant_id, domain, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f53_usage (
  tenant_id TEXT PRIMARY KEY,
  total_verifications INTEGER NOT NULL DEFAULT 0,
  total_renewal_alerts INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
