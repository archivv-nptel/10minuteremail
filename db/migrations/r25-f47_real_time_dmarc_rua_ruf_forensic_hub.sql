-- R25-F47: Real-Time DMARC RUA/RUF Forensic Hub
CREATE TABLE IF NOT EXISTS prod_r25_f47_dmarc_reports (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain TEXT NOT NULL,
  report_type TEXT NOT NULL DEFAULT 'rua',
  reporter_org TEXT NOT NULL,
  total_messages INTEGER NOT NULL DEFAULT 0,
  pass_count INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  spf_pass_rate_bps INTEGER NOT NULL DEFAULT 0,
  dkim_pass_rate_bps INTEGER NOT NULL DEFAULT 0,
  dns_fix_suggestion TEXT,
  status TEXT NOT NULL DEFAULT 'ingested',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f47_tenant_domain
  ON prod_r25_f47_dmarc_reports (tenant_id, domain, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f47_usage (
  tenant_id TEXT PRIMARY KEY,
  total_reports_ingested INTEGER NOT NULL DEFAULT 0,
  total_failed_messages INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
