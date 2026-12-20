-- R25-F64: White-Label Customer-Domain Onboarding Kit
CREATE TABLE IF NOT EXISTS prod_r25_f64_domain_onboarding (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  customer_domain TEXT NOT NULL,
  dkim_selector TEXT NOT NULL DEFAULT 'remail1',
  dkim_public_key_hint TEXT NOT NULL,
  domain_connect_provider TEXT NOT NULL DEFAULT 'auto',
  propagation_webhook_url TEXT,
  spf_verified INTEGER NOT NULL DEFAULT 0,
  dkim_verified INTEGER NOT NULL DEFAULT 0,
  dmarc_verified INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending_dns',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f64_tenant_status
  ON prod_r25_f64_domain_onboarding (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f64_usage (
  tenant_id TEXT PRIMARY KEY,
  total_domains_started INTEGER NOT NULL DEFAULT 0,
  total_domains_verified INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
