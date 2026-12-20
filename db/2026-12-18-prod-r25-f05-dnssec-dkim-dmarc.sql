-- Feature R25-F05: Automated DNSSEC/DKIM/DMARC Setup
-- Normalized D1 SQLite schema with tenant isolation, idempotency, optimistic locking, and immutable usage accounting.

CREATE TABLE IF NOT EXISTS prod_r25_f05_dns_policies (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain TEXT NOT NULL,
  dkim_selector TEXT NOT NULL,
  dkim_public_key_pem TEXT NOT NULL,
  dmarc_policy TEXT NOT NULL CHECK (dmarc_policy IN ('none', 'quarantine', 'reject')),
  dnssec_ds_digest TEXT NOT NULL,
  verification_status TEXT NOT NULL CHECK (verification_status IN ('pending', 'verified', 'failed')),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f05_dns_policies_tenant_domain
  ON prod_r25_f05_dns_policies (tenant_id, domain);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f05_dns_policies_tenant_updated
  ON prod_r25_f05_dns_policies (tenant_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f05_usage (
  tenant_id TEXT PRIMARY KEY,
  total_verifications INTEGER NOT NULL DEFAULT 0 CHECK (total_verifications >= 0),
  updated_at TEXT NOT NULL
);
