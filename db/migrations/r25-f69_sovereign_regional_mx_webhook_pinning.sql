-- R25-F69: Sovereign Regional MX & Webhook Pinning
CREATE TABLE IF NOT EXISTS prod_r25_f69_sovereign_pins (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain_name TEXT NOT NULL,
  region TEXT NOT NULL,
  pinned_mx_host TEXT NOT NULL,
  compliance_regime TEXT NOT NULL,
  webhook_url TEXT NOT NULL,
  cross_border_hops INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pinned',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f69_tenant_region
  ON prod_r25_f69_sovereign_pins (tenant_id, region, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f69_usage (
  tenant_id TEXT PRIMARY KEY,
  total_pins_configured INTEGER NOT NULL DEFAULT 0,
  total_cross_border_blocked INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
