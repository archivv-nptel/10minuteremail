-- R25-F76: Real-Time Alias Volume & Abuse Circuit-Breaker
CREATE TABLE IF NOT EXISTS prod_r25_f76_abuse_breakers (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  api_key_fingerprint TEXT NOT NULL,
  messages_per_min INTEGER NOT NULL,
  bounce_rate_bps INTEGER NOT NULL DEFAULT 0,
  burst_credit_tier TEXT NOT NULL DEFAULT 'standard',
  auto_suspended INTEGER NOT NULL DEFAULT 0,
  containment_ms INTEGER NOT NULL DEFAULT 120,
  status TEXT NOT NULL DEFAULT 'healthy',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f76_tenant_status
  ON prod_r25_f76_abuse_breakers (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f76_usage (
  tenant_id TEXT PRIMARY KEY,
  total_checks INTEGER NOT NULL DEFAULT 0,
  total_keys_suspended INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
