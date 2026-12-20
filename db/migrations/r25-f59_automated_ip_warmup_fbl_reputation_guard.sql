-- R25-F59: Automated IP-Warmup & FBL Reputation Guard
CREATE TABLE IF NOT EXISTS prod_r25_f59_ip_warmups (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  dedicated_ip TEXT NOT NULL,
  ramp_day INTEGER NOT NULL DEFAULT 1,
  daily_cap INTEGER NOT NULL DEFAULT 500,
  target_daily_volume INTEGER NOT NULL DEFAULT 100000,
  max_fbl_complaint_bps INTEGER NOT NULL DEFAULT 10,
  max_bounce_spike_bps INTEGER NOT NULL DEFAULT 300,
  observed_fbl_bps INTEGER NOT NULL DEFAULT 0,
  observed_bounce_bps INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'warming',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f59_tenant_status
  ON prod_r25_f59_ip_warmups (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f59_usage (
  tenant_id TEXT PRIMARY KEY,
  total_ips_managed INTEGER NOT NULL DEFAULT 0,
  total_auto_throttles INTEGER NOT NULL DEFAULT 0,
  total_ramp_advances INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
