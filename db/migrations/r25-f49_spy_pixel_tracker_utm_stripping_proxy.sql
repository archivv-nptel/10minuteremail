-- R25-F49: Spy-Pixel, Tracker & UTM Stripping Proxy
CREATE TABLE IF NOT EXISTS prod_r25_f49_tracker_policies (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  policy_name TEXT NOT NULL,
  strip_utm_params INTEGER NOT NULL DEFAULT 1,
  block_one_by_one_pixels INTEGER NOT NULL DEFAULT 1,
  proxy_remote_images INTEGER NOT NULL DEFAULT 1,
  proxy_base_url TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f49_tenant_status
  ON prod_r25_f49_tracker_policies (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f49_usage (
  tenant_id TEXT PRIMARY KEY,
  total_emails_sanitized INTEGER NOT NULL DEFAULT 0,
  total_pixels_blocked INTEGER NOT NULL DEFAULT 0,
  total_utm_stripped INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
