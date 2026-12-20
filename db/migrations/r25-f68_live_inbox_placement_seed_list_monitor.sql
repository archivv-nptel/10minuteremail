-- R25-F68: Live Inbox-Placement Seed-List Monitor
CREATE TABLE IF NOT EXISTS prod_r25_f68_seed_monitors (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  campaign_name TEXT NOT NULL,
  sender_domain TEXT NOT NULL,
  seed_pool_id TEXT NOT NULL DEFAULT 'pool-alpha',
  gmail_placement TEXT NOT NULL DEFAULT 'inbox',
  o365_placement TEXT NOT NULL DEFAULT 'inbox',
  yahoo_placement TEXT NOT NULL DEFAULT 'inbox',
  inbox_rate_pct INTEGER NOT NULL DEFAULT 100,
  seed_rotated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f68_tenant_status
  ON prod_r25_f68_seed_monitors (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f68_usage (
  tenant_id TEXT PRIMARY KEY,
  total_probes_run INTEGER NOT NULL DEFAULT 0,
  total_seed_rotations INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
