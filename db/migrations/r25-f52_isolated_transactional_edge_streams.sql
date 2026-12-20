-- R25-F52: Isolated Transactional Edge Streams
CREATE TABLE IF NOT EXISTS prod_r25_f52_edge_streams (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  stream_name TEXT NOT NULL,
  pool_class TEXT NOT NULL DEFAULT 'otp_priority',
  dedicated_ip_pool TEXT NOT NULL DEFAULT 'pool-tx-01',
  dkim_strict_align INTEGER NOT NULL DEFAULT 1,
  max_bounce_rate_bps INTEGER NOT NULL DEFAULT 200,
  observed_bounce_rate_bps INTEGER NOT NULL DEFAULT 0,
  target_p95_latency_ms INTEGER NOT NULL DEFAULT 1500,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f52_tenant_pool
  ON prod_r25_f52_edge_streams (tenant_id, pool_class, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f52_usage (
  tenant_id TEXT PRIMARY KEY,
  total_streams_created INTEGER NOT NULL DEFAULT 0,
  total_messages_dispatched INTEGER NOT NULL DEFAULT 0,
  total_pool_quarantines INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
