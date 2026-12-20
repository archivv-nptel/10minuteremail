-- R25-F73: High-Throughput Webhook Fan-Out & DLQ
CREATE TABLE IF NOT EXISTS prod_r25_f73_webhook_deliveries (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  target_url TEXT NOT NULL,
  event_type TEXT NOT NULL DEFAULT 'com.aether.r25.mail.v1',
  payload_sha256 TEXT NOT NULL,
  hmac_signature TEXT NOT NULL,
  attempt_count INTEGER NOT NULL DEFAULT 1,
  timeout_ms INTEGER NOT NULL DEFAULT 5000,
  dlq_expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'delivered',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f73_tenant_status
  ON prod_r25_f73_webhook_deliveries (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f73_usage (
  tenant_id TEXT PRIMARY KEY,
  total_webhooks_dispatched INTEGER NOT NULL DEFAULT 0,
  total_dlq_replays INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
