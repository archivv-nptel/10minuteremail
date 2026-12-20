-- R25-F54: Verified MIME-to-Typed-JSON Webhook Router
CREATE TABLE IF NOT EXISTS prod_r25_f54_mime_webhooks (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  route_name TEXT NOT NULL,
  target_url TEXT NOT NULL,
  strip_quoted_replies INTEGER NOT NULL DEFAULT 1,
  require_spf_dkim_pass INTEGER NOT NULL DEFAULT 1,
  last_signature_hmac TEXT,
  dispatch_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f54_tenant_status
  ON prod_r25_f54_mime_webhooks (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f54_usage (
  tenant_id TEXT PRIMARY KEY,
  total_routes_created INTEGER NOT NULL DEFAULT 0,
  total_webhooks_dispatched INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
