-- R25-F42: Reverse-Alias Outbound Reply Masking
CREATE TABLE IF NOT EXISTS prod_r25_f42_reverse_aliases (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  alias_address TEXT NOT NULL,
  target_recipient TEXT NOT NULL,
  reverse_token_hmac TEXT NOT NULL,
  preserve_message_id INTEGER NOT NULL DEFAULT 1,
  strip_received_headers INTEGER NOT NULL DEFAULT 1,
  dmarc_arc_policy TEXT NOT NULL DEFAULT 'strict',
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f42_tenant_alias
  ON prod_r25_f42_reverse_aliases (tenant_id, alias_address, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f42_usage (
  tenant_id TEXT PRIMARY KEY,
  total_masked_replies INTEGER NOT NULL DEFAULT 0,
  total_headers_stripped INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
