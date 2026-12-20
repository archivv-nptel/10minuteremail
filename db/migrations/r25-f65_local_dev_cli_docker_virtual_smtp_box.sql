-- R25-F65: Local Dev CLI & Docker Virtual-SMTP Box
CREATE TABLE IF NOT EXISTS prod_r25_f65_virtual_smtp_boxes (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  box_name TEXT NOT NULL,
  smtp_port INTEGER NOT NULL DEFAULT 1025,
  web_ui_port INTEGER NOT NULL DEFAULT 8025,
  offline_only INTEGER NOT NULL DEFAULT 1,
  port_fallback_applied INTEGER NOT NULL DEFAULT 0,
  captured_messages_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ready',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f65_tenant_status
  ON prod_r25_f65_virtual_smtp_boxes (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f65_usage (
  tenant_id TEXT PRIMARY KEY,
  total_boxes_created INTEGER NOT NULL DEFAULT 0,
  total_captured_messages INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
