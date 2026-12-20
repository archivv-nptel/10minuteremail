-- R25-F51: Scoped AI-Agent Sandboxed Inboxes
CREATE TABLE IF NOT EXISTS prod_r25_f51_agent_inboxes (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  agent_address TEXT NOT NULL,
  allowed_recipients_json TEXT NOT NULL,
  hourly_outbound_cap INTEGER NOT NULL DEFAULT 20,
  outbound_sent_count INTEGER NOT NULL DEFAULT 0,
  require_human_approval INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f51_tenant_status
  ON prod_r25_f51_agent_inboxes (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f51_usage (
  tenant_id TEXT PRIMARY KEY,
  total_agent_inboxes INTEGER NOT NULL DEFAULT 0,
  total_outbound_blocked INTEGER NOT NULL DEFAULT 0,
  total_outbound_allowed INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
