-- R25-F77: MCP Ephemeral-Inbox & Edge-Email Server
CREATE TABLE IF NOT EXISTS prod_r25_f77_mcp_sessions (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  alias_address TEXT NOT NULL,
  extracted_otp TEXT,
  firewall_status TEXT NOT NULL DEFAULT 'allowed',
  latency_ms INTEGER NOT NULL DEFAULT 12,
  status TEXT NOT NULL DEFAULT 'completed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f77_tenant_status
  ON prod_r25_f77_mcp_sessions (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f77_usage (
  tenant_id TEXT PRIMARY KEY,
  total_mcp_calls INTEGER NOT NULL DEFAULT 0,
  total_firewall_blocks INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
