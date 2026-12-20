-- R25-F35: Self-Optimizing Autonomous Domain Agent v2
-- ============================================================================
CREATE TABLE IF NOT EXISTS f35_autonomous_agent_runs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  objective TEXT NOT NULL,
  max_steps INTEGER NOT NULL DEFAULT 6,
  allowed_tools_json TEXT NOT NULL,
  state_graph_json TEXT NOT NULL,
  spinup_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'planned',
  audit_checksum TEXT NOT NULL,
  run_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f35_agent_tenant_created ON f35_autonomous_agent_runs(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f35_agent_tenant_idem ON f35_autonomous_agent_runs(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f35_agent_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f35_ledger_tenant ON f35_agent_usage_ledger(tenant_id, created_at DESC);
