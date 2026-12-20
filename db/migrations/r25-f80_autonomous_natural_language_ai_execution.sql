-- R25-F80: Autonomous Natural-Language AI Execution
CREATE TABLE IF NOT EXISTS prod_r25_f80_nl_executions (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  prompt_summary TEXT NOT NULL,
  planned_tools_json TEXT NOT NULL,
  hitl_required INTEGER NOT NULL DEFAULT 0,
  hitl_approved INTEGER NOT NULL DEFAULT 0,
  max_llm_usd_per_msg REAL NOT NULL DEFAULT 0.01,
  strict_ttl_purge INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'executed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f80_tenant_status
  ON prod_r25_f80_nl_executions (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f80_usage (
  tenant_id TEXT PRIMARY KEY,
  total_executions INTEGER NOT NULL DEFAULT 0,
  total_hitl_gates INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
