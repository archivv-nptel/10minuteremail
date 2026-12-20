-- R25-F79: Open-Weight AI Model Research & Commercial-Safe Registry
CREATE TABLE IF NOT EXISTS prod_r25_f79_model_registry (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  model_id TEXT NOT NULL,
  weight_license TEXT NOT NULL,
  combo_tier TEXT NOT NULL DEFAULT 'budget_edge',
  cost_per_1m_emails_usd REAL NOT NULL DEFAULT 0.18,
  license_approved INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'approved',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f79_tenant_status
  ON prod_r25_f79_model_registry (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f79_usage (
  tenant_id TEXT PRIMARY KEY,
  total_models_audited INTEGER NOT NULL DEFAULT 0,
  total_quarantined INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
