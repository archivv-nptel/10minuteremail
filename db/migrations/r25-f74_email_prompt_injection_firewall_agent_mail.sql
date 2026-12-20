-- R25-F74: Email Prompt-Injection Firewall (Agent Mail)
CREATE TABLE IF NOT EXISTS prod_r25_f74_prompt_inspections (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  message_id TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  blocked_patterns_json TEXT NOT NULL DEFAULT '[]',
  exfil_links_blocked INTEGER NOT NULL DEFAULT 0,
  code_snippets_fenced INTEGER NOT NULL DEFAULT 0,
  sanitized_preview TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'allowed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f74_tenant_status
  ON prod_r25_f74_prompt_inspections (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f74_usage (
  tenant_id TEXT PRIMARY KEY,
  total_inspections INTEGER NOT NULL DEFAULT 0,
  total_injections_blocked INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
