-- R25-F46: HTML, Dark-Mode & WCAG Email QA Linter
CREATE TABLE IF NOT EXISTS prod_r25_f46_lint_reports (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  template_name TEXT NOT NULL,
  target_clients_json TEXT NOT NULL,
  outlook_bug_count INTEGER NOT NULL DEFAULT 0,
  dark_mode_issues INTEGER NOT NULL DEFAULT 0,
  wcag_violations INTEGER NOT NULL DEFAULT 0,
  score_pct INTEGER NOT NULL DEFAULT 100,
  issues_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'passed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f46_tenant_status
  ON prod_r25_f46_lint_reports (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f46_usage (
  tenant_id TEXT PRIMARY KEY,
  total_lint_runs INTEGER NOT NULL DEFAULT 0,
  total_issues_found INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
