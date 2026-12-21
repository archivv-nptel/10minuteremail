-- R25-F15: Automated Contract, Load & Regression CI Suite (10minuteremail_ci_quality_snapshots_f15)
CREATE TABLE IF NOT EXISTS f15_ci_quality_snapshots (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    suite_name TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    contract_drift_count INTEGER NOT NULL DEFAULT 0,
    idor_fuzz_failures INTEGER NOT NULL DEFAULT 0,
    p95_latency_ms REAL NOT NULL,
    latency_budget_ms REAL NOT NULL,
    findings_json TEXT NOT NULL,
    gate_verdict TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    audit_checksum TEXT NOT NULL,
    snapshot_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f15_ci_tenant_created
    ON f15_ci_quality_snapshots (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f15_ci_tenant_idempotency
    ON f15_ci_quality_snapshots (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f15_ci_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f15_ledger_tenant
    ON f15_ci_usage_ledger (tenant_id, created_at DESC);
