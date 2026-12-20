-- R25-F06: Phishing & Abuse Edge Sandbox (10minuteremail_core_f06_state_f06)
CREATE TABLE IF NOT EXISTS f06_phishing_sandbox_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    sender_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    urls_json TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    quarantine_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f06_phishing_tenant_created
    ON f06_phishing_sandbox_runs (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f06_phishing_tenant_idempotency
    ON f06_phishing_sandbox_runs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f06_phishing_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f06_phishing_ledger_tenant
    ON f06_phishing_usage_ledger (tenant_id, created_at DESC);
