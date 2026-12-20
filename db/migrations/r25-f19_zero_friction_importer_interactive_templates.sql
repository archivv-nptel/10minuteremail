-- R25-F19: Zero-Friction Importer & Interactive Templates (10minuteremail_onboarding_progress_f19)
CREATE TABLE IF NOT EXISTS f19_onboarding_progress (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    workspace_name TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'started',
    template_id TEXT NOT NULL,
    imported_count INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    imported_aliases_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'in_progress',
    audit_checksum TEXT NOT NULL,
    progress_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f19_onboarding_tenant_created
    ON f19_onboarding_progress (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f19_onboarding_tenant_idempotency
    ON f19_onboarding_progress (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f19_onboarding_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    progress_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f19_ledger_tenant
    ON f19_onboarding_usage_ledger (tenant_id, created_at DESC);
