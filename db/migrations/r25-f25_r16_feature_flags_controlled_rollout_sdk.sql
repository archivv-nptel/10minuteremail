-- R25-F25: R16 Feature Flags & Controlled Rollout SDK (10minuteremail_experiment_assignments_f25)
CREATE TABLE IF NOT EXISTS f25_experiment_assignments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    flag_key TEXT NOT NULL,
    rollout_percentage INTEGER NOT NULL DEFAULT 0,
    salt TEXT NOT NULL,
    variants_json TEXT NOT NULL,
    targeting_rules_json TEXT NOT NULL,
    default_variant TEXT NOT NULL DEFAULT 'control',
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    flag_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f25_flags_tenant_created
    ON f25_experiment_assignments (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f25_flags_tenant_idempotency
    ON f25_experiment_assignments (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f25_flags_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    flag_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f25_ledger_tenant
    ON f25_flags_usage_ledger (tenant_id, created_at DESC);
