-- R25-F09: R22 Authzed ReBAC & Tenant Isolation (10minuteremail_reliability_incidents_f09)
CREATE TABLE IF NOT EXISTS f09_rebac_tuples (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    effect TEXT NOT NULL DEFAULT 'allow',
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    tuple_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f09_rebac_tenant_object
    ON f09_rebac_tuples (tenant_id, deleted_at, object_type, object_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f09_rebac_tenant_idempotency
    ON f09_rebac_tuples (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f09_reliability_incidents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    details_json TEXT NOT NULL,
    resolved_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f09_incidents_tenant
    ON f09_reliability_incidents (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS f09_rebac_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    tuple_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f09_ledger_tenant
    ON f09_rebac_usage_ledger (tenant_id, created_at DESC);
