-- R25-F08: JMAP/IMAP Edge Bridge Protocol (10minuteremail_core_f08_state_f08)
CREATE TABLE IF NOT EXISTS f08_jmap_imap_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    protocol TEXT NOT NULL,
    account_id TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    imap_uid_validity INTEGER NOT NULL,
    highest_modseq INTEGER NOT NULL,
    cpu_quota_ms INTEGER NOT NULL,
    ram_quota_mb INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    session_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f08_jmap_tenant_created
    ON f08_jmap_imap_sessions (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f08_jmap_tenant_idempotency
    ON f08_jmap_imap_sessions (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f08_jmap_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f08_ledger_tenant
    ON f08_jmap_usage_ledger (tenant_id, created_at DESC);
