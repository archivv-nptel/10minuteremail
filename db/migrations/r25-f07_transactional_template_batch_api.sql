-- R25-F07: Transactional Template & Batch API (10minuteremail_core_f07_state_f07)
CREATE TABLE IF NOT EXISTS f07_transactional_batches (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    template_name TEXT NOT NULL,
    subject_template TEXT NOT NULL,
    html_template TEXT NOT NULL,
    recipients_json TEXT NOT NULL,
    rendered_count INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    backoff_schedule_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    webhook_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f07_batches_tenant_created
    ON f07_transactional_batches (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f07_batches_tenant_idempotency
    ON f07_transactional_batches (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f07_transactional_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    action TEXT NOT NULL,
    recipient_count INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f07_ledger_tenant
    ON f07_transactional_usage_ledger (tenant_id, created_at DESC);
