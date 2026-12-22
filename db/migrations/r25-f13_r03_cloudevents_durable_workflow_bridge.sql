-- R25-F13: R03 CloudEvents & Durable Workflow Bridge (10minuteremail_cloudevents_outbox_f13)
CREATE TABLE IF NOT EXISTS f13_cloudevents_outbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    event_type TEXT NOT NULL,
    event_source TEXT NOT NULL,
    subject TEXT NOT NULL,
    target_webhook_url TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    delivery_state TEXT NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    webhook_signature_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f13_outbox_tenant_state
    ON f13_cloudevents_outbox (tenant_id, deleted_at, delivery_state, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_f13_outbox_status_sample
    ON f13_cloudevents_outbox (tenant_id, updated_at DESC, id DESC)
    WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_f13_outbox_tenant_idempotency
    ON f13_cloudevents_outbox (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f13_cloudevents_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f13_ledger_tenant
    ON f13_cloudevents_usage_ledger (tenant_id, created_at DESC);
