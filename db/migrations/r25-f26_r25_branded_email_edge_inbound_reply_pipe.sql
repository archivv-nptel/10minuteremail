-- R25-F26: R25 Branded Email Edge & Inbound Reply Pipe (10minuteremail_comms_delivery_log_f26)
CREATE TABLE IF NOT EXISTS f26_comms_delivery_log (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    branded_domain TEXT NOT NULL,
    from_address TEXT NOT NULL,
    to_address TEXT NOT NULL,
    subject TEXT NOT NULL,
    dkim_selector TEXT NOT NULL DEFAULT 's1',
    mta_sts_mode TEXT NOT NULL DEFAULT 'enforce',
    reply_pipe_token TEXT NOT NULL,
    enqueue_latency_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'queued',
    audit_checksum TEXT NOT NULL,
    delivery_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f26_comms_tenant_created
    ON f26_comms_delivery_log (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f26_comms_tenant_idempotency
    ON f26_comms_delivery_log (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f26_comms_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    delivery_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f26_ledger_tenant
    ON f26_comms_usage_ledger (tenant_id, created_at DESC);
