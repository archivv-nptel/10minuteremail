-- R25-F23: R37 Embedded Analytics & Executive Dashboards (10minuteremail_report_schedules_f23)
CREATE TABLE IF NOT EXISTS f23_report_schedules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    dashboard_slug TEXT NOT NULL,
    schedule_cron TEXT NOT NULL,
    embed_ttl_seconds INTEGER NOT NULL DEFAULT 300,
    allowed_filters_json TEXT NOT NULL,
    last_embed_token_jti TEXT NOT NULL,
    last_embed_token_sha256 TEXT NOT NULL,
    render_p95_ms REAL NOT NULL DEFAULT 110.0,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    schedule_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f23_bi_tenant_created
    ON f23_report_schedules (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f23_bi_tenant_idempotency
    ON f23_report_schedules (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f23_bi_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    schedule_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f23_ledger_tenant
    ON f23_bi_usage_ledger (tenant_id, created_at DESC);
