-- R25-F11: R07 Telemetry, Error & Usage Metering Hook (10minuteremail_telemetry_slo_windows_f11)
CREATE TABLE IF NOT EXISTS f11_telemetry_slo_windows (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    service_name TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_name TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    error_count INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    sampled INTEGER NOT NULL DEFAULT 1,
    sampling_reason TEXT NOT NULL,
    slo_burn_rate REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    trace_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f11_telemetry_tenant_created
    ON f11_telemetry_slo_windows (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f11_telemetry_tenant_idempotency
    ON f11_telemetry_slo_windows (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f11_telemetry_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    window_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f11_ledger_tenant
    ON f11_telemetry_usage_ledger (tenant_id, created_at DESC);
