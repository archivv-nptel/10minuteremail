-- R25-F21: Edge Caching, Streaming & Latency Optimization (10minuteremail_perf_benchmark_runs_f21)
CREATE TABLE IF NOT EXISTS f21_perf_benchmark_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    route_pattern TEXT NOT NULL,
    cache_strategy TEXT NOT NULL DEFAULT 'adaptive_lru',
    ttl_seconds INTEGER NOT NULL DEFAULT 60,
    singleflight_enabled INTEGER NOT NULL DEFAULT 1,
    baseline_p95_ms REAL NOT NULL,
    optimized_p95_ms REAL NOT NULL,
    reduction_pct REAL NOT NULL,
    meets_sla_40pct INTEGER NOT NULL DEFAULT 0,
    coalesce_key_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    benchmark_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f21_perf_tenant_created
    ON f21_perf_benchmark_runs (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f21_perf_tenant_idempotency
    ON f21_perf_benchmark_runs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f21_perf_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    benchmark_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f21_ledger_tenant
    ON f21_perf_usage_ledger (tenant_id, created_at DESC);
