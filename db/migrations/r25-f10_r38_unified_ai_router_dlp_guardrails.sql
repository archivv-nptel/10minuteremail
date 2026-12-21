-- R25-F10: R38 Unified AI Router & DLP Guardrails (10minuteremail_ai_routing_traces_f10)
CREATE TABLE IF NOT EXISTS f10_ai_routing_traces (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    task_type TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    fallback_used INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd REAL NOT NULL,
    estimated_latency_ms INTEGER NOT NULL,
    quality_score REAL NOT NULL,
    dlp_findings_json TEXT NOT NULL,
    redacted_prompt TEXT NOT NULL,
    redaction_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    audit_checksum TEXT NOT NULL,
    trace_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f10_ai_router_tenant_created
    ON f10_ai_routing_traces (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f10_ai_router_tenant_idempotency
    ON f10_ai_routing_traces (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f10_ai_dlp_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    action TEXT NOT NULL,
    dlp_redactions INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f10_ledger_tenant
    ON f10_ai_dlp_usage_ledger (tenant_id, created_at DESC);
