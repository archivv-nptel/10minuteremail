-- R25-F24: R01 Deterministic PDF & Branded Report Export (10minuteremail_document_export_jobs_f24)
CREATE TABLE IF NOT EXISTS f24_document_export_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    template_name TEXT NOT NULL,
    brand_title TEXT NOT NULL,
    pdf_profile TEXT NOT NULL DEFAULT 'PDF/A-1b',
    serialized_html TEXT NOT NULL,
    ast_manifest_json TEXT NOT NULL,
    output_sha256 TEXT NOT NULL,
    render_duration_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'rendered',
    audit_checksum TEXT NOT NULL,
    export_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f24_export_tenant_created
    ON f24_document_export_jobs (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f24_export_tenant_idempotency
    ON f24_document_export_jobs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f24_export_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    export_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f24_ledger_tenant
    ON f24_export_usage_ledger (tenant_id, created_at DESC);
