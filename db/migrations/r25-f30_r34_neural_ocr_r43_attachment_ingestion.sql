-- R25-F30: R34 Neural OCR & R43 Attachment Ingestion (10minuteremail_ocr_extraction_jobs_f30)
CREATE TABLE IF NOT EXISTS f30_ocr_extraction_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 1,
    routed_engine TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    word_boxes_json TEXT NOT NULL,
    markdown_tables TEXT NOT NULL,
    per_page_ms REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    audit_checksum TEXT NOT NULL,
    ocr_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f30_ocr_tenant_created
    ON f30_ocr_extraction_jobs (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f30_ocr_tenant_idempotency
    ON f30_ocr_extraction_jobs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f30_ocr_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    job_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f30_ledger_tenant
    ON f30_ocr_usage_ledger (tenant_id, created_at DESC);
