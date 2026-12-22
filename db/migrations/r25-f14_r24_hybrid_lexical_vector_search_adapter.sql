-- R25-F14: R24 Hybrid Lexical-Vector Search Adapter (10minuteremail_search_sync_checkpoints_f14)
CREATE TABLE IF NOT EXISTS f14_search_sync_checkpoints (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    index_name TEXT NOT NULL,
    document_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body_text TEXT NOT NULL,
    vector_json TEXT NOT NULL,
    sync_state TEXT NOT NULL DEFAULT 'indexed',
    checkpoint_seq INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    index_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f14_search_tenant_index
    ON f14_search_sync_checkpoints (tenant_id, deleted_at, index_name, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_f14_search_tenant_seq
    ON f14_search_sync_checkpoints (tenant_id, checkpoint_seq DESC);
CREATE INDEX IF NOT EXISTS idx_f14_search_document_latest
    ON f14_search_sync_checkpoints (tenant_id, index_name, document_id, checkpoint_seq DESC, created_at DESC, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f14_search_tenant_idempotency
    ON f14_search_sync_checkpoints (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f14_search_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    checkpoint_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f14_ledger_tenant
    ON f14_search_usage_ledger (tenant_id, created_at DESC);
