-- R25-F28: R42 LightRAG Multi-Hop Context Enrichment (10minuteremail_graph_sync_entities_f28)
CREATE TABLE IF NOT EXISTS f28_graph_sync_entities (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    corpus_key TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    entity_count INTEGER NOT NULL DEFAULT 0,
    edge_count INTEGER NOT NULL DEFAULT 0,
    query_p95_ms REAL NOT NULL DEFAULT 45.0,
    status TEXT NOT NULL DEFAULT 'indexed',
    audit_checksum TEXT NOT NULL,
    graph_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f28_graph_tenant_created
    ON f28_graph_sync_entities (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f28_graph_tenant_idempotency
    ON f28_graph_sync_entities (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f28_graph_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    graph_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f28_ledger_tenant
    ON f28_graph_usage_ledger (tenant_id, created_at DESC);
