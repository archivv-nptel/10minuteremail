-- R25-F22: R11 CRDT Multiplayer Co-Editing & Presence (10minuteremail_collab_crdt_snapshots_f22)
CREATE TABLE IF NOT EXISTS f22_collab_crdt_snapshots (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    document_key TEXT NOT NULL,
    state_vector_json TEXT NOT NULL,
    snapshot_payload_json TEXT NOT NULL,
    presence_roster_json TEXT NOT NULL,
    active_editor_count INTEGER NOT NULL DEFAULT 0,
    propagation_p95_ms REAL NOT NULL DEFAULT 12.0,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    snapshot_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f22_crdt_tenant_created
    ON f22_collab_crdt_snapshots (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f22_crdt_tenant_idempotency
    ON f22_collab_crdt_snapshots (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f22_crdt_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    snapshot_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f22_ledger_tenant
    ON f22_crdt_usage_ledger (tenant_id, created_at DESC);
