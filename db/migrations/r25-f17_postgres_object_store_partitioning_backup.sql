-- R25-F17: Postgres/Object-Store Partitioning & Backup (10minuteremail_storage_partition_catalog_f17)
CREATE TABLE IF NOT EXISTS f17_storage_partition_catalog (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    partition_key TEXT NOT NULL,
    shard_bucket INTEGER NOT NULL,
    time_window_start TEXT NOT NULL,
    time_window_end TEXT NOT NULL,
    storage_tier TEXT NOT NULL DEFAULT 'hot',
    retention_days INTEGER NOT NULL DEFAULT 30,
    backup_manifest_json TEXT NOT NULL,
    backup_checksum_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    partition_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f17_partitions_tenant_created
    ON f17_storage_partition_catalog (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f17_partitions_tenant_idempotency
    ON f17_storage_partition_catalog (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f17_storage_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    partition_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f17_ledger_tenant
    ON f17_storage_usage_ledger (tenant_id, created_at DESC);
