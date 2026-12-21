-- R25-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs (10minuteremail_api_key_grants_f16)
CREATE TABLE IF NOT EXISTS f16_api_key_grants (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    grant_name TEXT NOT NULL,
    sdk_target TEXT NOT NULL,
    contract_version TEXT NOT NULL DEFAULT 'v1.0',
    scopes_json TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash_sha256 TEXT NOT NULL,
    generated_artifact_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    expires_at TEXT,
    audit_checksum TEXT NOT NULL,
    grant_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f16_grants_tenant_created
    ON f16_api_key_grants (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f16_grants_tenant_idempotency
    ON f16_api_key_grants (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f16_sdk_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    grant_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f16_ledger_tenant
    ON f16_sdk_usage_ledger (tenant_id, created_at DESC);
