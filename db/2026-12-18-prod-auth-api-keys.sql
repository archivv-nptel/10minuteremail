-- Production API Keys table for SHA-256 lookup-hash authentication
-- Supports fail-closed Layer 3 server-side auth in worker/src/auth/worker_prod_auth.ts
CREATE TABLE IF NOT EXISTS prod_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    lookup_hash_sha256 TEXT NOT NULL UNIQUE,
    actor_id TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    revoked_at TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_prod_api_keys_tenant_active
    ON prod_api_keys (tenant_id, revoked_at);
