-- R25-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log (10minuteremail_enterprise_scim_sync_f27)
CREATE TABLE IF NOT EXISTS f27_enterprise_scim_sync (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    idp_protocol TEXT NOT NULL DEFAULT 'oidc',
    idp_issuer TEXT NOT NULL,
    scim_external_id TEXT NOT NULL,
    scim_groups_json TEXT NOT NULL,
    mapped_rebac_tuples_json TEXT NOT NULL,
    previous_checksum TEXT NOT NULL,
    propagation_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'synced',
    audit_checksum TEXT NOT NULL,
    sync_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f27_sso_tenant_created
    ON f27_enterprise_scim_sync (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f27_sso_tenant_idempotency
    ON f27_enterprise_scim_sync (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f27_sso_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sync_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f27_ledger_tenant
    ON f27_sso_usage_ledger (tenant_id, created_at DESC);
