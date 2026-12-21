-- R25-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode (10minuteremail_security_audit_ledger_f18)
CREATE TABLE IF NOT EXISTS f18_security_audit_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    vault_label TEXT NOT NULL,
    sensitivity_tier TEXT NOT NULL DEFAULT 'restricted',
    ciphertext_b64 TEXT NOT NULL,
    iv_b64 TEXT NOT NULL,
    aad_sha256 TEXT NOT NULL,
    custodian_acl_json TEXT NOT NULL,
    vault_state TEXT NOT NULL DEFAULT 'sealed',
    audit_checksum TEXT NOT NULL,
    entry_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f18_vault_tenant_created
    ON f18_security_audit_ledger (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f18_vault_tenant_idempotency
    ON f18_security_audit_ledger (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f18_vault_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    vault_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f18_ledger_tenant
    ON f18_vault_usage_ledger (tenant_id, created_at DESC);
