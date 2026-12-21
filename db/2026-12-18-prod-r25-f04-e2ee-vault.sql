-- Feature R25-F04: R08 Zero-Knowledge E2EE Mailbox Vault (Production 4-Layer Persistence)
-- Part of #1 (R25-F04)

CREATE TABLE IF NOT EXISTS prod_r25_f04_vault_entries (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  mailbox_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  aad_sha256 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'sealed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f04_vault_tenant_mailbox
  ON prod_r25_f04_vault_entries (tenant_id, mailbox_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f04_usage (
  tenant_id TEXT PRIMARY KEY,
  total_sealed_items INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
