-- R25-F50: Zero-Knowledge PGP & R08 OpenMLS Relay
CREATE TABLE IF NOT EXISTS prod_r25_f50_pgp_mls_relays (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  mailbox_address TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'openmls',
  public_key_armored TEXT,
  public_key_fingerprint TEXT,
  strict_bounce_on_missing_key INTEGER NOT NULL DEFAULT 1,
  mls_group_epoch INTEGER NOT NULL DEFAULT 1,
  last_encrypted_iv_b64 TEXT,
  last_encrypted_ciphertext_b64 TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f50_tenant_mailbox
  ON prod_r25_f50_pgp_mls_relays (tenant_id, mailbox_address, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f50_usage (
  tenant_id TEXT PRIMARY KEY,
  total_relays_configured INTEGER NOT NULL DEFAULT 0,
  total_messages_encrypted INTEGER NOT NULL DEFAULT 0,
  total_strict_bounces INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
