-- Feature R25-F03: R38 Structured OTP/Invoice Extraction
-- Layer 1: Normalized D1 SQLite schema with tenant isolation, idempotency,
-- optimistic locking, Lamport clock ordering, and immutable usage accounting.

CREATE TABLE IF NOT EXISTS prod_r25_f03_extractions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  mailbox_id TEXT NOT NULL,
  otp_code TEXT,
  invoice_number TEXT,
  invoice_total_cents INTEGER,
  currency TEXT,
  lamport_clock INTEGER NOT NULL DEFAULT 1,
  confidence REAL NOT NULL DEFAULT 0.0,
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS prod_r25_f03_usage (
  tenant_id TEXT PRIMARY KEY,
  total_extractions INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f03_extractions_tenant_mailbox
  ON prod_r25_f03_extractions (tenant_id, mailbox_id);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f03_extractions_tenant_lamport
  ON prod_r25_f03_extractions (tenant_id, lamport_clock DESC);
