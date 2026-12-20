-- Feature R25-F02: Rust WASM MIME & S/MIME Parser v2 (Production 4-Layer Persistence)
-- Part of #1 (R25-F02)

CREATE TABLE IF NOT EXISTS prod_r25_f02_mime_jobs (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  subject TEXT NOT NULL,
  sender TEXT NOT NULL,
  part_count INTEGER NOT NULL DEFAULT 0,
  attachment_count INTEGER NOT NULL DEFAULT 0,
  smime_signed INTEGER NOT NULL DEFAULT 0,
  smime_verified INTEGER NOT NULL DEFAULT 0,
  content_sha256 TEXT NOT NULL,
  parsed_summary_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'completed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f02_mime_jobs_tenant_status
  ON prod_r25_f02_mime_jobs (tenant_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f02_mime_jobs_tenant_sha
  ON prod_r25_f02_mime_jobs (tenant_id, content_sha256);

CREATE TABLE IF NOT EXISTS prod_r25_f02_mime_parts (
  job_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  part_index INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  filename TEXT,
  byte_size INTEGER NOT NULL,
  sha256_hex TEXT NOT NULL,
  PRIMARY KEY (tenant_id, job_id, part_index)
);

CREATE TABLE IF NOT EXISTS prod_r25_f02_usage (
  tenant_id TEXT PRIMARY KEY,
  total_parsed_messages INTEGER NOT NULL DEFAULT 0,
  total_bytes_processed INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
