-- R25-F67: Zero-Copy Email-Attachment-to-S3 Streamer
CREATE TABLE IF NOT EXISTS prod_r25_f67_s3_streams (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  peak_ram_mb INTEGER NOT NULL DEFAULT 1,
  s3_bucket TEXT NOT NULL,
  s3_object_key TEXT NOT NULL,
  kms_key_id TEXT NOT NULL DEFAULT 'kms-default-sse',
  sse_encrypted INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'streamed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f67_tenant_status
  ON prod_r25_f67_s3_streams (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f67_usage (
  tenant_id TEXT PRIMARY KEY,
  total_attachments_streamed INTEGER NOT NULL DEFAULT 0,
  total_bytes_streamed INTEGER NOT NULL DEFAULT 0,
  total_spooled_fallbacks INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
