-- R25-F55: Edge Phishing, BEC & Homoglyph Quarantine
CREATE TABLE IF NOT EXISTS prod_r25_f55_bec_quarantine (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  sender_domain TEXT NOT NULL,
  protected_brand_domain TEXT NOT NULL,
  homoglyph_detected INTEGER NOT NULL DEFAULT 0,
  levenshtein_distance INTEGER NOT NULL DEFAULT 99,
  bec_intent_score_bps INTEGER NOT NULL DEFAULT 0,
  dmarc_aligned INTEGER NOT NULL DEFAULT 1,
  quarantine_action TEXT NOT NULL DEFAULT 'allow',
  status TEXT NOT NULL DEFAULT 'clean',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f55_tenant_status
  ON prod_r25_f55_bec_quarantine (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f55_usage (
  tenant_id TEXT PRIMARY KEY,
  total_scans INTEGER NOT NULL DEFAULT 0,
  total_quarantined INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
