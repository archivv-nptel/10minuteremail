-- R25-F31: Air-Gapped Sovereign Docker/Helm Bundle
-- ============================================================================
CREATE TABLE IF NOT EXISTS f31_deployment_release_meta (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  release_name TEXT NOT NULL,
  chart_version TEXT NOT NULL,
  airgap_registry TEXT NOT NULL,
  replicas INTEGER NOT NULL DEFAULT 3,
  gitops_manifest_json TEXT NOT NULL,
  gitops_digest_sha256 TEXT NOT NULL,
  boot_estimate_seconds INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'reconciled',
  audit_checksum TEXT NOT NULL,
  release_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f31_deploy_tenant_created ON f31_deployment_release_meta(tenant_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f31_deploy_tenant_idem ON f31_deployment_release_meta(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f31_deploy_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f31_ledger_tenant ON f31_deploy_usage_ledger(tenant_id, created_at DESC);

-- ============================================================================
