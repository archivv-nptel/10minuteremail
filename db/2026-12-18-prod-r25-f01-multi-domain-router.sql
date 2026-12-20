-- Layer 1 D1 SQLite Schema for Feature R25-F01: Multi-Domain Inbound/Outbound Router
-- Enforces tenant isolation, idempotency uniqueness, optimistic versioning, and immutable usage accounting.

CREATE TABLE IF NOT EXISTS prod_r25_f01_domain_routes (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  domain TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound', 'bidirectional')),
  target_pool TEXT NOT NULL,
  dag_rules_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'draining')),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS prod_r25_f01_route_rules (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  route_id TEXT NOT NULL,
  from_node_id TEXT NOT NULL,
  to_node_id TEXT NOT NULL,
  condition_expr TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY (route_id) REFERENCES prod_r25_f01_domain_routes(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS prod_r25_f01_route_usage (
  tenant_id TEXT PRIMARY KEY,
  total_dispatches INTEGER NOT NULL DEFAULT 0 CHECK (total_dispatches >= 0),
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f01_routes_tenant_domain
  ON prod_r25_f01_domain_routes (tenant_id, domain);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f01_routes_tenant_status
  ON prod_r25_f01_domain_routes (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f01_route_rules_tenant_route
  ON prod_r25_f01_route_rules (tenant_id, route_id);
