-- R25-F20: Stripe/Usage Metering & Self-Serve Billing (10minuteremail_billing_entitlements_f20)
CREATE TABLE IF NOT EXISTS f20_billing_entitlements (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    plan_tier TEXT NOT NULL,
    billing_period TEXT NOT NULL,
    included_quota INTEGER NOT NULL,
    metered_units INTEGER NOT NULL DEFAULT 0,
    overage_units INTEGER NOT NULL DEFAULT 0,
    estimated_cost_cents INTEGER NOT NULL DEFAULT 0,
    stripe_customer_ref TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    audit_checksum TEXT NOT NULL,
    entitlement_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f20_billing_tenant_created
    ON f20_billing_entitlements (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f20_billing_tenant_idempotency
    ON f20_billing_entitlements (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f20_billing_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    entitlement_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f20_ledger_tenant
    ON f20_billing_usage_ledger (tenant_id, created_at DESC);
