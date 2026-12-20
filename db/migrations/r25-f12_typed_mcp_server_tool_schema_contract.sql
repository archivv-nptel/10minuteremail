-- R25-F12: Typed MCP Server & Tool-Schema Contract (10minuteremail_mcp_tool_invocations_f12)
CREATE TABLE IF NOT EXISTS f12_mcp_tool_invocations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    tool_name TEXT NOT NULL,
    capability_scope TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    approval_state TEXT NOT NULL,
    approver_id TEXT,
    result_json TEXT,
    audit_checksum TEXT NOT NULL,
    invocation_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f12_mcp_tenant_created
    ON f12_mcp_tool_invocations (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f12_mcp_tenant_idempotency
    ON f12_mcp_tool_invocations (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f12_mcp_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    invocation_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f12_ledger_tenant
    ON f12_mcp_usage_ledger (tenant_id, created_at DESC);
