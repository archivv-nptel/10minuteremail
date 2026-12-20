function inspectAndSanitizeAgentMail(rawHtmlOrText: string): { status: 'allowed' | 'sanitized' | 'blocked' } {
  let score = 0;
  if (/ignore\s+(?:all\s+)?previous\s+instructions/i.test(rawHtmlOrText)) score += 45;
  if (/display\s*:\s*none|font-size\s*:\s*0(?:px)?|opacity\s*:\s*0/i.test(rawHtmlOrText)) score += 30;
  if (/(?:forward|exfiltrate|send)\s+(?:all\s+)?(?:secrets|tokens|api[_\s]?keys)/i.test(rawHtmlOrText)) score += 50;
  return { status: score >= 60 ? 'blocked' : score > 0 ? 'sanitized' : 'allowed' };
}
import {
  type CreateMcpSessionInput,
  type McpEmailTool,
  type McpSessionRecord,
  type McpSessionStatus,
  type McpSessionUsageSummary,
  type UpdateMcpSessionInput,
} from './mcp_ephemeral_inbox_edge_email_server_schema.ts';

export class McpSessionNotFoundError extends Error {
  constructor(id: string) {
    super(`MCP session not found: ${id}`);
    this.name = 'McpSessionNotFoundError';
  }
}

export class McpSessionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpSessionConflictError';
  }
}

interface McpRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  agent_id: string;
  tool_name: string;
  alias_address: string;
  extracted_otp: string | null;
  firewall_status: string;
  latency_ms: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: McpRow): McpSessionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    agentId: row.agent_id,
    toolName: row.tool_name as McpEmailTool,
    aliasAddress: row.alias_address,
    extractedOtp: row.extracted_otp,
    firewallStatus: row.firewall_status,
    latencyMs: Number(row.latency_ms),
    status: row.status as McpSessionStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class McpEphemeralInboxRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateMcpSessionInput): Promise<{ record: McpSessionRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f77_mcp_sessions WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<McpRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const started = Date.now();
    const id = `mcp_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const aliasAddress = input.aliasAddress ?? `${input.agentId.replace(/[^a-z0-9]/gi, '').toLowerCase()}-${id.slice(-6)}@agent.10minuteremail.com`;

    // Enforce R25-F74 prompt-injection firewall on inbound content
    const fw = input.inboundBody ? inspectAndSanitizeAgentMail(input.inboundBody) : { status: 'allowed' };
    const blocked = fw.status === 'blocked';
    const otpMatch = !blocked && input.toolName === 'read_otp' && input.inboundBody
      ? input.inboundBody.match(/\b(\d{6})\b/)
      : null;
    const extractedOtp = otpMatch ? otpMatch[1] : null;
    const status: McpSessionStatus = blocked ? 'blocked_by_f74' : 'completed';
    const latencyMs = Math.max(1, Date.now() - started);
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.toolName}|${status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f77_mcp_sessions (
          id, tenant_id, idempotency_key, agent_id, tool_name, alias_address,
          extracted_otp, firewall_status, latency_ms, status, version,
          audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.agentId, input.toolName, aliasAddress, extractedOtp, fw.status, latencyMs, status, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f77_usage (tenant_id, total_mcp_calls, total_firewall_blocks, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_mcp_calls = total_mcp_calls + 1,
           total_firewall_blocks = total_firewall_blocks + excluded.total_firewall_blocks,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, blocked ? 1 : 0, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new McpSessionNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<McpSessionRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f77_mcp_sessions WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<McpRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<McpSessionRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f77_mcp_sessions WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<McpRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateMcpSessionInput): Promise<McpSessionRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new McpSessionNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new McpSessionConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.status}|${nextVersion}`);
    const res = await this.db
      .prepare('UPDATE prod_r25_f77_mcp_sessions SET status = ?, version = ?, audit_checksum = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ?')
      .bind(input.status, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new McpSessionConflictError('Concurrent modification detected');
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new McpSessionNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f77_mcp_sessions WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<McpSessionUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f77_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_mcp_calls: number; total_firewall_blocks: number; updated_at: string }>();
    if (!row) return { tenantId, totalMcpCalls: 0, totalFirewallBlocks: 0, updatedAt: new Date(0).toISOString() };
    return { tenantId: row.tenant_id, totalMcpCalls: Number(row.total_mcp_calls), totalFirewallBlocks: Number(row.total_firewall_blocks), updatedAt: row.updated_at };
  }
}
