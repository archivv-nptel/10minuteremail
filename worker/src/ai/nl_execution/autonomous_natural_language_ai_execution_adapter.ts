import {
  type CreateNlExecutionInput,
  type NlExecutionRecord,
  type NlExecutionStatus,
  type NlExecutionUsageSummary,
  type UpdateNlExecutionInput,
} from './autonomous_natural_language_ai_execution_schema.ts';

export class NlExecutionNotFoundError extends Error {
  constructor(id: string) {
    super(`NL execution record not found: ${id}`);
    this.name = 'NlExecutionNotFoundError';
  }
}

export class NlExecutionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NlExecutionConflictError';
  }
}

interface NlRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  prompt_summary: string;
  planned_tools_json: string;
  hitl_required: number;
  hitl_approved: number;
  max_llm_usd_per_msg: number;
  strict_ttl_purge: number;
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

function planSdkTools(prompt: string): { tools: string[]; hitlRequired: boolean } {
  const lower = prompt.toLowerCase();
  const tools: string[] = [];
  if (/mint|inbox|alias|create/.test(lower)) tools.push('mint_ephemeral_inbox');
  if (/mime|dkim|spf|parse|pdf|attachment/.test(lower)) tools.push('parse_wasm_mime');
  if (/otp|extract|json|schema|lead|invoice/.test(lower)) tools.push('extract_otp_or_schema');
  if (/webhook|forward|crm|route|push/.test(lower)) tools.push('route_alias_webhook');
  if (/purge|burn|revoke|ttl|expire/.test(lower)) tools.push('purge_and_revoke_alias');
  if (tools.length === 0) tools.push('mint_ephemeral_inbox', 'extract_otp_or_schema');
  const hitlRequired = /custom domain|whitelist|prod crm|crm lead/.test(lower);
  return { tools, hitlRequired };
}

function rowToRecord(row: NlRow): NlExecutionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    promptSummary: row.prompt_summary,
    plannedTools: JSON.parse(row.planned_tools_json) as string[],
    hitlRequired: Boolean(row.hitl_required),
    hitlApproved: Boolean(row.hitl_approved),
    maxLlmUsdPerMsg: Number(row.max_llm_usd_per_msg),
    strictTtlPurge: Boolean(row.strict_ttl_purge),
    status: row.status as NlExecutionStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class NlExecutionRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateNlExecutionInput): Promise<{ record: NlExecutionRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f80_nl_executions WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<NlRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const { tools, hitlRequired } = planSdkTools(input.promptSummary);
    const status: NlExecutionStatus = hitlRequired ? 'awaiting_hitl' : 'executed';
    const now = new Date().toISOString();
    const id = `nlx_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${tools.join(',')}|${status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f80_nl_executions (
          id, tenant_id, idempotency_key, prompt_summary, planned_tools_json,
          hitl_required, hitl_approved, max_llm_usd_per_msg, strict_ttl_purge,
          status, version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, 1, ?, 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.promptSummary, JSON.stringify(tools), hitlRequired ? 1 : 0, input.maxLlmUsdPerMsg ?? 0.01, status, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f80_usage (tenant_id, total_executions, total_hitl_gates, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_executions = total_executions + 1,
           total_hitl_gates = total_hitl_gates + excluded.total_hitl_gates,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, hitlRequired ? 1 : 0, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new NlExecutionNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<NlExecutionRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f80_nl_executions WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<NlRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<NlExecutionRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f80_nl_executions WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<NlRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateNlExecutionInput): Promise<NlExecutionRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new NlExecutionNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new NlExecutionConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextStatus: NlExecutionStatus = input.action === 'approve_hitl' ? 'executed' : 'revoked';
    const nextApproved = input.action === 'approve_hitl' ? 1 : (current.hitlApproved ? 1 : 0);
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${nextStatus}|${nextVersion}`);

    const res = await this.db
      .prepare('UPDATE prod_r25_f80_nl_executions SET status = ?, hitl_approved = ?, version = ?, audit_checksum = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ?')
      .bind(nextStatus, nextApproved, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new NlExecutionConflictError('Concurrent modification detected');
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new NlExecutionNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f80_nl_executions WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<NlExecutionUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f80_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_executions: number; total_hitl_gates: number; updated_at: string }>();
    if (!row) return { tenantId, totalExecutions: 0, totalHitlGates: 0, updatedAt: new Date(0).toISOString() };
    return { tenantId: row.tenant_id, totalExecutions: Number(row.total_executions), totalHitlGates: Number(row.total_hitl_gates), updatedAt: row.updated_at };
  }
}
