import {
  type ComboTier,
  type CreateModelAuditInput,
  type ModelAuditRecord,
  type ModelAuditStatus,
  type ModelAuditUsageSummary,
  type UpdateModelAuditInput,
} from './open_weight_ai_model_research_schema.ts';

export class ModelAuditNotFoundError extends Error {
  constructor(id: string) {
    super(`Model audit record not found: ${id}`);
    this.name = 'ModelAuditNotFoundError';
  }
}

export class ModelAuditConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ModelAuditConflictError';
  }
}

interface ModelRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  model_id: string;
  weight_license: string;
  combo_tier: string;
  cost_per_1m_emails_usd: number;
  license_approved: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const ALLOWED_LICENSES = new Set(['apache-2.0', 'mit']);
const QUARANTINED_MODEL_PATTERNS = [/llama[-_\s]*prompt[-_\s]*guard/i, /qwen3\.8[-_\s]*flash[-_\s]*next/i];
const COMBO_COSTS: Record<ComboTier, number> = {
  budget_edge: 0.15,
  balanced_l4: 0.28,
  enterprise_a40: 0.45,
};

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: ModelRow): ModelAuditRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    modelId: row.model_id,
    weightLicense: row.weight_license,
    comboTier: row.combo_tier as ComboTier,
    costPer1mEmailsUsd: Number(row.cost_per_1m_emails_usd),
    licenseApproved: Boolean(row.license_approved),
    status: row.status as ModelAuditStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class OpenWeightModelRegistryRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateModelAuditInput): Promise<{ record: ModelAuditRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f79_model_registry WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<ModelRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const isQuarantinedName = QUARANTINED_MODEL_PATTERNS.some((re) => re.test(input.modelId));
    const isPermissiveLicense = ALLOWED_LICENSES.has(input.weightLicense.trim().toLowerCase());
    const approved = !isQuarantinedName && isPermissiveLicense;
    const status: ModelAuditStatus = approved ? 'approved' : 'quarantined';
    const comboTier = input.comboTier ?? 'budget_edge';
    const now = new Date().toISOString();
    const id = `mdl_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.modelId}|${status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f79_model_registry (
          id, tenant_id, idempotency_key, model_id, weight_license, combo_tier,
          cost_per_1m_emails_usd, license_approved, status, version,
          audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.modelId, input.weightLicense, comboTier, COMBO_COSTS[comboTier], approved ? 1 : 0, status, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f79_usage (tenant_id, total_models_audited, total_quarantined, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_models_audited = total_models_audited + 1,
           total_quarantined = total_quarantined + excluded.total_quarantined,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, approved ? 0 : 1, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new ModelAuditNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<ModelAuditRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f79_model_registry WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<ModelRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<ModelAuditRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f79_model_registry WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<ModelRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateModelAuditInput): Promise<ModelAuditRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new ModelAuditNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new ModelAuditConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.status}|${nextVersion}`);
    const res = await this.db
      .prepare('UPDATE prod_r25_f79_model_registry SET status = ?, version = ?, audit_checksum = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ?')
      .bind(input.status, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new ModelAuditConflictError('Concurrent modification detected');
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new ModelAuditNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f79_model_registry WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<ModelAuditUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f79_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_models_audited: number; total_quarantined: number; updated_at: string }>();
    if (!row) return { tenantId, totalModelsAudited: 0, totalQuarantined: 0, updatedAt: new Date(0).toISOString() };
    return { tenantId: row.tenant_id, totalModelsAudited: Number(row.total_models_audited), totalQuarantined: Number(row.total_quarantined), updatedAt: row.updated_at };
  }
}
