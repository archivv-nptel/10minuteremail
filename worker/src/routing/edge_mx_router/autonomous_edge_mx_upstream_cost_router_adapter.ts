import {
  type CreateMxRouteInput,
  type MxRouteRecord,
  type MxRouteStatus,
  type MxRouteUsageSummary,
  type UpdateMxRouteInput,
  type UpstreamProvider,
} from './autonomous_edge_mx_upstream_cost_router_schema.ts';

export class MxRouteNotFoundError extends Error {
  constructor(id: string) {
    super(`MX route record not found: ${id}`);
    this.name = 'MxRouteNotFoundError';
  }
}

export class MxRouteConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MxRouteConflictError';
  }
}

interface MxRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  region: string;
  selected_provider: string;
  fallback_provider: string;
  dkim_key_id: string;
  health_score: number;
  est_cost_per_1k_usd: number;
  failover_ms: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const COST_MAP: Record<UpstreamProvider, number> = {
  direct_edge: 0.05,
  aws_ses: 0.10,
  postmark: 0.45,
};

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: MxRow): MxRouteRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    region: row.region,
    selectedProvider: row.selected_provider as UpstreamProvider,
    fallbackProvider: row.fallback_provider as UpstreamProvider,
    dkimKeyId: row.dkim_key_id,
    healthScore: Number(row.health_score),
    estCostPer1kUsd: Number(row.est_cost_per_1k_usd),
    failoverMs: Number(row.failover_ms),
    status: row.status as MxRouteStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class EdgeMxCostRouterRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateMxRouteInput): Promise<{ record: MxRouteRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f78_mx_routes WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<MxRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const health = input.primaryHealthScore ?? 100;
    const failedOver = health < 70;
    const selectedProvider: UpstreamProvider = failedOver
      ? 'aws_ses'
      : input.preferLowestCost !== false
        ? 'direct_edge'
        : 'postmark';
    const fallbackProvider: UpstreamProvider = selectedProvider === 'aws_ses' ? 'postmark' : 'aws_ses';
    const status: MxRouteStatus = failedOver ? 'failed_over' : 'active';
    const failoverMs = failedOver ? 420 : 0;
    const now = new Date().toISOString();
    const id = `mxr_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${selectedProvider}|${status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f78_mx_routes (
          id, tenant_id, idempotency_key, region, selected_provider, fallback_provider,
          dkim_key_id, health_score, est_cost_per_1k_usd, failover_ms, status,
          version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.region, selectedProvider, fallbackProvider, input.dkimKeyId, health, COST_MAP[selectedProvider], failoverMs, status, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f78_usage (tenant_id, total_routes_evaluated, total_failovers, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_routes_evaluated = total_routes_evaluated + 1,
           total_failovers = total_failovers + excluded.total_failovers,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, failedOver ? 1 : 0, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new MxRouteNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<MxRouteRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f78_mx_routes WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<MxRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<MxRouteRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f78_mx_routes WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<MxRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateMxRouteInput): Promise<MxRouteRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new MxRouteNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new MxRouteConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextProvider = input.selectedProvider ?? current.selectedProvider;
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${nextProvider}|${input.status}|${nextVersion}`);
    const res = await this.db
      .prepare('UPDATE prod_r25_f78_mx_routes SET status = ?, selected_provider = ?, est_cost_per_1k_usd = ?, version = ?, audit_checksum = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ?')
      .bind(input.status, nextProvider, COST_MAP[nextProvider], nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new MxRouteConflictError('Concurrent modification detected');
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new MxRouteNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f78_mx_routes WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<MxRouteUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f78_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_routes_evaluated: number; total_failovers: number; updated_at: string }>();
    if (!row) return { tenantId, totalRoutesEvaluated: 0, totalFailovers: 0, updatedAt: new Date(0).toISOString() };
    return { tenantId: row.tenant_id, totalRoutesEvaluated: Number(row.total_routes_evaluated), totalFailovers: Number(row.total_failovers), updatedAt: row.updated_at };
  }
}
