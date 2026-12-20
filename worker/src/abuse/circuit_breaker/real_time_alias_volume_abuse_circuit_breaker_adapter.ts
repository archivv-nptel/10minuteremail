import {
  type AbuseBreakerRecord,
  type AbuseBreakerStatus,
  type AbuseBreakerUsageSummary,
  type BurstCreditTier,
  type CreateAbuseBreakerInput,
  type UpdateAbuseBreakerInput,
} from './real_time_alias_volume_abuse_circuit_breaker_schema.ts';

export class AbuseBreakerNotFoundError extends Error {
  constructor(id: string) {
    super(`Abuse breaker record not found: ${id}`);
    this.name = 'AbuseBreakerNotFoundError';
  }
}

export class AbuseBreakerConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AbuseBreakerConflictError';
  }
}

interface AbuseRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  api_key_fingerprint: string;
  messages_per_min: number;
  bounce_rate_bps: number;
  burst_credit_tier: string;
  auto_suspended: number;
  containment_ms: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const TIER_LIMITS: Record<BurstCreditTier, number> = {
  standard: 120,
  burst_credit: 600,
  enterprise: 2500,
};

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: AbuseRow): AbuseBreakerRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    apiKeyFingerprint: row.api_key_fingerprint,
    messagesPerMin: Number(row.messages_per_min),
    bounceRateBps: Number(row.bounce_rate_bps),
    burstCreditTier: row.burst_credit_tier as BurstCreditTier,
    autoSuspended: Boolean(row.auto_suspended),
    containmentMs: Number(row.containment_ms),
    status: row.status as AbuseBreakerStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AbuseCircuitBreakerRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateAbuseBreakerInput): Promise<{ record: AbuseBreakerRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f76_abuse_breakers WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<AbuseRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const tier = input.burstCreditTier ?? 'standard';
    const bounceBps = input.bounceRateBps ?? 0;
    const limit = TIER_LIMITS[tier];
    const autoSuspended = bounceBps >= 500 || input.messagesPerMin > limit * 2;
    const status: AbuseBreakerStatus = autoSuspended
      ? 'suspended'
      : input.messagesPerMin > limit
        ? 'throttled'
        : 'healthy';
    const now = new Date().toISOString();
    const id = `abk_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${status}|${autoSuspended}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f76_abuse_breakers (
          id, tenant_id, idempotency_key, api_key_fingerprint, messages_per_min,
          bounce_rate_bps, burst_credit_tier, auto_suspended, containment_ms, status,
          version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 120, ?, 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.apiKeyFingerprint, input.messagesPerMin, bounceBps, tier, autoSuspended ? 1 : 0, status, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f76_usage (tenant_id, total_checks, total_keys_suspended, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_checks = total_checks + 1,
           total_keys_suspended = total_keys_suspended + excluded.total_keys_suspended,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, autoSuspended ? 1 : 0, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new AbuseBreakerNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<AbuseBreakerRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f76_abuse_breakers WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<AbuseRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<AbuseBreakerRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f76_abuse_breakers WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<AbuseRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateAbuseBreakerInput): Promise<AbuseBreakerRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new AbuseBreakerNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new AbuseBreakerConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const nextTier = input.burstCreditTier ?? current.burstCreditTier;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.status}|${nextTier}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f76_abuse_breakers
         SET status = ?, burst_credit_tier = ?, auto_suspended = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(input.status, nextTier, input.status === 'suspended' ? 1 : 0, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new AbuseBreakerConflictError('Concurrent modification detected');
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new AbuseBreakerNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f76_abuse_breakers WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<AbuseBreakerUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f76_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_checks: number; total_keys_suspended: number; updated_at: string }>();
    if (!row) return { tenantId, totalChecks: 0, totalKeysSuspended: 0, updatedAt: new Date(0).toISOString() };
    return { tenantId: row.tenant_id, totalChecks: Number(row.total_checks), totalKeysSuspended: Number(row.total_keys_suspended), updatedAt: row.updated_at };
  }
}
