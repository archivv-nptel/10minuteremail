import type {
  CreateIpWarmupPlanInput,
  IpWarmupPlanRecord,
  IpWarmupUsageSummary,
  UpdateIpWarmupPlanInput,
  WarmupStatus,
} from './automated_ip_warmup_fbl_reputation_guard_schema.ts';

export class IpWarmupNotFoundError extends Error {
  constructor(id: string) {
    super(`IP warmup plan not found: ${id}`);
    this.name = 'IpWarmupNotFoundError';
  }
}

export class IpWarmupConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IpWarmupConflictError';
  }
}

interface IpWarmupRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  dedicated_ip: string;
  ramp_day: number;
  daily_cap: number;
  target_daily_volume: number;
  max_fbl_complaint_bps: number;
  max_bounce_spike_bps: number;
  observed_fbl_bps: number;
  observed_bounce_bps: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: IpWarmupRow): IpWarmupPlanRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    dedicatedIp: row.dedicated_ip,
    rampDay: Number(row.ramp_day),
    dailyCap: Number(row.daily_cap),
    targetDailyVolume: Number(row.target_daily_volume),
    maxFblComplaintBps: Number(row.max_fbl_complaint_bps),
    maxBounceSpikeBps: Number(row.max_bounce_spike_bps),
    observedFblBps: Number(row.observed_fbl_bps),
    observedBounceBps: Number(row.observed_bounce_bps),
    status: row.status as WarmupStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class IpWarmupGuardRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateIpWarmupPlanInput,
  ): Promise<{ record: IpWarmupPlanRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f59_ip_warmups
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<IpWarmupRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `ipw_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const targetDailyVolume = input.targetDailyVolume ?? 100000;
    const initialDailyCap = input.initialDailyCap ?? 500;
    const maxFblComplaintBps = input.maxFblComplaintBps ?? 10;
    const maxBounceSpikeBps = input.maxBounceSpikeBps ?? 300;
    const rampDay = 1;
    const status: WarmupStatus = 'warming';

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.dedicatedIp}|${rampDay}|${initialDailyCap}|${targetDailyVolume}|${maxFblComplaintBps}|${maxBounceSpikeBps}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f59_ip_warmups
           (id, tenant_id, idempotency_key, dedicated_ip, ramp_day, daily_cap,
            target_daily_volume, max_fbl_complaint_bps, max_bounce_spike_bps,
            observed_fbl_bps, observed_bounce_bps, status, version, audit_checksum,
            created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.dedicatedIp,
        rampDay,
        initialDailyCap,
        targetDailyVolume,
        maxFblComplaintBps,
        maxBounceSpikeBps,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f59_usage
           (tenant_id, total_ips_managed, total_auto_throttles, total_ramp_advances, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_ips_managed = total_ips_managed + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async evaluateDailyRamp(
    tenantId: string,
    id: string,
    observedBounceBps: number,
    observedFblBps: number,
  ): Promise<IpWarmupPlanRecord> {
    const existing = await this.getById(tenantId, id);
    const shouldThrottle =
      observedBounceBps > existing.maxBounceSpikeBps ||
      observedFblBps > existing.maxFblComplaintBps;

    const nextRampDay = shouldThrottle ? existing.rampDay : existing.rampDay + 1;
    const nextDailyCap = shouldThrottle
      ? Math.max(100, Math.floor(existing.dailyCap / 2))
      : Math.min(existing.dailyCap * 2, existing.targetDailyVolume);
    const nextStatus: WarmupStatus = shouldThrottle
      ? 'throttled'
      : nextDailyCap >= existing.targetDailyVolume
        ? 'completed'
        : 'warming';
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.dedicatedIp}|${nextRampDay}|${nextDailyCap}|${observedBounceBps}|${observedFblBps}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f59_ip_warmups
            SET ramp_day = ?1,
                daily_cap = ?2,
                observed_fbl_bps = ?3,
                observed_bounce_bps = ?4,
                status = ?5,
                version = ?6,
                audit_checksum = ?7,
                updated_at = ?8
          WHERE tenant_id = ?9 AND id = ?10 AND version = ?11`,
      )
      .bind(
        nextRampDay,
        nextDailyCap,
        observedFblBps,
        observedBounceBps,
        nextStatus,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        existing.version,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new IpWarmupConflictError(`Concurrent modification detected for IP warmup plan ${id}.`);
    }

    const throttleDelta = shouldThrottle ? 1 : 0;
    const advanceDelta = shouldThrottle ? 0 : 1;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f59_usage
           (tenant_id, total_ips_managed, total_auto_throttles, total_ramp_advances, updated_at)
         VALUES (?1, 0, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_auto_throttles = total_auto_throttles + excluded.total_auto_throttles,
           total_ramp_advances = total_ramp_advances + excluded.total_ramp_advances,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, throttleDelta, advanceDelta, ts)
      .run();

    return this.getById(tenantId, id);
  }

  async list(tenantId: string, limit = 50): Promise<IpWarmupPlanRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f59_ip_warmups
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<IpWarmupRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<IpWarmupPlanRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f59_ip_warmups
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<IpWarmupRow>();
    if (!row) throw new IpWarmupNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdateIpWarmupPlanInput): Promise<IpWarmupPlanRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new IpWarmupConflictError(
        `Version conflict for IP warmup plan ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextDailyCap = input.dailyCap ?? existing.dailyCap;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.dedicatedIp}|${existing.rampDay}|${nextDailyCap}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f59_ip_warmups
            SET daily_cap = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextDailyCap, nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new IpWarmupConflictError(`Concurrent modification detected for IP warmup plan ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f59_ip_warmups WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new IpWarmupNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<IpWarmupUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_ips_managed, total_auto_throttles, total_ramp_advances, updated_at
           FROM prod_r25_f59_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_ips_managed: number;
        total_auto_throttles: number;
        total_ramp_advances: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalIpsManaged: Number(row?.total_ips_managed ?? 0),
      totalAutoThrottles: Number(row?.total_auto_throttles ?? 0),
      totalRampAdvances: Number(row?.total_ramp_advances ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
