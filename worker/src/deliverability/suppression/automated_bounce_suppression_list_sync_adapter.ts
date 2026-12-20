import type {
  BounceClass,
  CreateSuppressionEntryInput,
  SuppressionEntryRecord,
  SuppressionStatus,
  SuppressionUsageSummary,
  UpdateSuppressionEntryInput,
} from './automated_bounce_suppression_list_sync_schema.ts';

export class SuppressionNotFoundError extends Error {
  constructor(id: string) {
    super(`Suppression entry not found: ${id}`);
    this.name = 'SuppressionNotFoundError';
  }
}

export class SuppressionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SuppressionConflictError';
  }
}

interface SuppressionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  recipient_email: string;
  recipient_sha256: string;
  bounce_class: string;
  dsn_code: string;
  reason: string;
  soft_strike_count: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const SOFT_STRIKE_THRESHOLD = 3;

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: SuppressionRow): SuppressionEntryRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    recipientEmail: row.recipient_email,
    recipientSha256: row.recipient_sha256,
    bounceClass: row.bounce_class as BounceClass,
    dsnCode: row.dsn_code,
    reason: row.reason,
    softStrikeCount: Number(row.soft_strike_count),
    status: row.status as SuppressionStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class BounceSuppressionRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateSuppressionEntryInput,
  ): Promise<{ record: SuppressionEntryRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f63_suppressions
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<SuppressionRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `sup_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const normalizedEmail = input.recipientEmail.trim().toLowerCase();
    const recipientSha256 = await sha256Hex(normalizedEmail);

    const isImmediateSuppress = input.bounceClass === 'hard' || input.bounceClass === 'complaint';
    const status: SuppressionStatus = isImmediateSuppress ? 'suppressed' : 'watching';
    const softStrikeCount = isImmediateSuppress ? SOFT_STRIKE_THRESHOLD : 1;

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${recipientSha256}|${input.bounceClass}|${input.dsnCode}|${softStrikeCount}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f63_suppressions
           (id, tenant_id, idempotency_key, recipient_email, recipient_sha256, bounce_class,
            dsn_code, reason, soft_strike_count, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        normalizedEmail,
        recipientSha256,
        input.bounceClass,
        input.dsnCode,
        input.reason,
        softStrikeCount,
        status,
        checksum,
        ts,
      )
      .run();

    const suppressedDelta = isImmediateSuppress ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f63_usage
           (tenant_id, total_bounces_ingested, total_suppressed, total_released, updated_at)
         VALUES (?1, 1, ?2, 0, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_bounces_ingested = total_bounces_ingested + 1,
           total_suppressed = total_suppressed + excluded.total_suppressed,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, suppressedDelta, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async recordSoftStrike(tenantId: string, id: string): Promise<SuppressionEntryRecord> {
    const existing = await this.getById(tenantId, id);
    const nextStrikeCount = existing.softStrikeCount + 1;
    const promotedToSuppressed = existing.status !== 'suppressed' && nextStrikeCount >= SOFT_STRIKE_THRESHOLD;
    const nextStatus: SuppressionStatus = promotedToSuppressed ? 'suppressed' : existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.recipientSha256}|${existing.bounceClass}|${existing.dsnCode}|${nextStrikeCount}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f63_suppressions
            SET soft_strike_count = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextStrikeCount, nextStatus, nextVersion, checksum, ts, tenantId, id, existing.version)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new SuppressionConflictError(`Concurrent modification detected for suppression entry ${id}.`);
    }

    const suppressedDelta = promotedToSuppressed ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f63_usage
           (tenant_id, total_bounces_ingested, total_suppressed, total_released, updated_at)
         VALUES (?1, 1, ?2, 0, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_bounces_ingested = total_bounces_ingested + 1,
           total_suppressed = total_suppressed + excluded.total_suppressed,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, suppressedDelta, ts)
      .run();

    return this.getById(tenantId, id);
  }

  async list(tenantId: string, limit = 50): Promise<SuppressionEntryRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f63_suppressions
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<SuppressionRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<SuppressionEntryRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f63_suppressions
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<SuppressionRow>();
    if (!row) throw new SuppressionNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateSuppressionEntryInput,
  ): Promise<SuppressionEntryRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new SuppressionConflictError(
        `Version conflict for suppression entry ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextStrikeCount = input.softStrikeCount ?? existing.softStrikeCount;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.recipientSha256}|${existing.bounceClass}|${existing.dsnCode}|${nextStrikeCount}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f63_suppressions
            SET status = ?1,
                soft_strike_count = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextStatus, nextStrikeCount, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new SuppressionConflictError(`Concurrent modification detected for suppression entry ${id}.`);
    }

    const suppressedDelta = existing.status !== 'suppressed' && nextStatus === 'suppressed' ? 1 : 0;
    const releasedDelta = existing.status !== 'released' && nextStatus === 'released' ? 1 : 0;
    if (suppressedDelta > 0 || releasedDelta > 0) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f63_usage
             (tenant_id, total_bounces_ingested, total_suppressed, total_released, updated_at)
           VALUES (?1, 0, ?2, ?3, ?4)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_suppressed = total_suppressed + excluded.total_suppressed,
             total_released = total_released + excluded.total_released,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, suppressedDelta, releasedDelta, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f63_suppressions WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new SuppressionNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<SuppressionUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_bounces_ingested, total_suppressed, total_released, updated_at
           FROM prod_r25_f63_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_bounces_ingested: number;
        total_suppressed: number;
        total_released: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalBouncesIngested: Number(row?.total_bounces_ingested ?? 0),
      totalSuppressed: Number(row?.total_suppressed ?? 0),
      totalReleased: Number(row?.total_released ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
