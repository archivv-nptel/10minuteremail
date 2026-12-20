import type {
  CreateEdgeStreamInput,
  EdgeStreamRecord,
  EdgeStreamStatus,
  EdgeStreamUsageSummary,
  StreamPoolClass,
  UpdateEdgeStreamInput,
} from './isolated_transactional_edge_streams_schema.ts';

export class EdgeStreamNotFoundError extends Error {
  constructor(id: string) {
    super(`Transactional edge stream not found: ${id}`);
    this.name = 'EdgeStreamNotFoundError';
  }
}

export class EdgeStreamConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EdgeStreamConflictError';
  }
}

interface EdgeStreamRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  stream_name: string;
  pool_class: string;
  dedicated_ip_pool: string;
  dkim_strict_align: number;
  max_bounce_rate_bps: number;
  observed_bounce_rate_bps: number;
  target_p95_latency_ms: number;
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

function rowToRecord(row: EdgeStreamRow): EdgeStreamRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    streamName: row.stream_name,
    poolClass: row.pool_class as StreamPoolClass,
    dedicatedIpPool: row.dedicated_ip_pool,
    dkimStrictAlign: Boolean(row.dkim_strict_align),
    maxBounceRateBps: Number(row.max_bounce_rate_bps),
    observedBounceRateBps: Number(row.observed_bounce_rate_bps),
    targetP95LatencyMs: Number(row.target_p95_latency_ms),
    status: row.status as EdgeStreamStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class TransactionalStreamRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateEdgeStreamInput,
  ): Promise<{ record: EdgeStreamRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f52_edge_streams
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<EdgeStreamRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `txs_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const poolClass: StreamPoolClass = input.poolClass ?? 'otp_priority';
    const dedicatedIpPool = input.dedicatedIpPool ?? 'pool-tx-01';
    const dkimStrictAlign = input.dkimStrictAlign === undefined ? 1 : input.dkimStrictAlign ? 1 : 0;
    const maxBounceRateBps = input.maxBounceRateBps ?? 200;
    const targetP95LatencyMs = input.targetP95LatencyMs ?? 1500;
    const status: EdgeStreamStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.streamName}|${poolClass}|${dedicatedIpPool}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f52_edge_streams
           (id, tenant_id, idempotency_key, stream_name, pool_class, dedicated_ip_pool,
            dkim_strict_align, max_bounce_rate_bps, observed_bounce_rate_bps,
            target_p95_latency_ms, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.streamName,
        poolClass,
        dedicatedIpPool,
        dkimStrictAlign,
        maxBounceRateBps,
        targetP95LatencyMs,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f52_usage (tenant_id, total_streams_created, total_messages_dispatched, total_pool_quarantines, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_streams_created = total_streams_created + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<EdgeStreamRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f52_edge_streams
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<EdgeStreamRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<EdgeStreamRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f52_edge_streams
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<EdgeStreamRow>();
    if (!row) throw new EdgeStreamNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdateEdgeStreamInput): Promise<EdgeStreamRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new EdgeStreamConflictError(
        `Version conflict for edge stream ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextPoolClass = input.poolClass ?? existing.poolClass;
    const nextMaxBounce = input.maxBounceRateBps ?? existing.maxBounceRateBps;
    const nextTargetLatency = input.targetP95LatencyMs ?? existing.targetP95LatencyMs;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.streamName}|${nextPoolClass}|${existing.dedicatedIpPool}|${nextMaxBounce}|${nextTargetLatency}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f52_edge_streams
            SET pool_class = ?1,
                max_bounce_rate_bps = ?2,
                target_p95_latency_ms = ?3,
                status = ?4,
                version = ?5,
                audit_checksum = ?6,
                updated_at = ?7
          WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
      )
      .bind(
        nextPoolClass,
        nextMaxBounce,
        nextTargetLatency,
        nextStatus,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new EdgeStreamConflictError(`Concurrent modification detected for edge stream ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async recordTelemetry(
    tenantId: string,
    id: string,
    messagesDispatched: number,
    bounceRateBps: number,
  ): Promise<{ quarantined: boolean; record: EdgeStreamRecord }> {
    const existing = await this.getById(tenantId, id);
    const ts = new Date(this.now()).toISOString();
    const quarantined = bounceRateBps > existing.maxBounceRateBps;
    const nextStatus: EdgeStreamStatus = quarantined ? 'quarantined' : existing.status;
    const nextVersion = existing.version + 1;
    const safeMessages = Math.max(0, Math.trunc(messagesDispatched));
    const safeBounce = Math.max(0, Math.trunc(bounceRateBps));
    const quarantineInc = quarantined ? 1 : 0;

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.streamName}|telemetry|${safeMessages}|${safeBounce}|${nextStatus}|${nextVersion}`,
    );

    await this.db
      .prepare(
        `UPDATE prod_r25_f52_edge_streams
            SET observed_bounce_rate_bps = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7`,
      )
      .bind(safeBounce, nextStatus, nextVersion, checksum, ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f52_usage (tenant_id, total_streams_created, total_messages_dispatched, total_pool_quarantines, updated_at)
         VALUES (?1, 0, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_messages_dispatched = total_messages_dispatched + excluded.total_messages_dispatched,
           total_pool_quarantines = total_pool_quarantines + excluded.total_pool_quarantines,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, safeMessages, quarantineInc, ts)
      .run();

    return {
      quarantined,
      record: await this.getById(tenantId, id),
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f52_edge_streams WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new EdgeStreamNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<EdgeStreamUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_streams_created, total_messages_dispatched, total_pool_quarantines, updated_at
           FROM prod_r25_f52_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_streams_created: number;
        total_messages_dispatched: number;
        total_pool_quarantines: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalStreamsCreated: Number(row?.total_streams_created ?? 0),
      totalMessagesDispatched: Number(row?.total_messages_dispatched ?? 0),
      totalPoolQuarantines: Number(row?.total_pool_quarantines ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
