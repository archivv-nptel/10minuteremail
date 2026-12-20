import {
  estimateGeoTtfbMs,
  mergeVectorClocks,
  type CreateRegionalShardInput,
  type RegionCode,
  type RegionalShardRecord,
  type ResidencyPolicy,
  type ShardStatus,
  type UpdateRegionalShardInput,
} from './active_active_multi_region_geo_replication_schema.ts';

export class RegionalShardConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegionalShardConflictError';
  }
}

export class RegionalShardNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegionalShardNotFoundError';
  }
}

interface RegionalShardRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  home_region: string;
  replica_regions_json: string;
  residency_policy: string;
  vector_clock_json: string;
  estimated_p95_ttfb_ms: number;
  meets_ttfb_sla: number;
  status: string;
  audit_checksum: string;
  shard_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function mapRow(row: RegionalShardRow): RegionalShardRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    homeRegion: row.home_region as RegionCode,
    replicaRegions: JSON.parse(row.replica_regions_json) as RegionCode[],
    residencyPolicy: row.residency_policy as ResidencyPolicy,
    vectorClock: JSON.parse(row.vector_clock_json) as Record<string, number>,
    estimatedP95TtfbMs: Number(row.estimated_p95_ttfb_ms),
    meetsTtfbSla: Number(row.meets_ttfb_sla) === 1,
    status: row.status as ShardStatus,
    auditChecksum: row.audit_checksum,
    shardHmac: row.shard_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class RegionalShardRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(
    tenantId: string,
    resourceId: string,
    eventType: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f36_geo_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        resourceId,
        eventType,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateRegionalShardInput,
    idempotencyKey?: string,
  ): Promise<{ record: RegionalShardRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f36_regional_shard_directory
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<RegionalShardRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const normalizedReplicas = Array.from(new Set(input.replicaRegions)).sort();
    const vectorClock = mergeVectorClocks({ [input.homeRegion]: 1 }, input.vectorClock ?? {});
    const estimatedP95TtfbMs = estimateGeoTtfbMs(input.homeRegion, normalizedReplicas);
    const meetsTtfbSla = estimatedP95TtfbMs < 80;
    const status: ShardStatus = 'active';

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        homeRegion: input.homeRegion,
        replicaRegions: normalizedReplicas,
        residencyPolicy: input.residencyPolicy,
        vectorClock,
        estimatedP95TtfbMs,
        meetsTtfbSla,
        status,
        version: 1,
      }),
    );
    const shardHmac = await hmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${id}:${auditChecksum}`,
    );

    await this.db
      .prepare(
        `INSERT INTO f36_regional_shard_directory (
          id, tenant_id, idempotency_key, home_region, replica_regions_json,
          residency_policy, vector_clock_json, estimated_p95_ttfb_ms, meets_ttfb_sla,
          status, audit_checksum, shard_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.homeRegion,
        JSON.stringify(normalizedReplicas),
        input.residencyPolicy,
        JSON.stringify(vectorClock),
        estimatedP95TtfbMs,
        meetsTtfbSla ? 1 : 0,
        status,
        auditChecksum,
        shardHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - started);
    await this.logUsage(tenantId, id, 'create', latencyMs);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: idempotencyKey ?? null,
        homeRegion: input.homeRegion,
        replicaRegions: normalizedReplicas,
        residencyPolicy: input.residencyPolicy,
        vectorClock,
        estimatedP95TtfbMs,
        meetsTtfbSla,
        status,
        auditChecksum,
        shardHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<RegionalShardRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f36_regional_shard_directory
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<RegionalShardRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<RegionalShardRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f36_regional_shard_directory
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<RegionalShardRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateRegionalShardInput,
  ): Promise<RegionalShardRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new RegionalShardNotFoundError(`Regional shard ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new RegionalShardConflictError(
        `Version conflict for regional shard ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextReplicas =
      input.replicaRegions !== undefined
        ? Array.from(new Set(input.replicaRegions)).sort()
        : existing.replicaRegions;
    const nextVectorClock = mergeVectorClocks(existing.vectorClock, input.vectorClock ?? {});
    const nextEstimatedP95TtfbMs = estimateGeoTtfbMs(existing.homeRegion, nextReplicas);
    const nextMeetsTtfbSla = nextEstimatedP95TtfbMs < 80;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        homeRegion: existing.homeRegion,
        replicaRegions: nextReplicas,
        residencyPolicy: existing.residencyPolicy,
        vectorClock: nextVectorClock,
        estimatedP95TtfbMs: nextEstimatedP95TtfbMs,
        meetsTtfbSla: nextMeetsTtfbSla,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const shardHmac = await hmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${id}:${auditChecksum}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE f36_regional_shard_directory
         SET replica_regions_json = ?, vector_clock_json = ?, estimated_p95_ttfb_ms = ?,
             meets_ttfb_sla = ?, status = ?, audit_checksum = ?, shard_hmac = ?,
             version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextReplicas),
        JSON.stringify(nextVectorClock),
        nextEstimatedP95TtfbMs,
        nextMeetsTtfbSla ? 1 : 0,
        nextStatus,
        auditChecksum,
        shardHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new RegionalShardConflictError(
        `Concurrent modification detected for regional shard ${id}.`,
      );
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      replicaRegions: nextReplicas,
      vectorClock: nextVectorClock,
      estimatedP95TtfbMs: nextEstimatedP95TtfbMs,
      meetsTtfbSla: nextMeetsTtfbSla,
      status: nextStatus,
      auditChecksum,
      shardHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f36_regional_shard_directory
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new RegionalShardNotFoundError(`Regional shard ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f36_geo_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
