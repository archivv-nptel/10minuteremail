import {
  computeLatencyReduction,
  type CacheStrategy,
  type CreatePerfBenchmarkInput,
  type PerfBenchmarkRecord,
  type PerfStatus,
  type UpdatePerfBenchmarkInput,
} from './edge_caching_streaming_latency_optimization_schema.ts';

export class PerfBenchmarkConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PerfBenchmarkConflictError';
  }
}

export class PerfBenchmarkNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PerfBenchmarkNotFoundError';
  }
}

interface PerfBenchmarkRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  route_pattern: string;
  cache_strategy: string;
  ttl_seconds: number;
  singleflight_enabled: number;
  baseline_p95_ms: number;
  optimized_p95_ms: number;
  reduction_pct: number;
  meets_sla_40pct: number;
  coalesce_key_sha256: string;
  status: string;
  audit_checksum: string;
  benchmark_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface CountRow {
  cnt: number;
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

export async function computeSingleflightCoalesceKey(
  tenantId: string,
  routePattern: string,
  cacheStrategy: CacheStrategy,
): Promise<string> {
  const normalized = `${tenantId.trim()}:${routePattern.trim()}:${cacheStrategy}`;
  return sha256Hex(normalized);
}

function mapRow(row: PerfBenchmarkRow): PerfBenchmarkRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    routePattern: row.route_pattern,
    cacheStrategy: row.cache_strategy as CacheStrategy,
    ttlSeconds: row.ttl_seconds,
    singleflightEnabled: row.singleflight_enabled === 1,
    baselineP95Ms: row.baseline_p95_ms,
    optimizedP95Ms: row.optimized_p95_ms,
    reductionPct: row.reduction_pct,
    meetsSla40Pct: row.meets_sla_40pct === 1,
    coalesceKeySha256: row.coalesce_key_sha256,
    status: row.status as PerfStatus,
    auditChecksum: row.audit_checksum,
    benchmarkHmac: row.benchmark_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'route_pattern',
  'cache_strategy',
  'ttl_seconds',
  'singleflight_enabled',
  'baseline_p95_ms',
  'optimized_p95_ms',
  'reduction_pct',
  'meets_sla_40pct',
  'coalesce_key_sha256',
  'status',
  'audit_checksum',
  'benchmark_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class PerfBenchmarkRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private ledgerForChange(
    tenantId: string,
    benchmarkId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): D1PreparedStatement {
    return this.db
      .prepare(
        `INSERT INTO f21_perf_usage_ledger (id, tenant_id, benchmark_id, action, latency_ms, created_at)
         SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
      )
      .bind(crypto.randomUUID(), tenantId, benchmarkId, action, latencyMs, createdAt);
  }

  async create(
    tenantId: string,
    input: CreatePerfBenchmarkInput,
    idempotencyKey?: string,
  ): Promise<{ record: PerfBenchmarkRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const { reductionPct, meetsSla40Pct } = computeLatencyReduction(
      input.baselineP95Ms,
      input.optimizedP95Ms,
    );
    const coalesceKeySha256 = await computeSingleflightCoalesceKey(
      tenantId,
      input.routePattern,
      input.cacheStrategy,
    );

    const canonical = JSON.stringify({
      id,
      tenantId,
      routePattern: input.routePattern,
      cacheStrategy: input.cacheStrategy,
      ttlSeconds: input.ttlSeconds,
      singleflightEnabled: input.singleflightEnabled,
      baselineP95Ms: input.baselineP95Ms,
      optimizedP95Ms: input.optimizedP95Ms,
      reductionPct,
      meetsSla40Pct,
      coalesceKeySha256,
      status: 'active',
      version: 1,
    });
    const [auditChecksum, benchmarkHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:1:${canonical}`),
    ]);

    const insert = this.db
      .prepare(
        `INSERT INTO f21_perf_benchmark_runs (${SELECT_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
         ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.routePattern,
        input.cacheStrategy,
        input.ttlSeconds,
        input.singleflightEnabled ? 1 : 0,
        input.baselineP95Ms,
        input.optimizedP95Ms,
        reductionPct,
        meetsSla40Pct ? 1 : 0,
        coalesceKeySha256,
        'active',
        auditChecksum,
        benchmarkHmac,
        1,
        nowIso,
        nowIso,
      );
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const [result] = await this.db.batch([insert, this.ledgerForChange(tenantId, id, 'create', latencyMs, nowIso)]);
    if (result.meta.changes === 0) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f21_perf_benchmark_runs WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<PerfBenchmarkRow>();
      if (
        !existing || existing.deleted_at !== null || existing.version !== 1 ||
        existing.route_pattern !== input.routePattern ||
        existing.cache_strategy !== input.cacheStrategy ||
        existing.ttl_seconds !== input.ttlSeconds ||
        existing.singleflight_enabled !== (input.singleflightEnabled ? 1 : 0) ||
        existing.baseline_p95_ms !== input.baselineP95Ms ||
        existing.optimized_p95_ms !== input.optimizedP95Ms
      ) {
        throw new PerfBenchmarkConflictError('Idempotency key already used for a different or superseded run.');
      }
      return { record: mapRow(existing), replayed: true, latencyMs: Math.max(0, Date.now() - startedAt) };
    }

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: normKey,
        routePattern: input.routePattern,
        cacheStrategy: input.cacheStrategy,
        ttlSeconds: input.ttlSeconds,
        singleflightEnabled: input.singleflightEnabled,
        baselineP95Ms: input.baselineP95Ms,
        optimizedP95Ms: input.optimizedP95Ms,
        reductionPct,
        meetsSla40Pct,
        coalesceKeySha256,
        status: 'active',
        auditChecksum,
        benchmarkHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<PerfBenchmarkRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f21_perf_benchmark_runs WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<PerfBenchmarkRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<PerfBenchmarkRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f21_perf_benchmark_runs WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<PerfBenchmarkRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdatePerfBenchmarkInput,
  ): Promise<PerfBenchmarkRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new PerfBenchmarkNotFoundError(`Perf benchmark run '${id}' not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new PerfBenchmarkConflictError(
        `Version conflict for '${id}': expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextStrategy = input.cacheStrategy ?? existing.cacheStrategy;
    const nextTtl = input.ttlSeconds ?? existing.ttlSeconds;
    const nextSingleflight = input.singleflightEnabled ?? existing.singleflightEnabled;
    const nextOptimizedP95 = input.optimizedP95Ms ?? existing.optimizedP95Ms;
    const nextStatus = input.status ?? existing.status;

    const { reductionPct, meetsSla40Pct } = computeLatencyReduction(
      existing.baselineP95Ms,
      nextOptimizedP95,
    );
    const nextCoalesceKey = await computeSingleflightCoalesceKey(
      tenantId,
      existing.routePattern,
      nextStrategy,
    );
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const canonical = JSON.stringify({
      id,
      tenantId,
      routePattern: existing.routePattern,
      cacheStrategy: nextStrategy,
      ttlSeconds: nextTtl,
      singleflightEnabled: nextSingleflight,
      baselineP95Ms: existing.baselineP95Ms,
      optimizedP95Ms: nextOptimizedP95,
      reductionPct,
      meetsSla40Pct,
      coalesceKeySha256: nextCoalesceKey,
      status: nextStatus,
      version: nextVersion,
    });
    const [auditChecksum, benchmarkHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${nextVersion}:${canonical}`),
    ]);

    const update = this.db
      .prepare(
        `UPDATE f21_perf_benchmark_runs
         SET cache_strategy = ?, ttl_seconds = ?, singleflight_enabled = ?,
             optimized_p95_ms = ?, reduction_pct = ?, meets_sla_40pct = ?,
             coalesce_key_sha256 = ?, status = ?, audit_checksum = ?,
             benchmark_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextStrategy,
        nextTtl,
        nextSingleflight ? 1 : 0,
        nextOptimizedP95,
        reductionPct,
        meetsSla40Pct ? 1 : 0,
        nextCoalesceKey,
        nextStatus,
        auditChecksum,
        benchmarkHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      );
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const [res] = await this.db.batch([update, this.ledgerForChange(tenantId, id, 'update', latencyMs, nowIso)]);

    if (res.meta.changes === 0) {
      throw new PerfBenchmarkConflictError(`Concurrent modification detected for '${id}'.`);
    }

    return {
      ...existing,
      cacheStrategy: nextStrategy,
      ttlSeconds: nextTtl,
      singleflightEnabled: nextSingleflight,
      optimizedP95Ms: nextOptimizedP95,
      reductionPct,
      meetsSla40Pct,
      coalesceKeySha256: nextCoalesceKey,
      status: nextStatus,
      auditChecksum,
      benchmarkHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const archive = this.db
      .prepare(
        'UPDATE f21_perf_benchmark_runs SET deleted_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL',
      )
      .bind(nowIso, nowIso, tenantId, id);
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const [res] = await this.db.batch([archive, this.ledgerForChange(tenantId, id, 'delete', latencyMs, nowIso)]);
    if (res.meta.changes === 0) {
      throw new PerfBenchmarkNotFoundError(`Perf benchmark run '${id}' not found.`);
    }
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f21_perf_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<CountRow>();
    return row ? Number(row.cnt) : 0;
  }
}
