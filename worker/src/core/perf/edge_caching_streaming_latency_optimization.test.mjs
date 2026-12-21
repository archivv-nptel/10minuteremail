import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
  computeLatencyReduction,
  validateCreatePerfBenchmarkInput,
  validateUpdatePerfBenchmarkInput,
} from './edge_caching_streaming_latency_optimization_schema.ts';
import {
  PerfBenchmarkConflictError,
  PerfBenchmarkNotFoundError,
  PerfBenchmarkRepository,
  computeSingleflightCoalesceKey,
} from './edge_caching_streaming_latency_optimization_adapter.ts';

const SCHEMA_SQL_PATH = new URL('../../../../db/migrations/r25-f21_edge_caching_streaming_latency_optimization.sql', import.meta.url);

function createDb() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(readFileSync(SCHEMA_SQL_PATH, 'utf8'));
  return {
    sqlite,
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const result = statements.map((stmt) => stmt.runSync());
        sqlite.exec('COMMIT');
        return result;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          const row = sqlite.prepare(sql).get(...params);
          return row === undefined ? null : row;
        },
        async all() {
          return {
            results: sqlite.prepare(sql).all(...params),
            success: true,
            meta: { changes: 0 },
          };
        },
        runSync() {
          const info = sqlite.prepare(sql).run(...params);
          return {
            results: [],
            success: true,
            meta: { changes: Number(info.changes ?? 0) },
          };
        },
        async run() { return stmt.runSync(); },
      };
      return stmt;
    },
  };
}

describe('R25-F21 Edge Caching, Streaming & Latency Optimization', () => {
  it('validates create and update inputs (positive and negative cases)', () => {
    const validCreate = validateCreatePerfBenchmarkInput({
      routePattern: ' /api/v1/inbox ',
      cacheStrategy: 'stale_while_revalidate',
      ttlSeconds: 120,
      singleflightEnabled: true,
      baselineP95Ms: 250,
      optimizedP95Ms: 120,
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.routePattern, '/api/v1/inbox');
      assert.equal(validCreate.value.cacheStrategy, 'stale_while_revalidate');
      assert.equal(validCreate.value.ttlSeconds, 120);
      assert.equal(validCreate.value.singleflightEnabled, true);
    }

    const validDefaults = validateCreatePerfBenchmarkInput({
      routePattern: '/api/v1/stream',
      baselineP95Ms: 100,
      optimizedP95Ms: 55,
    });
    assert.equal(validDefaults.ok, true);
    if (validDefaults.ok) {
      assert.equal(validDefaults.value.cacheStrategy, 'adaptive_lru');
      assert.equal(validDefaults.value.ttlSeconds, 60);
      assert.equal(validDefaults.value.singleflightEnabled, true);
    }

    assert.equal(validateCreatePerfBenchmarkInput(null).ok, false);
    assert.equal(validateCreatePerfBenchmarkInput([]).ok, false);
    assert.equal(
      validateCreatePerfBenchmarkInput({ routePattern: 'api/no-slash', baselineP95Ms: 100, optimizedP95Ms: 50 }).ok,
      false,
    );
    assert.equal(
      validateCreatePerfBenchmarkInput({
        routePattern: '/api/v1/x',
        cacheStrategy: 'invalid_tier',
        baselineP95Ms: 100,
        optimizedP95Ms: 50,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePerfBenchmarkInput({
        routePattern: '/api/v1/x',
        ttlSeconds: 0,
        baselineP95Ms: 100,
        optimizedP95Ms: 50,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePerfBenchmarkInput({
        routePattern: '/api/v1/x',
        singleflightEnabled: 'yes',
        baselineP95Ms: 100,
        optimizedP95Ms: 50,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePerfBenchmarkInput({
        routePattern: '/api/v1/x',
        baselineP95Ms: 0,
        optimizedP95Ms: 50,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePerfBenchmarkInput({
        routePattern: '/api/v1/x',
        baselineP95Ms: 100,
        optimizedP95Ms: -1,
      }).ok,
      false,
    );

    assert.equal(validateUpdatePerfBenchmarkInput({ expectedVersion: 1, ttlSeconds: 300 }).ok, true);
    assert.equal(validateUpdatePerfBenchmarkInput({ expectedVersion: 0, ttlSeconds: 300 }).ok, false);
    assert.equal(validateUpdatePerfBenchmarkInput({ expectedVersion: 1 }).ok, false);
    assert.equal(validateUpdatePerfBenchmarkInput({ expectedVersion: 1, status: 'unknown' }).ok, false);
  });

  it('computes 40%+ SLA latency reduction accurately', () => {
    const exact = computeLatencyReduction(200, 120);
    assert.equal(exact.reductionPct, 40);
    assert.equal(exact.meetsSla40Pct, true);

    const better = computeLatencyReduction(250, 100);
    assert.equal(better.reductionPct, 60);
    assert.equal(better.meetsSla40Pct, true);

    const missed = computeLatencyReduction(200, 121);
    assert.equal(missed.reductionPct, 39.5);
    assert.equal(missed.meetsSla40Pct, false);

    assert.deepEqual(computeLatencyReduction(1000, 600.01), { reductionPct: 40, meetsSla40Pct: false });
    assert.equal(computeLatencyReduction(100, -1).meetsSla40Pct, false);
    const invalid = computeLatencyReduction(0, 50);
    assert.equal(invalid.reductionPct, 0);
    assert.equal(invalid.meetsSla40Pct, false);
  });

  it('generates deterministic singleflight coalesce keys via SHA-256', async () => {
    const k1 = await computeSingleflightCoalesceKey('tenant-a', '/api/v1/messages', 'adaptive_lru');
    const k2 = await computeSingleflightCoalesceKey('tenant-a', '/api/v1/messages', 'adaptive_lru');
    const kOtherTenant = await computeSingleflightCoalesceKey('tenant-b', '/api/v1/messages', 'adaptive_lru');
    const kOtherStrategy = await computeSingleflightCoalesceKey('tenant-a', '/api/v1/messages', 'redis_tier');

    assert.equal(k1, k2);
    assert.match(k1, /^[0-9a-f]{64}$/);
    assert.notEqual(k1, kOtherTenant);
    assert.notEqual(k1, kOtherStrategy);
  });

  it('enforces idempotency, tenant isolation, 409 optimistic locking, and immutable usage ledger', async () => {
    const db = createDb();
    const repo = new PerfBenchmarkRepository(db, 'perf-signing-secret');

    const c1 = await repo.create(
      'tenant-a',
      {
        routePattern: '/api/v1/inbox',
        cacheStrategy: 'adaptive_lru',
        ttlSeconds: 60,
        singleflightEnabled: true,
        baselineP95Ms: 200,
        optimizedP95Ms: 110,
      },
      'idem-f21-1',
    );
    assert.equal(c1.replayed, false);
    assert.equal(c1.record.reductionPct, 45);
    assert.equal(c1.record.meetsSla40Pct, true);
    assert.equal(c1.record.version, 1);
    assert.match(c1.record.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(c1.record.benchmarkHmac, /^[0-9a-f]{64}$/);

    const c2 = await repo.create(
      'tenant-a',
      {
        routePattern: '/api/v1/inbox',
        cacheStrategy: 'adaptive_lru',
        ttlSeconds: 60,
        singleflightEnabled: true,
        baselineP95Ms: 200,
        optimizedP95Ms: 110,
      },
      'idem-f21-1',
    );
    assert.equal(c2.replayed, true);
    assert.equal(c2.record.id, c1.record.id);

    const listedA = await repo.list('tenant-a', 10);
    assert.equal(listedA.length, 1);
    assert.equal((await repo.list('tenant-b', 10)).length, 0);
    assert.equal(await repo.getById('tenant-b', c1.record.id), null);

    const updated = await repo.update('tenant-a', c1.record.id, {
      expectedVersion: 1,
      cacheStrategy: 'redis_tier',
      optimizedP95Ms: 130,
      status: 'degraded',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.cacheStrategy, 'redis_tier');
    assert.equal(updated.reductionPct, 35);
    assert.equal(updated.meetsSla40Pct, false);
    assert.equal(updated.status, 'degraded');
    assert.notEqual(updated.coalesceKeySha256, c1.record.coalesceKeySha256);

    await assert.rejects(
      () => repo.update('tenant-a', c1.record.id, { expectedVersion: 1, ttlSeconds: 90 }),
      PerfBenchmarkConflictError,
    );

    await assert.rejects(
      () => repo.update('tenant-b', c1.record.id, { expectedVersion: 2, ttlSeconds: 90 }),
      PerfBenchmarkNotFoundError,
    );
    await assert.rejects(() => repo.softDelete('tenant-b', c1.record.id), PerfBenchmarkNotFoundError);

    await repo.softDelete('tenant-a', c1.record.id);
    assert.equal(await repo.getById('tenant-a', c1.record.id), null);
    assert.equal((await repo.list('tenant-a', 10)).length, 0);

    // Ledger remains immutable after soft delete (create, update, delete; retry is not billed)
    assert.equal(await repo.countUsageEvents('tenant-a'), 3);
    assert.equal(await repo.countUsageEvents('tenant-b'), 0);
  });
});


const benchmark = {
  routePattern: '/synthetic', cacheStrategy: 'adaptive_lru', ttlSeconds: 60,
  singleflightEnabled: true, baselineP95Ms: 100, optimizedP95Ms: 50,
};

it('charges once across concurrent exact retries and refuses conflicting or deleted replays', async () => {
  const db = createDb();
  const a = new PerfBenchmarkRepository(db, 'test-key');
  const b = new PerfBenchmarkRepository(db, 'test-key');
  const out = await Promise.all([a, b, a, b].map((repo) => repo.create('tenant', benchmark, 'retry')));
  assert.equal(out.filter((result) => !result.replayed).length, 1);
  assert.equal(new Set(out.map((result) => result.record.id)).size, 1);
  assert.equal(await a.countUsageEvents('tenant'), 1);
  await assert.rejects(() => a.create('tenant', { ...benchmark, ttlSeconds: 61 }, 'retry'), PerfBenchmarkConflictError);
  await a.softDelete('tenant', out[0].record.id);
  await assert.rejects(() => b.create('tenant', benchmark, 'retry'), PerfBenchmarkConflictError);
  assert.equal(await a.countUsageEvents('tenant'), 2);
});

it('rolls back create, update, and delete if recording usage fails', async () => {
  const db = createDb();
  const repo = new PerfBenchmarkRepository(db, 'test-key');
  const { record } = await repo.create('tenant', benchmark, 'success');
  db.sqlite.exec("CREATE TRIGGER reject_usage BEFORE INSERT ON f21_perf_usage_ledger BEGIN SELECT RAISE(ABORT, 'synthetic ledger failure'); END");
  await assert.rejects(() => repo.create('tenant', benchmark, 'rollback'), /synthetic ledger failure/);
  await assert.rejects(() => repo.update('tenant', record.id, { expectedVersion: 1, ttlSeconds: 61 }), /synthetic ledger failure/);
  await assert.rejects(() => repo.softDelete('tenant', record.id), /synthetic ledger failure/);
  assert.deepEqual(await repo.list('tenant'), [record]);
  assert.equal(await repo.countUsageEvents('tenant'), 1);
});
