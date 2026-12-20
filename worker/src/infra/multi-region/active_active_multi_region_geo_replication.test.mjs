import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  estimateGeoTtfbMs,
  mergeVectorClocks,
  validateCreateRegionalShardInput,
  validateUpdateRegionalShardInput,
} from './active_active_multi_region_geo_replication_schema.ts';
import {
  RegionalShardConflictError,
  RegionalShardNotFoundError,
  RegionalShardRepository,
} from './active_active_multi_region_geo_replication_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f36_active_active_multi_region_geo_replication.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(sql);
  return {
    prepare(query) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(query).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(query).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(query).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F36 schema validation enforces residency pinning and vector clock semantics', () => {
  // Positive cases
  const euOk = validateCreateRegionalShardInput({
    homeRegion: 'eu-central',
    replicaRegions: ['eu-central'],
    residencyPolicy: 'EU_ONLY',
    vectorClock: { 'eu-central': 2 },
  });
  assert.equal(euOk.ok, true);

  const inOk = validateCreateRegionalShardInput({
    homeRegion: 'ap-south',
    replicaRegions: [],
    residencyPolicy: 'IN_ONLY',
  });
  assert.equal(inOk.ok, true);

  const usOk = validateCreateRegionalShardInput({
    homeRegion: 'us-east',
    replicaRegions: ['us-west'],
    residencyPolicy: 'US_ONLY',
  });
  assert.equal(usOk.ok, true);

  const globalOk = validateCreateRegionalShardInput({
    homeRegion: 'us-east',
    replicaRegions: ['eu-central', 'ap-south', 'ap-northeast'],
    residencyPolicy: 'GLOBAL',
  });
  assert.equal(globalOk.ok, true);

  // Negative residency pinning cases
  const badEu = validateCreateRegionalShardInput({
    homeRegion: 'eu-central',
    replicaRegions: ['us-east'],
    residencyPolicy: 'EU_ONLY',
  });
  assert.equal(badEu.ok, false);

  const badIn = validateCreateRegionalShardInput({
    homeRegion: 'us-west',
    replicaRegions: ['ap-south'],
    residencyPolicy: 'IN_ONLY',
  });
  assert.equal(badIn.ok, false);

  const badUs = validateCreateRegionalShardInput({
    homeRegion: 'us-east',
    replicaRegions: ['eu-central'],
    residencyPolicy: 'US_ONLY',
  });
  assert.equal(badUs.ok, false);

  // Update validation
  const badUpd = validateUpdateRegionalShardInput({ expectedVersion: 1 });
  assert.equal(badUpd.ok, false);

  const goodUpd = validateUpdateRegionalShardInput({
    expectedVersion: 1,
    status: 'failover',
    vectorClock: { 'us-west': 3 },
  });
  assert.equal(goodUpd.ok, true);
});

test('R25-F36 vector clock merge and < 80ms TTFB SLA estimation', () => {
  const merged = mergeVectorClocks(
    { 'us-east': 2, 'eu-central': 1 },
    { 'us-east': 1, 'eu-central': 4, 'ap-south': 3 },
  );
  assert.deepEqual(merged, { 'ap-south': 3, 'eu-central': 4, 'us-east': 2 });

  const singleRegionTtfb = estimateGeoTtfbMs('ap-south', []);
  const multiRegionTtfb = estimateGeoTtfbMs('us-east', ['eu-central', 'ap-south']);
  assert.ok(singleRegionTtfb < 80);
  assert.ok(multiRegionTtfb < 80);
  assert.ok(multiRegionTtfb < singleRegionTtfb);
});

test('R25-F36 repository enforces idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new RegionalShardRepository(db, 'test-geo-secret-36');

  const first = await repo.create(
    'tenant-a',
    {
      homeRegion: 'us-east',
      replicaRegions: ['eu-central', 'ap-south'],
      residencyPolicy: 'GLOBAL',
      vectorClock: { 'us-east': 2 },
    },
    'idem-f36-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.meetsTtfbSla, true);
  assert.ok(first.record.estimatedP95TtfbMs < 80);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.shardHmac.length, 64);
  assert.deepEqual(first.record.vectorClock, { 'us-east': 2 });

  const replay = await repo.create(
    'tenant-a',
    {
      homeRegion: 'us-east',
      replicaRegions: ['eu-central', 'ap-south'],
      residencyPolicy: 'GLOBAL',
      vectorClock: { 'us-east': 2 },
    },
    'idem-f36-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  // Deterministic vector clock merge on update
  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'failover',
    vectorClock: { 'us-east': 1, 'eu-central': 5 },
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'failover');
  assert.deepEqual(updated.vectorClock, { 'eu-central': 5, 'us-east': 2 });

  // Optimistic locking conflict
  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'degraded' }),
    RegionalShardConflictError,
  );

  // Soft delete and missing delete error
  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(
    () => repo.softDelete('tenant-a', first.record.id),
    RegionalShardNotFoundError,
  );

  // Immutable usage ledger: create + create_replay + update + delete = 4
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
});
