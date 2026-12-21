import { readFileSync } from "node:fs";
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import {
  buildPartitionKey,
  computeTenantShardBucket,
  validateCreatePartitionInput,
  validateUpdatePartitionInput,
} from './postgres_object_store_partitioning_backup_schema.ts';
import {
  StoragePartitionConflictError,
  StoragePartitionNotFoundError,
  StoragePartitionRepository,
} from './postgres_object_store_partitioning_backup_adapter.ts';

const F17_DDL = readFileSync(new URL(
  '../../../../db/migrations/r25-f17_postgres_object_store_partitioning_backup.sql', import.meta.url,
), 'utf8');

function createSqliteD1Harness() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(F17_DDL);

  const d1 = {
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const results = statements.map(statement => statement.runSync());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    prepare(sql) {
      let boundParams = [];
      return {
        bind(...params) {
          boundParams = params;
          return this;
        },
        async first() {
          const stmt = sqlite.prepare(sql);
          const row = stmt.get(...boundParams);
          return row === undefined ? null : row;
        },
        async all() {
          const stmt = sqlite.prepare(sql);
          const results = stmt.all(...boundParams);
          return { success: true, results };
        },
        async run() {
          return this.runSync();
        },
        runSync() {
          const stmt = sqlite.prepare(sql);
          const info = stmt.run(...boundParams);
          return {
            success: true,
            meta: {
              changes: Number(info.changes),
              last_row_id: Number(info.lastInsertRowid),
            },
          };
        },
      };
    },
  };

  return { sqlite, d1 };
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(text),
  );
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
}

describe('R25-F17 Postgres/Object-Store Partitioning & Backup', () => {
  describe('Schema Validators', () => {
    it('accepts valid create input and applies defaults', () => {
      const result = validateCreatePartitionInput({
        timeWindowStart: '2026-12-01T00:00:00Z',
        timeWindowEnd: '2026-12-02T00:00:00Z',
      });
      assert.equal(result.ok, true);
      if (result.ok) {
        assert.equal(result.value.storageTier, 'hot');
        assert.equal(result.value.retentionDays, 30);
        assert.equal(result.value.shardCount, 64);
        assert.deepEqual(result.value.objectKeys, []);
        assert.equal(result.value.timeWindowStart, '2026-12-01T00:00:00.000Z');
        assert.equal(result.value.timeWindowEnd, '2026-12-02T00:00:00.000Z');
      }
    });

    it('rejects create input when timeWindowEnd <= timeWindowStart', () => {
      const equalWindow = validateCreatePartitionInput({
        timeWindowStart: '2026-12-01T00:00:00Z',
        timeWindowEnd: '2026-12-01T00:00:00Z',
      });
      assert.equal(equalWindow.ok, false);
      if (!equalWindow.ok) {
        assert.ok(
          equalWindow.errors.some((e) => e.includes('strictly after')),
        );
      }

      const invertedWindow = validateCreatePartitionInput({
        timeWindowStart: '2026-12-05T00:00:00Z',
        timeWindowEnd: '2026-12-01T00:00:00Z',
      });
      assert.equal(invertedWindow.ok, false);
    });

    it('rejects invalid storageTier, retentionDays, shardCount, and unsafe objectKeys', () => {
      const result = validateCreatePartitionInput({
        timeWindowStart: '2026-12-01T00:00:00Z',
        timeWindowEnd: '2026-12-02T00:00:00Z',
        storageTier: 'tape',
        retentionDays: 0,
        shardCount: 99999,
        objectKeys: ['valid/key.parquet', '../escape.parquet'],
      });
      assert.equal(result.ok, false);
      if (!result.ok) {
        assert.equal(result.errors.length, 4);
      }
    });

    it('validates update inputs and enforces expectedVersion and mutable fields', () => {
      const valid = validateUpdatePartitionInput({
        expectedVersion: 1,
        storageTier: 'cold',
        retentionDays: 365,
        status: 'backed_up',
      });
      assert.equal(valid.ok, true);

      const missingFields = validateUpdatePartitionInput({
        expectedVersion: 1,
      });
      assert.equal(missingFields.ok, false);

      const badVersion = validateUpdatePartitionInput({
        expectedVersion: 0,
        status: 'compacting',
      });
      assert.equal(badVersion.ok, false);
    });
  });

  describe('Deterministic SHA-256 Hash-Ring Sharding & Partition Key', () => {
    it('computes identical SHA-256 shard buckets matching WebCrypto uint32 modulo', async () => {
      const tenantId = 'tenant-alpha-9001';
      const shardCount = 128;

      const bucket1 = await computeTenantShardBucket(tenantId, shardCount);
      const bucket2 = await computeTenantShardBucket(tenantId, shardCount);
      assert.equal(bucket1, bucket2);
      assert.ok(bucket1 >= 0 && bucket1 < shardCount);

      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(tenantId),
      );
      const expected = new DataView(digest).getUint32(0, false) % shardCount;
      assert.equal(bucket1, expected);

      const key = buildPartitionKey(bucket1, '2026-12-19T12:30:00Z');
      assert.equal(
        key,
        `shard_${String(bucket1).padStart(4, '0')}_2026_12_19`,
      );
    });
  });

  describe('Repository Lifecycle, Integrity, Idempotency & Isolation', () => {
    it('creates partition with verified SHA-256 backup manifest checksum and HMAC-SHA256', async () => {
      const { sqlite, d1 } = createSqliteD1Harness();
      const repo = new StoragePartitionRepository(d1, 'prod-signing-secret-f17');

      const record = await repo.createPartition(
        'tenant-a',
        'actor-ops-1',
        {
          timeWindowStart: '2026-12-18T00:00:00.000Z',
          timeWindowEnd: '2026-12-19T00:00:00.000Z',
          storageTier: 'warm',
          retentionDays: 90,
          shardCount: 64,
          objectKeys: ['wal/2026-12-18/seg-001.zst', 'wal/2026-12-18/seg-002.zst'],
        },
        'idem-create-1',
      );

      assert.equal(record.tenantId, 'tenant-a');
      assert.equal(record.storageTier, 'warm');
      assert.equal(record.retentionDays, 90);
      assert.equal(record.status, 'active');
      assert.equal(record.version, 1);
      assert.equal(record.deletedAt, null);

      const expectedManifestChecksum = await sha256Hex(record.backupManifestJson);
      assert.equal(record.backupChecksumSha256, expectedManifestChecksum);

      const manifest = JSON.parse(record.backupManifestJson);
      assert.equal(manifest.objectCount, 2);
      assert.deepEqual(manifest.objectKeys, [
        'wal/2026-12-18/seg-001.zst',
        'wal/2026-12-18/seg-002.zst',
      ]);

      assert.equal(await repo.verifyPartitionHmac(record), true);
      assert.equal(
        await repo.verifyPartitionHmac({ ...record, storageTier: 'glacier' }),
        false,
      );

      sqlite.close();
    });

    it('replays idempotent create requests without duplicating rows', async () => {
      const { sqlite, d1 } = createSqliteD1Harness();
      const repo = new StoragePartitionRepository(d1, 'prod-signing-secret-f17');

      const first = await repo.createPartition(
        'tenant-a',
        'actor-1',
        {
          timeWindowStart: '2026-12-10T00:00:00.000Z',
          timeWindowEnd: '2026-12-11T00:00:00.000Z',
          objectKeys: ['snapshots/snap-1.tar.zst'],
        },
        'idem-key-shared',
      );

      const replay = await repo.createPartition(
        'tenant-a',
        'actor-1',
        {
          timeWindowStart: '2026-12-10T00:00:00.000Z',
          timeWindowEnd: '2026-12-11T00:00:00.000Z',
          objectKeys: ['snapshots/snap-1.tar.zst'],
        },
        'idem-key-shared',
      );

      assert.equal(replay.id, first.id);
      assert.equal(replay.backupChecksumSha256, first.backupChecksumSha256);
      assert.equal(replay.partitionHmac, first.partitionHmac);

      const otherTenant = await repo.createPartition(
        'tenant-b',
        'actor-2',
        {
          timeWindowStart: '2026-12-10T00:00:00.000Z',
          timeWindowEnd: '2026-12-11T00:00:00.000Z',
        },
        'idem-key-shared',
      );
      assert.notEqual(otherTenant.id, first.id);

      const countA = sqlite
        .prepare(
          'SELECT COUNT(*) AS cnt FROM f17_storage_partition_catalog WHERE tenant_id = ?',
        )
        .get('tenant-a');
      assert.equal(Number(countA.cnt), 1);

      sqlite.close();
    });

    it('enforces optimistic locking (409) and not-found (404) on updates', async () => {
      const { sqlite, d1 } = createSqliteD1Harness();
      const repo = new StoragePartitionRepository(d1, 'prod-signing-secret-f17');

      const created = await repo.createPartition('tenant-a', 'actor-1', {
        timeWindowStart: '2026-12-12T00:00:00.000Z',
        timeWindowEnd: '2026-12-13T00:00:00.000Z',
      });

      const updated = await repo.updatePartition(
        'tenant-a',
        'actor-2',
        created.id,
        {
          expectedVersion: 1,
          storageTier: 'cold',
          retentionDays: 180,
          status: 'backed_up',
        },
      );

      assert.equal(updated.version, 2);
      assert.equal(updated.storageTier, 'cold');
      assert.equal(updated.retentionDays, 180);
      assert.equal(updated.status, 'backed_up');
      assert.notEqual(updated.auditChecksum, created.auditChecksum);
      assert.notEqual(updated.partitionHmac, created.partitionHmac);
      assert.equal(await repo.verifyPartitionHmac(updated), true);

      await assert.rejects(
        () =>
          repo.updatePartition('tenant-a', 'actor-2', created.id, {
            expectedVersion: 1,
            storageTier: 'glacier',
          }),
        (err) => {
          assert.ok(err instanceof StoragePartitionConflictError);
          assert.equal(err.statusCode, 409);
          return true;
        },
      );

      await assert.rejects(
        () =>
          repo.updatePartition('tenant-a', 'actor-2', 'non-existent-id', {
            expectedVersion: 1,
            storageTier: 'glacier',
          }),
        (err) => {
          assert.ok(err instanceof StoragePartitionNotFoundError);
          assert.equal(err.statusCode, 404);
          return true;
        },
      );

      sqlite.close();
    });

    it('soft deletes partition while preserving catalog audit row and immutable usage ledger', async () => {
      const { sqlite, d1 } = createSqliteD1Harness();
      const repo = new StoragePartitionRepository(d1, 'prod-signing-secret-f17');

      const created = await repo.createPartition('tenant-a', 'actor-1', {
        timeWindowStart: '2026-12-14T00:00:00.000Z',
        timeWindowEnd: '2026-12-15T00:00:00.000Z',
      });

      const deleted = await repo.deletePartition('tenant-a', 'actor-admin', created.id);
      assert.equal(deleted.status, 'archived');
      assert.equal(deleted.version, 2);
      assert.ok(deleted.deletedAt !== null);
      assert.equal(await repo.verifyPartitionHmac(deleted), true);

      assert.equal(await repo.getPartition('tenant-a', created.id), null);
      assert.deepEqual(await repo.listPartitions('tenant-a'), []);

      await assert.rejects(
        () => repo.deletePartition('tenant-a', 'actor-admin', created.id),
        (err) => err instanceof StoragePartitionNotFoundError,
      );

      const rawRow = sqlite
        .prepare('SELECT deleted_at, status FROM f17_storage_partition_catalog WHERE id = ?')
        .get(created.id);
      assert.ok(rawRow.deleted_at !== null);
      assert.equal(rawRow.status, 'archived');

      const ledgerRows = sqlite
        .prepare(
          'SELECT action, latency_ms FROM f17_storage_usage_ledger WHERE tenant_id = ? ORDER BY rowid ASC',
        )
        .all('tenant-a');
      const actions = ledgerRows.map((row) => row.action);
      assert.deepEqual(actions, ['create', 'delete', 'get', 'list']);
      for (const row of ledgerRows) {
        assert.ok(Number(row.latency_ms) >= 0);
      }

      sqlite.close();
    });

    it('enforces strict tenant isolation across read, list, update, and delete', async () => {
      const { sqlite, d1 } = createSqliteD1Harness();
      const repo = new StoragePartitionRepository(d1, 'prod-signing-secret-f17');

      const tenantAPartition = await repo.createPartition('tenant-a', 'actor-a', {
        timeWindowStart: '2026-12-16T00:00:00.000Z',
        timeWindowEnd: '2026-12-17T00:00:00.000Z',
      });

      assert.equal(await repo.getPartition('tenant-b', tenantAPartition.id), null);
      assert.deepEqual(await repo.listPartitions('tenant-b'), []);

      await assert.rejects(
        () =>
          repo.updatePartition('tenant-b', 'actor-b', tenantAPartition.id, {
            expectedVersion: 1,
            storageTier: 'glacier',
          }),
        (err) => err instanceof StoragePartitionNotFoundError,
      );

      await assert.rejects(
        () => repo.deletePartition('tenant-b', 'actor-b', tenantAPartition.id),
        (err) => err instanceof StoragePartitionNotFoundError,
      );

      const stillPresent = await repo.getPartition('tenant-a', tenantAPartition.id);
      assert.ok(stillPresent !== null);
      assert.equal(stillPresent.version, 1);

      sqlite.close();
    });
  });
});

it('rolls back catalog create, update, and archive if the audit ledger cannot be written', async () => {
  const { sqlite, d1 } = createSqliteD1Harness();
  const repo = new StoragePartitionRepository(d1, 'synthetic-storage-signing-secret');
  const input = { timeWindowStart: '2026-12-14T00:00:00.000Z', timeWindowEnd: '2026-12-15T00:00:00.000Z' };
  const fail = () => sqlite.exec(`CREATE TRIGGER fail_storage_ledger BEFORE INSERT ON f17_storage_usage_ledger
    BEGIN SELECT RAISE(ABORT, 'synthetic ledger failure'); END;`);
  const recover = () => sqlite.exec('DROP TRIGGER fail_storage_ledger');
  const load = () => sqlite.prepare('SELECT * FROM f17_storage_partition_catalog').all();
  fail();
  await assert.rejects(() => repo.createPartition('tenant-a', 'actor-a', input, 'fixture'));
  assert.deepEqual(load(), []);
  recover();
  const entry = await repo.createPartition('tenant-a', 'actor-a', input, 'fixture');
  const state = load();
  fail();
  await assert.rejects(() => repo.updatePartition('tenant-a', 'actor-a', entry.id, {
    expectedVersion: 1, retentionDays: 45,
  }));
  assert.deepEqual(load(), state);
  await assert.rejects(() => repo.deletePartition('tenant-a', 'actor-a', entry.id));
  assert.deepEqual(load(), state);
  recover();
  const archived = await repo.deletePartition('tenant-a', 'actor-a', entry.id);
  assert.equal(archived.status, 'archived');
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM f17_storage_usage_ledger').get().n, 2);
  sqlite.close();
});
