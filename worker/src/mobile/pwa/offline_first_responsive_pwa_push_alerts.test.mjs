import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  mergeOfflineMutations,
  validateCreatePwaSyncCursorInput,
  validateUpdatePwaSyncCursorInput,
} from './offline_first_responsive_pwa_push_alerts_schema.ts';
import {
  PwaSyncCursorConflictError,
  PwaSyncCursorNotFoundError,
  PwaSyncCursorRepository,
} from './offline_first_responsive_pwa_push_alerts_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f34_offline_first_responsive_pwa_push_alerts.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(sql);
  return {
    sqlite,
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

test('R25-F34 schema validation and deterministic offline mutation merging', () => {
  const good = validateCreatePwaSyncCursorInput({
    deviceId: 'ios-iphone-16-pro:01',
    syncCursor: 42,
    pendingMutations: [
      { mutationId: 'mut-b', op: 'star', targetId: 'msg-2', clientTs: 2000 },
      { mutationId: 'mut-a', op: 'mark_read', targetId: 'msg-1', clientTs: 1000 },
    ],
    pushEndpointUrl: 'https://push.example.com/v1/subscriptions/device-01',
    lighthousePwaScore: 99,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.deepEqual(
      good.value.pendingMutations.map((m) => m.mutationId),
      ['mut-a', 'mut-b'],
    );
  }

  const merged = mergeOfflineMutations(
    [
      { mutationId: 'mut-2', op: 'archive', targetId: 'msg-2', clientTs: 2000 },
      { mutationId: 'mut-1', op: 'mark_read', targetId: 'msg-1', clientTs: 1000 },
    ],
    [
      { mutationId: 'mut-2', op: 'delete', targetId: 'msg-2', clientTs: 2500 },
      { mutationId: 'mut-3', op: 'star', targetId: 'msg-3', clientTs: 1500 },
    ],
  );
  assert.equal(merged.length, 3);
  assert.deepEqual(
    merged.map((m) => m.mutationId),
    ['mut-1', 'mut-3', 'mut-2'],
  );
  assert.equal(merged[2].op, 'delete');

  const badCreate = validateCreatePwaSyncCursorInput({
    deviceId: 'x',
    syncCursor: -5,
    pendingMutations: [{ mutationId: '', op: 'invalid', targetId: '', clientTs: -1 }],
    pushEndpointUrl: 'http://insecure.example.com/push',
    lighthousePwaScore: 150,
  });
  assert.equal(badCreate.ok, false);

  const badUpdate = validateUpdatePwaSyncCursorInput({ expectedVersion: 0 });
  assert.equal(badUpdate.ok, false);

  const goodUpdate = validateUpdatePwaSyncCursorInput({
    expectedVersion: 1,
    syncCursor: 50,
    status: 'synced',
  });
  assert.equal(goodUpdate.ok, true);
});

test('R25-F34 repository hashes push endpoint, deduplicates mutations, enforces idempotency, tenant isolation, optimistic locking, and usage ledger', async () => {
  const db = createTestDb();
  const repo = new PwaSyncCursorRepository(db, 'test-pwa-secret-34');
  const rawEndpoint = 'https://push.example.com/v1/subscriptions/secret-token-xyz';

  const first = await repo.create(
    'tenant-a',
    {
      deviceId: 'android-pixel-9',
      syncCursor: 10,
      pendingMutations: [
        { mutationId: 'm-2', op: 'star', targetId: 't-2', clientTs: 200 },
        { mutationId: 'm-1', op: 'mark_read', targetId: 't-1', clientTs: 100 },
      ],
      pushEndpointUrl: rawEndpoint,
      lighthousePwaScore: 98,
    },
    'idem-f34-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.status, 'offline_queued');
  assert.equal(first.record.pushEndpointHash.length, 64);
  assert.notEqual(first.record.pushEndpointHash, rawEndpoint);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.cursorHmac.length, 64);
  assert.deepEqual(
    first.record.pendingMutations.map((m) => m.mutationId),
    ['m-1', 'm-2'],
  );

  const storedRow = db.sqlite
    .prepare('SELECT * FROM f34_mobile_sync_cursors WHERE id = ?')
    .get(first.record.id);
  assert.equal(storedRow.push_endpoint_hash, first.record.pushEndpointHash);
  assert.equal(JSON.stringify(storedRow).includes(rawEndpoint), false);

  const replay = await repo.create(
    'tenant-a',
    {
      deviceId: 'android-pixel-9',
      syncCursor: 10,
      pendingMutations: [],
      pushEndpointUrl: rawEndpoint,
    },
    'idem-f34-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    syncCursor: 15,
    status: 'synced',
    pendingMutations: [
      { mutationId: 'm-2', op: 'archive', targetId: 't-2', clientTs: 250 },
      { mutationId: 'm-3', op: 'delete', targetId: 't-3', clientTs: 150 },
    ],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.syncCursor, 15);
  assert.equal(updated.status, 'synced');
  assert.deepEqual(
    updated.pendingMutations.map((m) => m.mutationId),
    ['m-1', 'm-3', 'm-2'],
  );
  assert.equal(updated.pendingMutations[2].op, 'archive');

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'conflict' }),
    PwaSyncCursorConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), PwaSyncCursorNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
});
