import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
  mergeStateVectors,
  validateCreateCrdtSnapshotInput,
  validateUpdateCrdtSnapshotInput,
} from './r11_crdt_multiplayer_co_editing_presence_schema.ts';
import {
  CrdtSnapshotConflictError,
  CrdtSnapshotNotFoundError,
  CrdtSnapshotRepository,
} from './r11_crdt_multiplayer_co_editing_presence_adapter.ts';

const SCHEMA_SQL_PATH = new URL('../../../../db/migrations/r25-f22_r11_crdt_multiplayer_co_editing_presence.sql', import.meta.url);

function createDb() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = readFileSync(SCHEMA_SQL_PATH, 'utf8');
  sqlite.exec(ddl);
  return {
    sqlite,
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
          return { results: sqlite.prepare(sql).all(...params), success: true, meta: { changes: 0 } };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...params);
          return { results: [], success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
      return stmt;
    },
  };
}

describe('R25-F22 R11 CRDT Multiplayer Co-Editing & Presence', () => {
  it('validates create and update inputs (positive and negative cases)', () => {
    const validCreate = validateCreateCrdtSnapshotInput({
      documentKey: 'doc:launch-spec',
      stateVector: { 'replica-a': 3, 'replica-b': 1 },
      snapshotPayload: { title: 'Launch Spec' },
      presenceRoster: [
        { editorId: 'ed-1', cursorPos: 12, lastSeenAt: '2026-12-19T12:00:00Z' },
      ],
      propagationP95Ms: 8.5,
    });
    assert.equal(validCreate.ok, true);

    assert.equal(validateCreateCrdtSnapshotInput(null).ok, false);
    assert.equal(validateCreateCrdtSnapshotInput({ documentKey: '   ' }).ok, false);
    assert.equal(
      validateCreateCrdtSnapshotInput({
        documentKey: 'doc:bad-sv',
        stateVector: { 'replica-a': -1 },
      }).ok,
      false,
    );
    assert.equal(
      validateCreateCrdtSnapshotInput({
        documentKey: 'doc:bad-roster',
        presenceRoster: [{ editorId: 'ed-1', cursorPos: -5, lastSeenAt: '2026-12-19T12:00:00Z' }],
      }).ok,
      false,
    );

    const validUpdate = validateUpdateCrdtSnapshotInput({
      expectedVersion: 1,
      deltaStateVector: { 'replica-a': 5 },
      status: 'locked',
    });
    assert.equal(validUpdate.ok, true);

    assert.equal(validateUpdateCrdtSnapshotInput({ expectedVersion: 0, status: 'active' }).ok, false);
    assert.equal(validateUpdateCrdtSnapshotInput({ expectedVersion: 1 }).ok, false);
    assert.equal(
      validateUpdateCrdtSnapshotInput({ expectedVersion: 1, status: 'unknown' }).ok,
      false,
    );
  });

  it('merges state vectors monotonically using pointwise max', () => {
    const merged = mergeStateVectors(
      { 'replica-a': 5, 'replica-b': 2 },
      { 'replica-a': 3, 'replica-b': 7, 'replica-c': 1 },
    );
    assert.deepEqual(merged, { 'replica-a': 5, 'replica-b': 7, 'replica-c': 1 });
  });

  it('supports CRUD, idempotency deduplication, monotonic merge, presence count, optimistic locking, tenant isolation, and immutable usage ledger', async () => {
    const db = createDb();
    const repo = new CrdtSnapshotRepository(db, 'crdt-signing-secret');

    const c1 = await repo.create(
      'tenant-a',
      {
        documentKey: 'doc:roadmap',
        stateVector: { 'r-1': 4, 'r-2': 2 },
        snapshotPayload: { heading: 'Q1 Roadmap' },
        presenceRoster: [
          { editorId: 'u-1', cursorPos: 10, lastSeenAt: '2026-12-19T12:00:00Z' },
        ],
        propagationP95Ms: 10.5,
      },
      'idem-crdt-1',
    );
    assert.equal(c1.replayed, false);
    assert.equal(c1.record.version, 1);
    assert.equal(c1.record.activeEditorCount, 1);
    assert.match(c1.record.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(c1.record.snapshotHmac, /^[0-9a-f]{64}$/);

    // Idempotency deduplication / replay
    const c2 = await repo.create(
      'tenant-a',
      { documentKey: 'doc:roadmap' },
      'idem-crdt-1',
    );
    assert.equal(c2.replayed, true);
    assert.equal(c2.record.id, c1.record.id);

    // List scoped to tenant
    const listA = await repo.list('tenant-a');
    assert.equal(listA.length, 1);
    const listB = await repo.list('tenant-b');
    assert.equal(listB.length, 0);

    // Update merges state vectors monotonically and updates active_editor_count
    const updated = await repo.update('tenant-a', c1.record.id, {
      expectedVersion: 1,
      deltaStateVector: { 'r-1': 2, 'r-2': 6, 'r-3': 1 },
      deltaPayload: { body: 'Ship CRDT presence' },
      presenceRoster: [
        { editorId: 'u-1', cursorPos: 24, lastSeenAt: '2026-12-19T12:01:00Z' },
        { editorId: 'u-2', cursorPos: 0, lastSeenAt: '2026-12-19T12:01:05Z' },
      ],
      propagationP95Ms: 9.2,
      status: 'locked',
    });
    assert.equal(updated.version, 2);
    assert.deepEqual(updated.stateVector, { 'r-1': 4, 'r-2': 6, 'r-3': 1 });
    assert.deepEqual(updated.snapshotPayload, {
      heading: 'Q1 Roadmap',
      body: 'Ship CRDT presence',
    });
    assert.equal(updated.activeEditorCount, 2);
    assert.equal(updated.propagationP95Ms, 9.2);
    assert.equal(updated.status, 'locked');

    // Optimistic locking conflict on stale version
    await assert.rejects(
      () =>
        repo.update('tenant-a', c1.record.id, {
          expectedVersion: 1,
          status: 'archived',
        }),
      CrdtSnapshotConflictError,
    );

    // Tenant isolation
    assert.equal(await repo.getById('tenant-b', c1.record.id), null);
    await assert.rejects(
      () => repo.update('tenant-b', c1.record.id, { expectedVersion: 2, status: 'active' }),
      CrdtSnapshotNotFoundError,
    );
    await assert.rejects(
      () => repo.softDelete('tenant-b', c1.record.id),
      CrdtSnapshotNotFoundError,
    );

    // Soft delete preserves immutable usage ledger
    await repo.softDelete('tenant-a', c1.record.id);
    assert.equal(await repo.getById('tenant-a', c1.record.id), null);
    assert.equal(await repo.countUsageEvents('tenant-a'), 4);
    assert.equal(await repo.countUsageEvents('tenant-b'), 0);
  });
});

it('rejects oversized merged snapshots before changing SQLite or usage', async () => {
  const db = createDb();
  const repo = new CrdtSnapshotRepository(db, 'local-fixture-key');
  const vector = Object.fromEntries(Array.from({ length: 128 }, (_, n) => ['replica-' + n, 1]));
  const { record } = await repo.create('fixture', {
    documentKey: 'demo', stateVector: vector, snapshotPayload: { first: 'বাংলা'.repeat(5000) },
  });
  await assert.rejects(() => repo.update('fixture', record.id,
    { expectedVersion: 1, deltaStateVector: { extra: 1 } }), /128 replicas/);
  await assert.rejects(() => repo.update('fixture', record.id,
    { expectedVersion: 1, deltaPayload: { second: 'বাংলা'.repeat(5000) } }), /128 KiB/);
  await assert.rejects(() => repo.create('fixture', {
    documentKey: 'invalid', stateVector: { unsafeCounter: Number.MAX_SAFE_INTEGER + 1 },
  }), /safe integer/);
  await assert.rejects(() => repo.update('fixture', record.id, {
    expectedVersion: 1,
    presenceRoster: [
      { editorId: 'ed-1', cursorPos: 0, lastSeenAt: '2026-12-21T09:00:00Z' },
      { editorId: ' ed-1 ', cursorPos: 1, lastSeenAt: '2026-12-21T09:00:00Z' },
    ],
  }), /unique editorIds/);
  assert.deepEqual(await repo.getById('fixture', record.id), record);
  assert.equal(await repo.countUsageEvents('fixture'), 1);
});
