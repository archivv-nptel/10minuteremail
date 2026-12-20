import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  GraphIndexConflictError,
  GraphIndexNotFoundError,
  GraphIndexRepository,
  queryTwoHopContext,
} from './r42_lightrag_multi_hop_context_enrichment_adapter.ts';
import {
  validateCreateGraphIndexInput,
  validateQueryTwoHopInput,
  validateUpdateGraphIndexInput,
} from './r42_lightrag_multi_hop_context_enrichment_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f28_r42_lightrag_multi_hop_context_enrichment.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(ddl);
  return {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(sql).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(sql).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(sql).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F28 schema validation positive and negative cases', () => {
  const validCreate = validateCreateGraphIndexInput({
    corpusKey: 'inbox-q4-2026',
    entities: [
      { id: 'ent-a', label: 'Alice', type: 'person' },
      { id: 'ent-b', label: 'Project Apollo', type: 'project' },
    ],
    edges: [{ source: 'ent-a', target: 'ent-b', relation: 'leads', weight: 0.9 }],
  });
  assert.equal(validCreate.ok, true);

  assert.equal(
    validateCreateGraphIndexInput({
      corpusKey: '',
      entities: [{ id: 'ent-a', label: 'Alice', type: 'person' }],
      edges: [],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateGraphIndexInput({
      corpusKey: 'corpus-1',
      entities: [],
      edges: [],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateGraphIndexInput({
      corpusKey: 'corpus-1',
      entities: [{ id: 'ent-a', label: 'Alice', type: 'person' }],
      edges: [{ source: 'ent-a', target: 'ent-b', relation: 'knows', weight: 0 }],
    }).ok,
    false,
  );

  assert.equal(validateUpdateGraphIndexInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateGraphIndexInput({ expectedVersion: 0, status: 'stale' }).ok, false);
  assert.equal(validateUpdateGraphIndexInput({ expectedVersion: 1, status: 'unknown' }).ok, false);
  assert.equal(validateUpdateGraphIndexInput({ expectedVersion: 1, status: 'stale' }).ok, true);

  const validQuery = validateQueryTwoHopInput({ seedEntityId: 'ent-a' });
  assert.equal(validQuery.ok, true);
  if (validQuery.ok) {
    assert.equal(validQuery.value.maxHops, 2);
  }
  assert.equal(validateQueryTwoHopInput({ seedEntityId: '', maxHops: 2 }).ok, false);
  assert.equal(validateQueryTwoHopInput({ seedEntityId: 'ent-a', maxHops: 3 }).ok, false);
  assert.equal(validateQueryTwoHopInput({ seedEntityId: 'ent-a', maxHops: 0 }).ok, false);
});

test('R25-F28 2-hop BFS traversal is deterministic and respects maxHops', () => {
  const sampleRecord = {
    id: 'g-1',
    tenantId: 'tenant-a',
    idempotencyKey: null,
    corpusKey: 'knowledge-graph',
    entities: [
      { id: 'n0', label: 'Seed', type: 'topic' },
      { id: 'n1', label: 'Hop1-A', type: 'person' },
      { id: 'n2', label: 'Hop1-B', type: 'org' },
      { id: 'n3', label: 'Hop2', type: 'doc' },
      { id: 'n4', label: 'Hop3', type: 'doc' },
    ],
    edges: [
      { source: 'n0', target: 'n2', relation: 'mentions', weight: 1.0 },
      { source: 'n0', target: 'n1', relation: 'authored_by', weight: 0.8 },
      { source: 'n1', target: 'n3', relation: 'cites', weight: 0.6 },
      { source: 'n3', target: 'n4', relation: 'references', weight: 0.9 },
    ],
    entityCount: 5,
    edgeCount: 4,
    queryP95Ms: 12.5,
    status: 'indexed',
    auditChecksum: 'abc',
    graphHmac: 'def',
    version: 1,
    createdAt: '2026-12-19T00:00:00.000Z',
    updatedAt: '2026-12-19T00:00:00.000Z',
    deletedAt: null,
  };

  const oneHop = queryTwoHopContext(sampleRecord, 'n0', 1);
  assert.deepEqual(oneHop.reachedEntityIds, ['n0', 'n1', 'n2']);
  assert.equal(oneHop.traversedEdges.length, 2);
  assert.equal(oneHop.score, 1.8);

  const twoHop = queryTwoHopContext(sampleRecord, 'n0', 2);
  assert.deepEqual(twoHop.reachedEntityIds, ['n0', 'n1', 'n2', 'n3']);
  assert.equal(twoHop.traversedEdges.length, 3);
  assert.equal(twoHop.score, 2.1);

  const missing = queryTwoHopContext(sampleRecord, 'nonexistent', 2);
  assert.deepEqual(missing.reachedEntityIds, []);
  assert.deepEqual(missing.traversedEdges, []);
  assert.equal(missing.score, 0);
});

test('R25-F28 repository enforces idempotency, incremental merge, isolation, optimistic locking, and usage ledger', async () => {
  const db = createSqliteD1();
  const repo = new GraphIndexRepository(db, 'test-f28-signing-secret-123456');

  const created = await repo.create(
    'tenant-a',
    {
      corpusKey: 'mail-graph-v1',
      entities: [
        { id: 'u1', label: 'Alice', type: 'person' },
        { id: 'p1', label: 'Alpha', type: 'project' },
      ],
      edges: [{ source: 'u1', target: 'p1', relation: 'owns', weight: 1.0 }],
    },
    'idem-f28-1',
  );
  assert.equal(created.replayed, false);
  assert.equal(created.record.entityCount, 2);
  assert.equal(created.record.edgeCount, 1);
  assert.equal(created.record.status, 'indexed');
  assert.equal(created.record.version, 1);
  assert.match(created.record.auditChecksum, /^[0-9a-f]{64}$/);
  assert.match(created.record.graphHmac, /^[0-9a-f]{64}$/);

  const replayed = await repo.create(
    'tenant-a',
    {
      corpusKey: 'different-corpus',
      entities: [{ id: 'u9', label: 'Ignored', type: 'person' }],
      edges: [],
    },
    'idem-f28-1',
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.record.id, created.record.id);
  assert.equal(replayed.record.corpusKey, 'mail-graph-v1');

  assert.equal(await repo.getById('tenant-b', created.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    entities: [
      { id: 'u1', label: 'Alice Smith', type: 'person' },
      { id: 'd1', label: 'Spec Doc', type: 'document' },
    ],
    edges: [{ source: 'p1', target: 'd1', relation: 'contains', weight: 0.8 }],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.entityCount, 3);
  assert.equal(updated.edgeCount, 2);
  assert.equal(updated.entities.find((e) => e.id === 'u1')?.label, 'Alice Smith');
  assert.ok(updated.entities.some((e) => e.id === 'p1'));
  assert.notEqual(updated.auditChecksum, created.record.auditChecksum);
  assert.notEqual(updated.graphHmac, created.record.graphHmac);

  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'stale' }),
    GraphIndexConflictError,
  );

  const hopResult = await repo.queryHops('tenant-a', created.record.id, {
    seedEntityId: 'u1',
    maxHops: 2,
  });
  assert.deepEqual(hopResult.reachedEntityIds, ['u1', 'p1', 'd1']);
  assert.equal(hopResult.traversedEdges.length, 2);
  assert.equal(hopResult.score, 1.4);

  await assert.rejects(
    () => repo.queryHops('tenant-b', created.record.id, { seedEntityId: 'u1', maxHops: 2 }),
    GraphIndexNotFoundError,
  );

  const usageBeforeDelete = await repo.countUsageEvents('tenant-a');
  assert.equal(usageBeforeDelete, 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);

  await repo.softDelete('tenant-a', created.record.id);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBeforeDelete + 1);
  await assert.rejects(() => repo.softDelete('tenant-a', created.record.id), GraphIndexNotFoundError);
});
