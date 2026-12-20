import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  buildBoundedReactGraph,
  validateCreateAgentRunInput,
  validateUpdateAgentRunInput,
} from './self_optimizing_autonomous_domain_agent_v2_schema.ts';
import {
  AgentRunConflictError,
  AgentRunNotFoundError,
  AgentRunRepository,
} from './self_optimizing_autonomous_domain_agent_v2_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(new URL('../../../../db/migrations/r25-f35_self_optimizing_autonomous_domain_agent_v2.sql', import.meta.url), 'utf8');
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

test('R25-F35 schema validation and bounded ReAct plan-execute graph', () => {
  const good = validateCreateAgentRunInput({
    objective: 'Audit DKIM rotation across tenant domains',
    maxSteps: 4,
    allowedTools: ['dns_lookup', 'dkim_rotate'],
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    const graph = buildBoundedReactGraph(good.value.objective, good.value.allowedTools, good.value.maxSteps ?? 4);
    assert.equal(graph.length, 4);
    assert.equal(graph[0].phase, 'plan');
    assert.equal(graph[3].phase, 'reflect');
    assert.equal(graph.every((n) => n.guardrailPassed), true);
  }

  const bad = validateCreateAgentRunInput({ objective: 'no', maxSteps: 99, allowedTools: [] });
  assert.equal(bad.ok, false);

  const badUpd = validateUpdateAgentRunInput({ expectedVersion: 0 });
  assert.equal(badUpd.ok, false);
});

test('R25-F35 repository enforces idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new AgentRunRepository(db, 'test-agent-secret-35');

  const first = await repo.create(
    'tenant-a',
    { objective: 'Optimize mailbox routing latencies', maxSteps: 4, allowedTools: ['route_inspect', 'cache_tune'] },
    'idem-f35-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.stateGraph.length, 4);
  assert.equal(first.record.auditChecksum.length, 64);

  const replay = await repo.create(
    'tenant-a',
    { objective: 'Optimize mailbox routing latencies', maxSteps: 4, allowedTools: ['route_inspect', 'cache_tune'] },
    'idem-f35-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'executing',
    additionalTools: ['slo_verify'],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'executing');
  assert.ok(updated.allowedTools.includes('slo_verify'));

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'halted' }),
    AgentRunConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), AgentRunNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
});
