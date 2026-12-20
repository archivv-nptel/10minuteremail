import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { EdgeMxCostRouterRepository } from './autonomous_edge_mx_upstream_cost_router_adapter.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f78_autonomous_edge_mx_upstream_cost_router.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F78: routes to lowest-cost direct_edge when healthy and fails over to aws_ses <10s when degraded', async () => {
  const db = setupDb();
  const repo = new EdgeMxCostRouterRepository(db);
  const ok = await repo.create('t1', { idempotencyKey: 'mx-1', region: 'US-EAST', dkimKeyId: 'dkim-tenant-1', primaryHealthScore: 98 });
  assert.equal(ok.record.selectedProvider, 'direct_edge');
  assert.equal(ok.record.estCostPer1kUsd, 0.05);

  const fail = await repo.create('t1', { idempotencyKey: 'mx-2', region: 'EU', dkimKeyId: 'dkim-tenant-1', primaryHealthScore: 40 });
  assert.equal(fail.record.status, 'failed_over');
  assert.equal(fail.record.selectedProvider, 'aws_ses');
  assert.ok(fail.record.failoverMs < 10_000);
});
