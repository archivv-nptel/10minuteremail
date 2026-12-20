import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { OpenWeightModelRegistryRepository } from './open_weight_ai_model_research_adapter.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f79_open_weight_ai_model_research.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F79: approves Apache-2.0 Qwen3.5-0.8B and quarantines Llama Prompt Guard 2 / MaaS traps', async () => {
  const db = setupDb();
  const repo = new OpenWeightModelRegistryRepository(db);
  const ok = await repo.create('t1', { idempotencyKey: 'm-1', modelId: 'Qwen3.5-0.8B', weightLicense: 'Apache-2.0', comboTier: 'budget_edge' });
  assert.equal(ok.record.status, 'approved');
  assert.equal(ok.record.costPer1mEmailsUsd, 0.15);

  const trap = await repo.create('t1', { idempotencyKey: 'm-2', modelId: 'Llama Prompt Guard 2', weightLicense: 'Custom-Meta' });
  assert.equal(trap.record.status, 'quarantined');
  assert.equal(trap.record.licenseApproved, false);
  assert.equal((await repo.getUsage('t1')).totalQuarantined, 1);
});
