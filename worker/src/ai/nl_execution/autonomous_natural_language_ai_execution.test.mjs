import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { NlExecutionRepository } from './autonomous_natural_language_ai_execution_adapter.ts';
import { validateCreateNlExecutionInput } from './autonomous_natural_language_ai_execution_schema.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f80_autonomous_natural_language_ai_execution.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F80: enforces R38 $0.01 cap and strictTtlPurge, and gates CRM forwarding behind HITL', async () => {
  assert.throws(() => validateCreateNlExecutionInput({ idempotencyKey: 'nl-0', promptSummary: 'Mint 50 test inboxes', maxLlmUsdPerMsg: 0.05 }));
  assert.throws(() => validateCreateNlExecutionInput({ idempotencyKey: 'nl-0', promptSummary: 'Mint 50 test inboxes', strictTtlPurge: false }));

  const db = setupDb();
  const repo = new NlExecutionRepository(db);
  const crm = await repo.create('t1', { idempotencyKey: 'nl-1', promptSummary: 'Extract buyer intent JSON and push to prod CRM lead' });
  assert.equal(crm.record.status, 'awaiting_hitl');
  assert.equal(crm.record.hitlRequired, true);

  const approved = await repo.update('t1', crm.record.id, { expectedVersion: 1, action: 'approve_hitl' });
  assert.equal(approved.status, 'executed');
  assert.equal(approved.hitlApproved, true);
});
