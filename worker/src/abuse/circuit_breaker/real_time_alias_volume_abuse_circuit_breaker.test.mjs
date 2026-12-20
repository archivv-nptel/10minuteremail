import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { AbuseCircuitBreakerRepository } from './real_time_alias_volume_abuse_circuit_breaker_adapter.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f76_real_time_alias_volume_abuse_circuit_breaker.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F76: auto-suspends compromised key on bounce spike and permits burst_credit tier', async () => {
  const db = setupDb();
  const repo = new AbuseCircuitBreakerRepository(db);
  const bad = await repo.create('t1', { idempotencyKey: 'ab-1', apiKeyFingerprint: 'fp_deadbeef', messagesPerMin: 500, bounceRateBps: 750 });
  assert.equal(bad.record.status, 'suspended');
  assert.equal(bad.record.autoSuspended, true);

  const burst = await repo.create('t1', { idempotencyKey: 'ab-2', apiKeyFingerprint: 'fp_legit99', messagesPerMin: 450, bounceRateBps: 20, burstCreditTier: 'burst_credit' });
  assert.equal(burst.record.status, 'healthy');
  assert.equal((await repo.getUsage('t1')).totalKeysSuspended, 1);
});
