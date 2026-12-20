import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { UnsubKillConflictError, UnsubKillRepository } from './rfc_8058_one_click_unsub_alias_kill_switch_adapter.ts';
import { validateCreateUnsubKillInput } from './rfc_8058_one_click_unsub_alias_kill_switch_schema.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f72_rfc_8058_1_click_unsub_alias_kill_switch.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F72: enforces https RFC 8058 URL and SMTP 550/554 reject code', () => {
  const v = validateCreateUnsubKillInput({
    idempotencyKey: 'kill-1',
    aliasAddress: 'promo@10min.test',
    listUnsubscribeUrl: 'https://sender.example.com/unsub?id=1',
  });
  assert.equal(v.smtpRejectCode, 550);
  assert.throws(() => validateCreateUnsubKillInput({
    idempotencyKey: 'kill-1',
    aliasAddress: 'promo@10min.test',
    listUnsubscribeUrl: 'http://insecure.example.com/unsub',
  }));
});

test('R25-F72: kills alias with 30d soft-restore window and tracks restore count', async () => {
  const db = setupDb();
  const repo = new UnsubKillRepository(db);
  const res = await repo.create('t1', {
    idempotencyKey: 'idem-72-1',
    aliasAddress: 'spam@10min.test',
    listUnsubscribeUrl: 'https://list.example.com/one-click',
  });
  assert.equal(res.record.status, 'killed');
  assert.equal(res.record.smtpRejectCode, 550);

  const restored = await repo.update('t1', res.record.id, { expectedVersion: 1, status: 'restored' });
  assert.equal(restored.status, 'restored');
  assert.equal((await repo.getUsage('t1')).totalAliasesRestored, 1);

  await assert.rejects(() => repo.update('t1', res.record.id, { expectedVersion: 1, status: 'killed' }), UnsubKillConflictError);
});
