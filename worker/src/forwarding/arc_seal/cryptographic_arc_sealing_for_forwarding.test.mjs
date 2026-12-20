import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import {
  ArcSealConflictError,
  ArcSealRepository,
} from './cryptographic_arc_sealing_for_forwarding_adapter.ts';
import { validateCreateArcSealInput } from './cryptographic_arc_sealing_for_forwarding_schema.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f71_cryptographic_arc_sealing_for_forwarding.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F71: validates RFC 8617 ARC seal input and rejects invalid domain/index', () => {
  const valid = validateCreateArcSealInput({
    idempotencyKey: 'arc-key-1',
    messageId: '<msg-1@example.com>',
    arcDomain: 'relay.example.com',
    instanceIndex: 2,
  });
  assert.equal(valid.instanceIndex, 2);
  assert.throws(() => validateCreateArcSealInput({ idempotencyKey: 'arc-key-1', messageId: 'm1', arcDomain: 'bad_domain' }));
  assert.throws(() => validateCreateArcSealInput({ idempotencyKey: 'arc-key-1', messageId: 'm1', arcDomain: 'ok.com', instanceIndex: 99 }));
});

test('R25-F71: D1 repository signs ARC-Seal, logs bad upstream, enforces idempotency and optimistic locking', async () => {
  const db = setupDb();
  const repo = new ArcSealRepository(db, 'test-arc-hmac-secret-key-32bytes');

  const first = await repo.create('t1', {
    idempotencyKey: 'idem-71-1',
    messageId: '<m71@sender.com>',
    arcDomain: 'mx.10minuteremail.com',
    upstreamAuthStatus: 'pass',
  });
  assert.equal(first.idempotentReplay, false);
  assert.equal(first.record.status, 'sealed');
  assert.equal(first.record.arcSealSignature.length, 64);

  const replay = await repo.create('t1', {
    idempotencyKey: 'idem-71-1',
    messageId: '<m71@sender.com>',
    arcDomain: 'mx.10minuteremail.com',
  });
  assert.equal(replay.idempotentReplay, true);
  assert.equal(replay.record.id, first.record.id);

  const badUpstream = await repo.create('t1', {
    idempotencyKey: 'idem-71-2',
    messageId: '<bad@sender.com>',
    arcDomain: 'mx.10minuteremail.com',
    upstreamAuthStatus: 'fail',
  });
  assert.equal(badUpstream.record.status, 'upstream_failed');
  assert.equal(badUpstream.record.chainValidation, 'fail');

  const updated = await repo.update('t1', first.record.id, { expectedVersion: 1, status: 'revoked' });
  assert.equal(updated.version, 2);
  await assert.rejects(() => repo.update('t1', first.record.id, { expectedVersion: 1, status: 'sealed' }), ArcSealConflictError);

  const usage = await repo.getUsage('t1');
  assert.equal(usage.totalSealsIssued, 2);
  assert.equal(usage.totalUpstreamFailuresLogged, 1);
  assert.equal(await repo.delete('t1', first.record.id), true);
  assert.equal((await repo.getUsage('t1')).totalSealsIssued, 2);
});
