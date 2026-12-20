import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { WebhookDeliveryConflictError, WebhookFanoutRepository } from './high_throughput_webhook_fan_out_dlq_adapter.ts';
import { validateCreateWebhookDeliveryInput } from './high_throughput_webhook_fan_out_dlq_schema.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f73_high_throughput_webhook_fan_out_dlq.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F73: enforces HTTPS target and 5000ms slow-receiver timeout ceiling', () => {
  assert.throws(() => validateCreateWebhookDeliveryInput({
    idempotencyKey: 'wh-1',
    targetUrl: 'http://insecure.test/hook',
    payloadJson: '{}',
  }));
  assert.throws(() => validateCreateWebhookDeliveryInput({
    idempotencyKey: 'wh-1',
    targetUrl: 'https://ok.test/hook',
    payloadJson: '{}',
    timeoutMs: 10000,
  }));
});

test('R25-F73: signs HMAC-SHA256 payload, routes failures to 14-day DLQ, and replays cleanly', async () => {
  const db = setupDb();
  const repo = new WebhookFanoutRepository(db, 'webhook-signing-secret-32bytes');
  const dlq = await repo.create('t1', {
    idempotencyKey: 'idem-73-1',
    targetUrl: 'https://hooks.customer.test/mail',
    payloadJson: '{"subject":"OTP 123456"}',
    simulateDownstreamFailure: true,
  });
  assert.equal(dlq.record.status, 'dlq');
  assert.equal(dlq.record.hmacSignature.length, 64);

  const replayed = await repo.update('t1', dlq.record.id, { expectedVersion: 1, action: 'replay' });
  assert.equal(replayed.status, 'replayed');
  assert.equal(replayed.attemptCount, 4);
  assert.equal((await repo.getUsage('t1')).totalDlqReplays, 1);

  await assert.rejects(() => repo.update('t1', dlq.record.id, { expectedVersion: 1, action: 'expire' }), WebhookDeliveryConflictError);
});
