import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  validateCreateReverseAliasInput,
  validateUpdateReverseAliasInput,
} from './reverse_alias_outbound_reply_masking_schema.ts';
import {
  ReverseAliasConflictError,
  ReverseAliasNotFoundError,
  ReverseAliasRepository,
  verifyReverseTokenHmac,
} from './reverse_alias_outbound_reply_masking_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const baseSchema = fs.readFileSync(
    new URL('../../../../db/schema.sql', import.meta.url),
    'utf8',
  );
  const batch9Schema = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f42_reverse_alias_outbound_reply_masking.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(baseSchema);
  sqlite.exec(batch9Schema);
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

test('R25-F42 schema validation enforces emails, idempotencyKey bounds, defaults, and update rules', () => {
  const created = validateCreateReverseAliasInput({
    idempotencyKey: 'idem-r25-f42-001',
    aliasAddress: 'Alias.One@Example.com',
    targetRecipient: 'Support@Vendor.io',
  });
  assert.equal(created.ok, true);
  assert.equal(created.value.aliasAddress, 'alias.one@example.com');
  assert.equal(created.value.targetRecipient, 'support@vendor.io');
  assert.equal(created.value.preserveMessageId, true);
  assert.equal(created.value.stripReceivedHeaders, true);
  assert.equal(created.value.dmarcArcPolicy, 'strict');

  assert.equal(
    validateCreateReverseAliasInput({
      idempotencyKey: 'ab',
      aliasAddress: 'alias@example.com',
      targetRecipient: 'dest@vendor.io',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateReverseAliasInput({
      idempotencyKey: 'idem-valid-1',
      aliasAddress: 'not-an-email',
      targetRecipient: 'dest@vendor.io',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateReverseAliasInput({
      idempotencyKey: 'idem-valid-2',
      aliasAddress: 'alias@example.com',
      targetRecipient: 'dest@vendor.io',
      dmarcArcPolicy: 'none',
    }).ok,
    false,
  );

  assert.equal(validateUpdateReverseAliasInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateReverseAliasInput({ expectedVersion: 0, status: 'revoked' }).ok, false);
  const validUpdate = validateUpdateReverseAliasInput({
    expectedVersion: 1,
    dmarcArcPolicy: 'relaxed',
    stripReceivedHeaders: false,
    status: 'revoked',
  });
  assert.equal(validUpdate.ok, true);
});

test('R25-F42 rejects empty HMAC secret with no fallback', () => {
  const db = createTestDb();
  assert.throws(() => new ReverseAliasRepository(db, ''));
  assert.throws(() => new ReverseAliasRepository(db, '   '));
});

test('R25-F42 create, idempotency replay, HMAC verification, tenant isolation, header masking, optimistic locking, and immutable usage', async () => {
  const db = createTestDb();
  const secret = 'test-reverse-alias-hmac-secret-42';
  let tick = 1_766_140_000_000;
  const repo = new ReverseAliasRepository(db, secret, () => (tick += 1000));

  const first = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f42-1',
    aliasAddress: 'mask.alpha@privacy.dev',
    targetRecipient: 'reply@example.org',
    preserveMessageId: true,
    stripReceivedHeaders: true,
    dmarcArcPolicy: 'strict',
  });
  assert.equal(first.replayed, false);
  assert.equal(first.record.version, 1);
  assert.equal(first.record.status, 'active');
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.reverseTokenHmac.length, 64);

  // Constant-time HMAC verification
  const payload = `tenant-a:${first.record.id}:mask.alpha@privacy.dev:reply@example.org`;
  assert.equal(
    await verifyReverseTokenHmac(secret, payload, first.record.reverseTokenHmac),
    true,
  );
  assert.equal(
    await verifyReverseTokenHmac(secret, payload, '0'.repeat(64)),
    false,
  );
  assert.equal(
    await verifyReverseTokenHmac('wrong-secret', payload, first.record.reverseTokenHmac),
    false,
  );

  // Idempotency replay
  const replay = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f42-1',
    aliasAddress: 'mask.alpha@privacy.dev',
    targetRecipient: 'reply@example.org',
    preserveMessageId: true,
    stripReceivedHeaders: true,
    dmarcArcPolicy: 'strict',
  });
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);
  await assert.rejects(
    () => repo.maskOutboundHeaders('tenant-b', first.record.id, { From: 'real@user.com' }),
    ReverseAliasNotFoundError,
  );

  // Header stripping while preserving Message-ID and rewriting From
  const masked = await repo.maskOutboundHeaders('tenant-a', first.record.id, {
    From: 'real.sender@corp.local',
    To: 'reply@example.org',
    'Message-ID': '<msg-123@corp.local>',
    Received: 'from [10.0.0.5] by smtp.corp.local',
    'X-Originating-IP': '203.0.113.10',
    'Return-Path': '<real.sender@corp.local>',
    Subject: 'Re: Inquiry',
  });
  assert.equal(masked.headers.From, 'mask.alpha@privacy.dev');
  assert.equal(masked.headers['Message-ID'], '<msg-123@corp.local>');
  assert.equal(masked.headers.Subject, 'Re: Inquiry');
  assert.equal(masked.headers.Received, undefined);
  assert.equal(masked.headers['X-Originating-IP'], undefined);
  assert.equal(masked.headers['Return-Path'], undefined);
  assert.deepEqual(masked.strippedHeaders.sort(), [
    'Received',
    'Return-Path',
    'X-Originating-IP',
  ]);
  assert.equal(masked.dmarcArcPolicy, 'strict');
  assert.equal(masked.reverseTokenHmac, first.record.reverseTokenHmac);

  const usageBeforeDelete = await repo.getUsage('tenant-a');
  assert.equal(usageBeforeDelete.totalMaskedReplies, 1);
  assert.equal(usageBeforeDelete.totalHeadersStripped, 3);
  assert.equal((await repo.getUsage('tenant-b')).totalMaskedReplies, 0);

  // Optimistic locking update and conflict
  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    dmarcArcPolicy: 'relaxed',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.dmarcArcPolicy, 'relaxed');

  await assert.rejects(
    () =>
      repo.update('tenant-a', first.record.id, {
        expectedVersion: 1,
        status: 'revoked',
      }),
    ReverseAliasConflictError,
  );

  // Delete preserves immutable usage ledger
  await repo.delete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(
    () => repo.delete('tenant-a', first.record.id),
    ReverseAliasNotFoundError,
  );

  const usageAfterDelete = await repo.getUsage('tenant-a');
  assert.equal(usageAfterDelete.totalMaskedReplies, 1);
  assert.equal(usageAfterDelete.totalHeadersStripped, 3);
});
