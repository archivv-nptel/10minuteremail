import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  BrandedEmailConflictError,
  BrandedEmailNotFoundError,
  BrandedEmailRepository,
  signReplyPipeToken,
  verifyReplyPipeToken,
} from './r25_branded_email_edge_inbound_reply_pipe_adapter.ts';
import {
  validateCreateBrandedEmailInput,
  validateUpdateBrandedEmailInput,
} from './r25_branded_email_edge_inbound_reply_pipe_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f26_r25_branded_email_edge_inbound_reply_pipe.sql', import.meta.url),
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

test('R25-F26 schema validation positive and negative cases', () => {
  const valid = validateCreateBrandedEmailInput({
    brandedDomain: 'MAIL.EXAMPLE.COM',
    fromAddress: 'alerts@mail.example.com',
    toAddress: 'user@customer.org',
    subject: 'Welcome to Branded Edge',
  });
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.equal(valid.value.brandedDomain, 'mail.example.com');
    assert.equal(valid.value.dkimSelector, 's1');
    assert.equal(valid.value.mtaStsMode, 'enforce');
  }

  // Subdomain of brandedDomain is allowed
  const validSubdomain = validateCreateBrandedEmailInput({
    brandedDomain: 'example.com',
    fromAddress: 'noreply@transactional.example.com',
    toAddress: 'recipient@example.org',
    subject: 'Subdomain send',
    dkimSelector: 'edge2026',
    mtaStsMode: 'testing',
  });
  assert.equal(validSubdomain.ok, true);

  // Domain mismatch rejected
  assert.equal(
    validateCreateBrandedEmailInput({
      brandedDomain: 'example.com',
      fromAddress: 'spoof@other.org',
      toAddress: 'user@customer.org',
      subject: 'Bad sender domain',
    }).ok,
    false,
  );

  // Invalid domain rejected
  assert.equal(
    validateCreateBrandedEmailInput({
      brandedDomain: 'not_a_domain',
      fromAddress: 'a@not_a_domain',
      toAddress: 'user@customer.org',
      subject: 'Invalid domain',
    }).ok,
    false,
  );

  // Header injection (CRLF) in subject rejected
  assert.equal(
    validateCreateBrandedEmailInput({
      brandedDomain: 'example.com',
      fromAddress: 'a@example.com',
      toAddress: 'user@customer.org',
      subject: 'Hello\r\nBcc: evil@attacker.com',
    }).ok,
    false,
  );

  // Invalid MTA-STS mode rejected
  assert.equal(
    validateCreateBrandedEmailInput({
      brandedDomain: 'example.com',
      fromAddress: 'a@example.com',
      toAddress: 'user@customer.org',
      subject: 'Bad mode',
      mtaStsMode: 'strict',
    }).ok,
    false,
  );

  // Update requires expectedVersion >= 1 and at least one mutable field
  assert.equal(validateUpdateBrandedEmailInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateBrandedEmailInput({ expectedVersion: 0, status: 'dispatched' }).ok, false);
  assert.equal(validateUpdateBrandedEmailInput({ expectedVersion: 2, status: 'dispatched' }).ok, true);
  assert.equal(validateUpdateBrandedEmailInput({ expectedVersion: 2, mtaStsMode: 'none' }).ok, true);
  assert.equal(validateUpdateBrandedEmailInput({ expectedVersion: 2, subject: 'Bad\nSubject' }).ok, false);
});

test('R25-F26 signed reply-pipe token verification and tamper rejection', async () => {
  const secret = 'test-f26-reply-pipe-secret-123456';
  const token = await signReplyPipeToken('tenant-a', 'del-001', secret);
  assert.ok(token.startsWith('rp1.'));

  assert.equal(await verifyReplyPipeToken(token, 'tenant-a', 'del-001', secret), true);
  // Wrong tenant
  assert.equal(await verifyReplyPipeToken(token, 'tenant-b', 'del-001', secret), false);
  // Wrong deliveryId
  assert.equal(await verifyReplyPipeToken(token, 'tenant-a', 'del-002', secret), false);
  // Wrong secret
  assert.equal(await verifyReplyPipeToken(token, 'tenant-a', 'del-001', 'wrong-secret-999999'), false);
  // Tampered signature byte
  const lastChar = token.endsWith('0') ? '1' : '0';
  const tampered = `${token.slice(0, -1)}${lastChar}`;
  assert.equal(await verifyReplyPipeToken(tampered, 'tenant-a', 'del-001', secret), false);
  // Malformed prefix
  assert.equal(await verifyReplyPipeToken(`bad.${token.slice(4)}`, 'tenant-a', 'del-001', secret), false);
});

test('R25-F26 repository enforces idempotency replay, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createSqliteD1();
  const secret = 'test-f26-signing-secret-abcdef';
  const repo = new BrandedEmailRepository(db, secret);

  const created = await repo.create(
    'tenant-a',
    {
      brandedDomain: 'mail.acme.test',
      fromAddress: 'support@mail.acme.test',
      toAddress: 'buyer@client.test',
      subject: 'Invoice #1042',
      dkimSelector: 's1',
      mtaStsMode: 'enforce',
    },
    'idem-f26-1',
  );
  assert.equal(created.replayed, false);
  assert.equal(created.record.status, 'queued');
  assert.equal(created.record.version, 1);
  assert.ok(created.latencyMs >= 0);
  assert.equal(
    await verifyReplyPipeToken(created.record.replyPipeToken, 'tenant-a', created.record.id, secret),
    true,
  );

  // Idempotency replay returns the same record
  const replayed = await repo.create(
    'tenant-a',
    {
      brandedDomain: 'mail.acme.test',
      fromAddress: 'support@mail.acme.test',
      toAddress: 'other@client.test',
      subject: 'Should replay original',
      dkimSelector: 's1',
      mtaStsMode: 'none',
    },
    'idem-f26-1',
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.record.id, created.record.id);
  assert.equal(replayed.record.toAddress, 'buyer@client.test');

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', created.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  // Optimistic locking update
  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    status: 'dispatched',
    mtaStsMode: 'testing',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'dispatched');
  assert.equal(updated.mtaStsMode, 'testing');
  assert.notEqual(updated.auditChecksum, created.record.auditChecksum);
  assert.notEqual(updated.deliveryHmac, created.record.deliveryHmac);

  // Stale version conflict -> 409 BrandedEmailConflictError
  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'bounced' }),
    BrandedEmailConflictError,
  );

  // Missing record on another tenant throws NotFound
  await assert.rejects(
    () => repo.update('tenant-b', created.record.id, { expectedVersion: 2, status: 'bounced' }),
    BrandedEmailNotFoundError,
  );

  // Soft delete preserves immutable usage ledger
  const usageBefore = await repo.countUsageEvents('tenant-a');
  await repo.softDelete('tenant-a', created.record.id);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  assert.equal((await repo.list('tenant-a')).length, 0);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBefore + 1);

  // Second soft delete throws NotFound
  await assert.rejects(() => repo.softDelete('tenant-a', created.record.id), BrandedEmailNotFoundError);
});
