import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  validateCreateOtpExtractionInput,
  validateUpdateOtpExtractionInput,
} from './structured_otp_magic_link_extractor_schema.ts';
import {
  OtpExtractionConflictError,
  OtpExtractionNotFoundError,
  OtpExtractorRepository,
} from './structured_otp_magic_link_extractor_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/schema.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(sql);
  return {
    sqlite,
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

test('R25-F44 schema validation enforces bounds, defaults, and update constraints', () => {
  const validDefault = validateCreateOtpExtractionInput({
    idempotencyKey: 'idem-otp-001',
    mailboxAddress: 'Qa-Bot@Example.com',
    rawText: 'Your verification code is 482913.',
  });
  assert.equal(validDefault.ok, true);
  if (validDefault.ok) {
    assert.equal(validDefault.value.mailboxAddress, 'qa-bot@example.com');
    assert.equal(validDefault.value.ttlSeconds, 300);
    assert.equal(validDefault.value.extractorMode, 'deterministic');
  }

  const validCustom = validateCreateOtpExtractionInput({
    idempotencyKey: 'idem-otp-002',
    mailboxAddress: 'ci@example.org',
    rawText: 'OTP 904122',
    ttlSeconds: 120,
    extractorMode: 'regex_fallback',
  });
  assert.equal(validCustom.ok, true);

  // Negative create validation cases
  assert.equal(validateCreateOtpExtractionInput(null).ok, false);
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'abc',
      mailboxAddress: 'qa@example.com',
      rawText: 'OTP 123456',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'a'.repeat(129),
      mailboxAddress: 'qa@example.com',
      rawText: 'OTP 123456',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'idem-bad-email',
      mailboxAddress: 'not-an-email',
      rawText: 'OTP 123456',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'idem-empty-raw',
      mailboxAddress: 'qa@example.com',
      rawText: '   ',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'idem-ttl-low',
      mailboxAddress: 'qa@example.com',
      rawText: 'OTP 123456',
      ttlSeconds: 10,
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'idem-ttl-high',
      mailboxAddress: 'qa@example.com',
      rawText: 'OTP 123456',
      ttlSeconds: 7200,
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOtpExtractionInput({
      idempotencyKey: 'idem-bad-mode',
      mailboxAddress: 'qa@example.com',
      rawText: 'OTP 123456',
      extractorMode: 'magic_ai',
    }).ok,
    false,
  );

  // Update validation
  assert.equal(validateUpdateOtpExtractionInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateOtpExtractionInput({ expectedVersion: 0, status: 'purged' }).ok, false);
  assert.equal(
    validateUpdateOtpExtractionInput({ expectedVersion: 1, status: 'invalid' }).ok,
    false,
  );
  assert.equal(
    validateUpdateOtpExtractionInput({ expectedVersion: 1, otpCode: '12ab' }).ok,
    false,
  );
  assert.equal(
    validateUpdateOtpExtractionInput({ expectedVersion: 1, magicLinkUrl: 'http://insecure.test' })
      .ok,
    false,
  );
  assert.equal(
    validateUpdateOtpExtractionInput({
      expectedVersion: 1,
      otpCode: null,
      magicLinkUrl: 'https://app.example.com/verify?token=abc',
      status: 'expired',
    }).ok,
    true,
  );
});

test('R25-F44 repository extracts OTP and magic link, computes TTL expiry, and never stores rawText', async () => {
  const db = createTestDb();
  const baseNow = Date.parse('2026-12-19T10:00:00.000Z');
  const repo = new OtpExtractorRepository(db, () => baseNow);

  const rawText =
    'Welcome! Your login code: 482913. Or click https://auth.example.com/magic/verify?token=tok_9988.';
  const created = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f44-1',
    mailboxAddress: 'qa@example.com',
    rawText,
    ttlSeconds: 180,
    extractorMode: 'deterministic',
  });

  assert.equal(created.replayed, false);
  assert.equal(created.record.otpCode, '482913');
  assert.equal(
    created.record.magicLinkUrl,
    'https://auth.example.com/magic/verify?token=tok_9988',
  );
  assert.ok(created.record.confidenceBps >= 9000 && created.record.confidenceBps <= 10000);
  assert.equal(created.record.status, 'extracted');
  assert.equal(created.record.version, 1);
  assert.equal(created.record.auditChecksum.length, 64);
  assert.equal(created.record.expiresAt, '2026-12-19T10:03:00.000Z');

  // Verify rawText is never persisted in D1 row
  const rawRow = db.sqlite
    .prepare('SELECT * FROM prod_r25_f44_otp_extractions WHERE id = ?')
    .get(created.record.id);
  assert.equal(JSON.stringify(rawRow).includes('Welcome!'), false);

  // Magic-link only extraction (no OTP)
  const linkOnly = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f44-2',
    mailboxAddress: 'qa@example.com',
    rawText: 'Confirm your account: https://app.example.com/confirm?token=xyz123',
    ttlSeconds: 300,
    extractorMode: 'deterministic',
  });
  assert.equal(linkOnly.record.otpCode, null);
  assert.equal(
    linkOnly.record.magicLinkUrl,
    'https://app.example.com/confirm?token=xyz123',
  );
  assert.ok(linkOnly.record.confidenceBps > 0);
});

test('R25-F44 repository enforces idempotency replay, tenant isolation, optimistic locking, and immutable usage', async () => {
  const db = createTestDb();
  let clock = Date.parse('2026-12-19T12:00:00.000Z');
  const repo = new OtpExtractorRepository(db, () => clock);

  const first = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f44-replay',
    mailboxAddress: 'bot@example.com',
    rawText: 'OTP 904122',
    ttlSeconds: 300,
    extractorMode: 'deterministic',
  });
  assert.equal(first.replayed, false);
  assert.equal(first.record.otpCode, '904122');

  // Idempotency replay
  const replay = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f44-replay',
    mailboxAddress: 'bot@example.com',
    rawText: 'OTP 904122',
    ttlSeconds: 300,
    extractorMode: 'deterministic',
  });
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  // Usage must not double-count on idempotency replay
  const usageBeforeDelete = await repo.getUsage('tenant-a');
  assert.equal(usageBeforeDelete.totalExtractions, 1);
  assert.equal(usageBeforeDelete.totalOtpsFound, 1);

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);
  assert.equal((await repo.getUsage('tenant-b')).totalExtractions, 0);

  // Optimistic locking update
  clock += 5000;
  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'expired',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'expired');
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);

  // Stale expectedVersion conflict (409)
  await assert.rejects(
    () =>
      repo.update('tenant-a', first.record.id, {
        expectedVersion: 1,
        status: 'purged',
      }),
    OtpExtractionConflictError,
  );

  // Cross-tenant delete fails
  await assert.rejects(
    () => repo.delete('tenant-b', first.record.id),
    OtpExtractionNotFoundError,
  );

  // Delete removes record but preserves immutable usage
  await repo.delete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(
    () => repo.delete('tenant-a', first.record.id),
    OtpExtractionNotFoundError,
  );

  const usageAfterDelete = await repo.getUsage('tenant-a');
  assert.equal(usageAfterDelete.totalExtractions, 1);
  assert.equal(usageAfterDelete.totalOtpsFound, 1);
});
