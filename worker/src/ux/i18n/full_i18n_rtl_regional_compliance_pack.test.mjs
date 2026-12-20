import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  detectTextDirection,
  extractIcuPlaceholders,
  validateCreateI18nBundleInput,
  validateUpdateI18nBundleInput,
} from './full_i18n_rtl_regional_compliance_pack_schema.ts';
import {
  I18nBundleConflictError,
  I18nBundleNotFoundError,
  I18nBundleRepository,
} from './full_i18n_rtl_regional_compliance_pack_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(new URL('../../../../db/migrations/r25-f33_full_i18n_rtl_regional_compliance_pack.sql', import.meta.url), 'utf8');
  sqlite.exec(sql);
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

test('R25-F33 schema validation, RTL detection, and ICU placeholder extraction', () => {
  assert.equal(detectTextDirection('ar-SA'), 'rtl');
  assert.equal(detectTextDirection('he-IL'), 'rtl');
  assert.equal(detectTextDirection('fa-IR'), 'rtl');
  assert.equal(detectTextDirection('ur-PK'), 'rtl');
  assert.equal(detectTextDirection('en-US'), 'ltr');
  assert.equal(detectTextDirection('fr-FR'), 'ltr');

  const placeholders = extractIcuPlaceholders({
    greeting: 'Hello {userName}, you have {count} messages from {sender}.',
    summary: '{count} unread for {userName}',
    plain: 'No tokens here',
  });
  assert.deepEqual(placeholders, ['{count}', '{sender}', '{userName}']);

  const good = validateCreateI18nBundleInput({
    locale: 'ar-SA',
    complianceRegion: 'DPDP_IN',
    messages: { 'mail.welcome': 'مرحبا {userName}' },
  });
  assert.equal(good.ok, true);

  const badLocale = validateCreateI18nBundleInput({
    locale: 'invalid locale!',
    complianceRegion: 'GDPR_EU',
    messages: { ok: 'yes' },
  });
  assert.equal(badLocale.ok, false);

  const badRegion = validateCreateI18nBundleInput({
    locale: 'en-US',
    complianceRegion: 'UNKNOWN_REGION',
    messages: { ok: 'yes' },
  });
  assert.equal(badRegion.ok, false);

  const badMessages = validateCreateI18nBundleInput({
    locale: 'en-US',
    complianceRegion: 'GLOBAL',
    messages: {},
  });
  assert.equal(badMessages.ok, false);

  const badUpd = validateUpdateI18nBundleInput({ expectedVersion: 0 });
  assert.equal(badUpd.ok, false);

  const emptyUpd = validateUpdateI18nBundleInput({ expectedVersion: 1 });
  assert.equal(emptyUpd.ok, false);

  const goodUpd = validateUpdateI18nBundleInput({ expectedVersion: 1, status: 'draft' });
  assert.equal(goodUpd.ok, true);
});

test('R25-F33 repository enforces 15KB SLA flag, idempotency, tenant isolation, optimistic locking, and usage ledger', async () => {
  const db = createTestDb();
  const repo = new I18nBundleRepository(db, 'test-i18n-secret-33');

  const first = await repo.create(
    'tenant-a',
    {
      locale: 'he-IL',
      complianceRegion: 'GDPR_EU',
      messages: {
        'inbox.greeting': 'Shalom {userName}, {unreadCount} unread',
        'inbox.empty': 'No messages',
      },
    },
    'idem-f33-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.textDirection, 'rtl');
  assert.deepEqual(first.record.icuPlaceholders, ['{unreadCount}', '{userName}']);
  assert.equal(first.record.meetsSizeSla, true);
  assert.ok(first.record.estimatedGzipBytes <= 15360);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.bundleHmac.length, 64);

  const replay = await repo.create(
    'tenant-a',
    {
      locale: 'he-IL',
      complianceRegion: 'GDPR_EU',
      messages: { 'inbox.greeting': 'Shalom {userName}, {unreadCount} unread' },
    },
    'idem-f33-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'draft',
    messages: {
      'inbox.greeting': 'Shalom {userName}, {totalCount} total',
    },
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'draft');
  assert.deepEqual(updated.icuPlaceholders, ['{totalCount}', '{userName}']);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'archived' }),
    I18nBundleConflictError,
  );

  const oversizedMessages = {};
  let seed = 0x1337c0de;
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
  for (let i = 0; i < 40; i += 1) {
    let chunk = '';
    for (let j = 0; j < 700; j += 1) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      chunk += alphabet[(seed >>> 26) & 63];
    }
    oversizedMessages[`bulk.key_${i}`] = chunk;
  }
  const oversized = await repo.create('tenant-a', {
    locale: 'en-US',
    complianceRegion: 'CCPA_US',
    messages: oversizedMessages,
  });
  assert.equal(oversized.record.textDirection, 'ltr');
  assert.equal(oversized.record.meetsSizeSla, false);
  assert.ok(oversized.record.estimatedGzipBytes > 15360);

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), I18nBundleNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 5);
});
