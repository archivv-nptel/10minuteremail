import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  validateCreateBreachAlertInput,
  validateUpdateBreachAlertInput,
} from './leak_attribution_alias_breach_radar_schema.ts';
import {
  BreachAlertConflictError,
  BreachAlertNotFoundError,
  BreachRadarRepository,
} from './leak_attribution_alias_breach_radar_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const baseSql = fs.readFileSync(
    new URL('../../../../db/schema.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(baseSql);

  const batch9SqlPath = new URL('../../../../db/migrations/r25-f43_leak_attribution_alias_breach_radar.sql', import.meta.url);
  if (fs.existsSync(batch9SqlPath)) {
    sqlite.exec(fs.readFileSync(batch9SqlPath, 'utf8'));
  }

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

test('R25-F43 schema validation checks idempotency, email, domains, and update fields', () => {
  const okCreate = validateCreateBreachAlertInput({
    idempotencyKey: 'idem-f43-valid',
    aliasAddress: 'Shop.Alias@Example.COM',
    boundDomain: 'ACME.COM',
    observedSenderDomain: 'mail.acme.com',
    dkimOrgDomain: 'acme.com',
  });
  assert.equal(okCreate.ok, true);
  assert.equal(okCreate.value.aliasAddress, 'shop.alias@example.com');
  assert.equal(okCreate.value.boundDomain, 'acme.com');

  const okNullDkim = validateCreateBreachAlertInput({
    idempotencyKey: 'idem-f43-null-dkim',
    aliasAddress: 'bank@example.com',
    boundDomain: 'bank.example',
    observedSenderDomain: 'spammer.net',
    dkimOrgDomain: null,
  });
  assert.equal(okNullDkim.ok, true);
  assert.equal(okNullDkim.value.dkimOrgDomain, null);

  assert.equal(
    validateCreateBreachAlertInput({
      idempotencyKey: 'ab',
      aliasAddress: 'not-an-email',
      boundDomain: 'acme.com',
      observedSenderDomain: 'bad domain',
    }).ok,
    false,
  );

  assert.equal(validateUpdateBreachAlertInput({ expectedVersion: 0, status: 'killed' }).ok, false);
  assert.equal(validateUpdateBreachAlertInput({ expectedVersion: 1 }).ok, false);
  assert.equal(
    validateUpdateBreachAlertInput({
      expectedVersion: 1,
      severity: 'critical',
      status: 'flagged',
    }).ok,
    true,
  );
});

test('R25-F43 legitimate exact/subdomain and DKIM org matches do not flag leaks', async () => {
  let clock = Date.parse('2026-12-19T10:00:00.000Z');
  const db = createTestDb();
  const repo = new BreachRadarRepository(db, () => clock);

  const exactMatch = await repo.create('tenant-a', {
    idempotencyKey: 'idem-exact-1',
    aliasAddress: 'shop@aliases.dev',
    boundDomain: 'acme.com',
    observedSenderDomain: 'ACME.COM',
    dkimOrgDomain: null,
  });
  assert.equal(exactMatch.replayed, false);
  assert.equal(exactMatch.record.mismatchDetected, false);
  assert.equal(exactMatch.record.severity, 'low');
  assert.equal(exactMatch.record.status, 'monitoring');
  assert.equal(exactMatch.record.auditChecksum.length, 64);

  clock += 1000;
  const dkimOrgMatch = await repo.create('tenant-a', {
    idempotencyKey: 'idem-dkim-1',
    aliasAddress: 'news@aliases.dev',
    boundDomain: 'acme.com',
    observedSenderDomain: 'bounce.esp-provider.net',
    dkimOrgDomain: 'sub.acme.com',
  });
  assert.equal(dkimOrgMatch.record.mismatchDetected, false);
  assert.equal(dkimOrgMatch.record.severity, 'low');
  assert.equal(dkimOrgMatch.record.status, 'monitoring');

  const usage = await repo.getUsage('tenant-a');
  assert.equal(usage.totalScans, 2);
  assert.equal(usage.totalLeaksFlagged, 0);
});

test('R25-F43 detects mismatch, increments usage, supports killAlias, idempotency, isolation, 409, and immutable usage on delete', async () => {
  let clock = Date.parse('2026-12-19T11:00:00.000Z');
  const db = createTestDb();
  const repo = new BreachRadarRepository(db, () => clock);

  // Mismatch flags leak and increments usage
  const flagged = await repo.create('tenant-a', {
    idempotencyKey: 'idem-leak-1',
    aliasAddress: 'retail@aliases.dev',
    boundDomain: 'store.example',
    observedSenderDomain: 'phish-broker.org',
    dkimOrgDomain: 'unrelated-dkim.net',
  });
  assert.equal(flagged.replayed, false);
  assert.equal(flagged.record.mismatchDetected, true);
  assert.equal(flagged.record.severity, 'high');
  assert.equal(flagged.record.status, 'flagged');
  assert.equal(flagged.record.killedAt, null);
  assert.equal(flagged.record.version, 1);

  // Idempotency replay returns same record without incrementing usage
  const replay = await repo.create('tenant-a', {
    idempotencyKey: 'idem-leak-1',
    aliasAddress: 'retail@aliases.dev',
    boundDomain: 'store.example',
    observedSenderDomain: 'phish-broker.org',
    dkimOrgDomain: 'unrelated-dkim.net',
  });
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, flagged.record.id);

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', flagged.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);
  assert.equal((await repo.getUsage('tenant-b')).totalScans, 0);

  // Update with optimistic locking
  clock += 5000;
  const updated = await repo.update('tenant-a', flagged.record.id, {
    expectedVersion: 1,
    severity: 'critical',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.severity, 'critical');
  assert.notEqual(updated.auditChecksum, flagged.record.auditChecksum);

  // Optimistic locking conflict (409)
  await assert.rejects(
    () =>
      repo.update('tenant-a', flagged.record.id, {
        expectedVersion: 1,
        status: 'dismissed',
      }),
    BreachAlertConflictError,
  );

  // 1-click killAlias
  clock += 10000;
  const killedAtIso = new Date(clock).toISOString();
  const killed = await repo.killAlias('tenant-a', flagged.record.id);
  assert.equal(killed.status, 'killed');
  assert.equal(killed.killedAt, killedAtIso);
  assert.equal(killed.version, 3);

  // Delete preserves immutable usage counters
  await repo.delete('tenant-a', flagged.record.id);
  assert.equal(await repo.getById('tenant-a', flagged.record.id), null);
  await assert.rejects(
    () => repo.delete('tenant-a', flagged.record.id),
    BreachAlertNotFoundError,
  );

  const usageAfterDelete = await repo.getUsage('tenant-a');
  assert.equal(usageAfterDelete.totalScans, 1);
  assert.equal(usageAfterDelete.totalLeaksFlagged, 1);
});
