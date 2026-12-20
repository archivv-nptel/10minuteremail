import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  validateCreatePlatformIntegrationInput,
  validateUpdatePlatformIntegrationInput,
  verifyStandaloneIndependence,
} from './final_platform_integration_schema.ts';
import {
  PlatformIntegrationConflictError,
  PlatformIntegrationNotFoundError,
  PlatformIntegrationRepository,
} from './final_platform_integration_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(new URL('../../../../db/migrations/r25-f40_final_platform_integration.sql', import.meta.url), 'utf8');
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

test('R25-F40 schema validation and standalone independence enforcement', () => {
  const good = validateCreatePlatformIntegrationInput({
    platformCode: 'P8_AETHER',
    sdkVersion: '1.0.0',
    participatingRepos: ['R25', 'R28', 'R13', 'R31', 'R32'],
    wiredCapabilities: ['R25-F01', 'R25-F03', 'R25-F39'],
    standaloneIndependent: true,
  });
  assert.equal(good.ok, true);
  assert.equal(verifyStandaloneIndependence(['R25', 'R28'], true).valid, true);

  const badNoR25 = validateCreatePlatformIntegrationInput({
    platformCode: 'P8_AETHER',
    sdkVersion: '1.0.0',
    participatingRepos: ['R28'],
    wiredCapabilities: ['R25-F01'],
  });
  assert.equal(badNoR25.ok, false);

  const badStandalone = validateCreatePlatformIntegrationInput({
    platformCode: 'P8_AETHER',
    sdkVersion: '1.0.0',
    participatingRepos: ['R25'],
    wiredCapabilities: ['R25-F01'],
    standaloneIndependent: false,
  });
  assert.equal(badStandalone.ok, false);

  const badUpd = validateUpdatePlatformIntegrationInput({ expectedVersion: 1, standaloneIndependent: false });
  assert.equal(badUpd.ok, false);
});

test('R25-F40 repository enforces idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new PlatformIntegrationRepository(db, 'test-platform-secret-40');

  const first = await repo.create(
    'tenant-a',
    {
      platformCode: 'P8_AETHER',
      sdkVersion: '1.0.0',
      participatingRepos: ['R25', 'R28', 'R32'],
      wiredCapabilities: ['R25-F01', 'R25-F39'],
    },
    'idem-f40-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.standaloneIndependent, true);
  assert.equal(first.record.auditChecksum.length, 64);

  const replay = await repo.create(
    'tenant-a',
    {
      platformCode: 'P8_AETHER',
      sdkVersion: '1.0.0',
      participatingRepos: ['R25', 'R28', 'R32'],
      wiredCapabilities: ['R25-F01', 'R25-F39'],
    },
    'idem-f40-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'standalone_only',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'standalone_only');

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'degraded' }),
    PlatformIntegrationConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), PlatformIntegrationNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
});
