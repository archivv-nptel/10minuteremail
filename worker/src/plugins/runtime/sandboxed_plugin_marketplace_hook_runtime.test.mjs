import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  evaluateCapabilitySandbox,
  validateCreateInstalledPluginInput,
  validateUpdateInstalledPluginInput,
} from './sandboxed_plugin_marketplace_hook_runtime_schema.ts';
import {
  InstalledPluginConflictError,
  InstalledPluginNotFoundError,
  InstalledPluginRepository,
} from './sandboxed_plugin_marketplace_hook_runtime_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(new URL('../../../../db/migrations/r25-f32_sandboxed_plugin_marketplace_hook_runtime.sql', import.meta.url), 'utf8');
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

test('R25-F32 schema validation and capability-manifest sandbox policy evaluation', () => {
  const good = validateCreateInstalledPluginInput({
    pluginSlug: 'acme-mail-tagger',
    pluginVersion: '1.2.3',
    hookEvent: 'mail.received',
    capabilities: ['mail:read', 'mail:tag', 'mail:read'],
    coldStartBudgetMs: 40,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.deepEqual(good.value.capabilities, ['mail:read', 'mail:tag']);
    const policy = evaluateCapabilitySandbox(good.value.capabilities);
    assert.equal(policy.networkEgress, false);
    assert.ok(policy.maxCpuMs <= 20);
    assert.deepEqual(policy.allowedCapabilities, ['mail:read', 'mail:tag']);
  }

  const egressPolicy = evaluateCapabilitySandbox(['mail:read', 'webhook:emit', 'storage:kv', 'mail:tag']);
  assert.equal(egressPolicy.networkEgress, true);
  assert.ok(egressPolicy.maxCpuMs <= 20);
  assert.equal(egressPolicy.allowedCapabilities.length, 4);

  const emptyPolicy = evaluateCapabilitySandbox([]);
  assert.equal(emptyPolicy.networkEgress, false);
  assert.ok(emptyPolicy.maxCpuMs <= 20);
  assert.deepEqual(emptyPolicy.allowedCapabilities, []);

  const badCreate = validateCreateInstalledPluginInput({
    pluginSlug: 'INVALID_SLUG!',
    pluginVersion: 'not-semver',
    hookEvent: 'x',
    capabilities: ['shell:exec'],
    coldStartBudgetMs: 99999,
  });
  assert.equal(badCreate.ok, false);
  if (!badCreate.ok) {
    assert.ok(badCreate.errors.length >= 4);
  }

  const badUpdate = validateUpdateInstalledPluginInput({ expectedVersion: 0 });
  assert.equal(badUpdate.ok, false);

  const goodUpdate = validateUpdateInstalledPluginInput({
    expectedVersion: 1,
    status: 'quarantined',
    capabilities: ['mail:read'],
  });
  assert.equal(goodUpdate.ok, true);
});

test('R25-F32 repository enforces idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new InstalledPluginRepository(db, 'test-plugin-secret-32');

  const first = await repo.create(
    'tenant-a',
    {
      pluginSlug: 'dkim-guard',
      pluginVersion: '2.0.1',
      hookEvent: 'mail.inbound',
      capabilities: ['mail:read', 'mail:tag'],
      coldStartBudgetMs: 25,
    },
    'idem-f32-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.sandboxPolicy.networkEgress, false);
  assert.ok(first.record.sandboxPolicy.maxCpuMs <= 20);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.pluginHmac.length, 64);
  assert.equal(first.record.status, 'enabled');
  assert.equal(first.record.version, 1);

  const replay = await repo.create(
    'tenant-a',
    {
      pluginSlug: 'dkim-guard',
      pluginVersion: '2.0.1',
      hookEvent: 'mail.inbound',
      capabilities: ['mail:read', 'mail:tag'],
      coldStartBudgetMs: 25,
    },
    'idem-f32-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'quarantined',
    capabilities: ['mail:read', 'webhook:emit'],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'quarantined');
  assert.equal(updated.sandboxPolicy.networkEgress, true);
  assert.ok(updated.sandboxPolicy.maxCpuMs <= 20);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);
  assert.notEqual(updated.pluginHmac, first.record.pluginHmac);

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'disabled' }),
    InstalledPluginConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), InstalledPluginNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
});
