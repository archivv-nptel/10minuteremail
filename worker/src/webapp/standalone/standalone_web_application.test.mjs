import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  buildDefaultOnboardingChecklist,
  validateCreateWebWorkspaceInput,
  validateUpdateWebWorkspaceInput,
} from './standalone_web_application_schema.ts';
import {
  WebWorkspaceConflictError,
  WebWorkspaceNotFoundError,
  WebWorkspaceRepository,
} from './standalone_web_application_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f38_standalone_web_application.sql', import.meta.url),
    'utf8',
  );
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

test('R25-F38 schema validation covers positive and negative cases and default onboarding checklist', () => {
  const checklist = buildDefaultOnboardingChecklist();
  assert.ok(checklist.length >= 4);
  assert.equal(checklist.every((step) => step.completed === false), true);

  const validCreate = validateCreateWebWorkspaceInput({
    workspaceSlug: 'Acme-Mail-App',
    enabledRoutes: ['/inbox', '/aliases', '/domains', '/inbox'],
    commandPaletteEnabled: true,
    wcagAaVerified: true,
  });
  assert.equal(validCreate.ok, true);
  if (validCreate.ok) {
    assert.equal(validCreate.value.workspaceSlug, 'acme-mail-app');
    assert.deepEqual(validCreate.value.enabledRoutes, ['/inbox', '/aliases', '/domains']);
  }

  assert.equal(validateCreateWebWorkspaceInput(null).ok, false);
  assert.equal(validateCreateWebWorkspaceInput([]).ok, false);
  assert.equal(
    validateCreateWebWorkspaceInput({
      workspaceSlug: 'x',
      enabledRoutes: ['/inbox'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateWebWorkspaceInput({
      workspaceSlug: 'valid-slug',
      enabledRoutes: ['/unknown-route'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateWebWorkspaceInput({
      workspaceSlug: 'valid-slug',
      enabledRoutes: [],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateWebWorkspaceInput({
      workspaceSlug: 'valid-slug',
      enabledRoutes: ['/inbox'],
      wcagAaVerified: 'yes',
    }).ok,
    false,
  );

  const validUpdate = validateUpdateWebWorkspaceInput({
    expectedVersion: 1,
    status: 'maintenance',
    enabledRoutes: ['/inbox', '/rules', '/qa-pools'],
    completedStepKeys: ['verify_domain', 'create_alias'],
  });
  assert.equal(validUpdate.ok, true);

  assert.equal(validateUpdateWebWorkspaceInput({ expectedVersion: 0, status: 'active' }).ok, false);
  assert.equal(validateUpdateWebWorkspaceInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateWebWorkspaceInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
  assert.equal(validateUpdateWebWorkspaceInput({ expectedVersion: 1, enabledRoutes: ['/bad'] }).ok, false);
});

test('R25-F38 repository enforces route sets, onboarding progression, idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new WebWorkspaceRepository(db, 'test-webapp-secret-38');

  const first = await repo.create(
    'tenant-a',
    {
      workspaceSlug: 'acme-workspace',
      enabledRoutes: ['/inbox', '/aliases', '/domains'],
    },
    'idem-f38-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.status, 'active');
  assert.equal(first.record.commandPaletteEnabled, true);
  assert.equal(first.record.wcagAaVerified, true);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.workspaceHmac.length, 64);
  assert.deepEqual(first.record.enabledRoutes, ['/inbox', '/aliases', '/domains']);
  assert.equal(first.record.onboardingChecklist.every((s) => !s.completed), true);

  const replay = await repo.create(
    'tenant-a',
    {
      workspaceSlug: 'acme-workspace',
      enabledRoutes: ['/inbox', '/aliases', '/domains'],
    },
    'idem-f38-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.deepEqual(await repo.list('tenant-b'), []);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'degraded',
    enabledRoutes: ['/inbox', '/rules', '/deliverability', '/qa-pools'],
    completedStepKeys: ['verify_domain', 'create_alias'],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'degraded');
  assert.deepEqual(updated.enabledRoutes, ['/inbox', '/rules', '/deliverability', '/qa-pools']);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);
  assert.notEqual(updated.workspaceHmac, first.record.workspaceHmac);
  assert.equal(
    updated.onboardingChecklist.find((s) => s.key === 'verify_domain')?.completed,
    true,
  );
  assert.equal(
    updated.onboardingChecklist.find((s) => s.key === 'create_alias')?.completed,
    true,
  );
  assert.equal(
    updated.onboardingChecklist.find((s) => s.key === 'configure_rules')?.completed,
    false,
  );

  // Subsequent onboarding update preserves previously completed steps.
  const progressed = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 2,
    completedStepKeys: ['configure_rules'],
  });
  assert.equal(progressed.version, 3);
  assert.equal(
    progressed.onboardingChecklist.find((s) => s.key === 'verify_domain')?.completed,
    true,
  );
  assert.equal(
    progressed.onboardingChecklist.find((s) => s.key === 'configure_rules')?.completed,
    true,
  );

  // Stale expectedVersion triggers conflict error (409).
  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'maintenance' }),
    WebWorkspaceConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), WebWorkspaceNotFoundError);

  // Immutable ledger records: create, create_replay, update x2, delete.
  assert.equal(await repo.countUsageEvents('tenant-a'), 5);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
});
