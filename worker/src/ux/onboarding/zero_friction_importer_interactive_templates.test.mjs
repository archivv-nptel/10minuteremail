import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import {
  STARTER_TEMPLATES,
  VALID_STAGE_TRANSITIONS,
  isValidStageTransition,
  parseAliasImport,
  validateCreateOnboardingInput,
  validateUpdateOnboardingInput,
} from './zero_friction_importer_interactive_templates_schema.ts';
import {
  OnboardingConflictError,
  OnboardingImporterRepository,
  OnboardingNotFoundError,
  OnboardingTransitionError,
} from './zero_friction_importer_interactive_templates_adapter.ts';

const F19_DDL = `
CREATE TABLE IF NOT EXISTS f19_onboarding_progress (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    workspace_name TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'started',
    template_id TEXT NOT NULL,
    imported_count INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    imported_aliases_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'in_progress',
    audit_checksum TEXT NOT NULL,
    progress_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f19_onboarding_tenant_created
    ON f19_onboarding_progress (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f19_onboarding_tenant_idempotency
    ON f19_onboarding_progress (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f19_onboarding_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    progress_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f19_ledger_tenant
    ON f19_onboarding_usage_ledger (tenant_id, created_at DESC);
`;

function createSqliteD1Harness() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(F19_DDL);

  const d1 = {
    prepare(sql) {
      let boundParams = [];
      const stmt = {
        bind(...params) {
          boundParams = params;
          return stmt;
        },
        async first() {
          const prepared = sqlite.prepare(sql);
          const row = prepared.get(...boundParams);
          return row ?? null;
        },
        async all() {
          const prepared = sqlite.prepare(sql);
          const results = prepared.all(...boundParams);
          return {
            success: true,
            meta: { changes: 0, last_row_id: 0 },
            results,
          };
        },
        async run() {
          const prepared = sqlite.prepare(sql);
          const info = prepared.run(...boundParams);
          return {
            success: true,
            meta: {
              changes: Number(info.changes ?? 0),
              last_row_id: Number(info.lastInsertRowid ?? 0),
            },
            results: [],
          };
        },
      };
      return stmt;
    },
  };

  return { sqlite, d1 };
}

test('STARTER_TEMPLATES catalog and input validators enforce contract', () => {
  assert.deepEqual(Object.keys(STARTER_TEMPLATES).sort(), [
    'ci_ephemeral',
    'founder_inbox',
    'saas_support',
    'security_ops',
  ]);

  const validCreate = validateCreateOnboardingInput({
    workspaceName: '  Acme Mail Ops  ',
    templateId: 'saas_support',
    rawImportText: 'support@acme.io',
    importFormat: 'csv',
  });
  assert.equal(validCreate.ok, true);
  if (validCreate.ok) {
    assert.equal(validCreate.value.workspaceName, 'Acme Mail Ops');
    assert.equal(validCreate.value.templateId, 'saas_support');
    assert.equal(validCreate.value.importFormat, 'csv');
  }

  const invalidCreate = validateCreateOnboardingInput({
    workspaceName: 'A',
    templateId: 'unknown_template',
  });
  assert.equal(invalidCreate.ok, false);

  const validUpdate = validateUpdateOnboardingInput({
    expectedVersion: 1,
    stage: 'template_selected',
  });
  assert.equal(validUpdate.ok, true);

  const emptyUpdate = validateUpdateOnboardingInput({
    expectedVersion: 1,
  });
  assert.equal(emptyUpdate.ok, false);

  const badVersionUpdate = validateUpdateOnboardingInput({
    expectedVersion: 0,
    stage: 'completed',
  });
  assert.equal(badVersionUpdate.ok, false);
});

test('parseAliasImport handles CSV and JSON with deduplication and invalid counting', () => {
  const csvWithHeader = [
    'email',
    'Support@Acme.IO',
    'support@acme.io',
    'billing+ops@acme.io',
    'not-an-email',
    'double..dot@acme.io',
    'missing-tld@localhost',
  ].join('\n');

  const csvResult = parseAliasImport(csvWithHeader, 'csv');
  assert.deepEqual(csvResult.validAliases, [
    'support@acme.io',
    'billing+ops@acme.io',
  ]);
  assert.equal(csvResult.invalidCount, 3);

  const jsonPayload = JSON.stringify({
    aliases: [
      'Security@Acme.IO',
      { email: 'security@acme.io' },
      { alias: 'abuse@acme.io' },
      'bad@@acme.io',
      { email: '.leadingdot@acme.io' },
      42,
    ],
  });

  const jsonResult = parseAliasImport(jsonPayload, 'json');
  assert.deepEqual(jsonResult.validAliases, [
    'security@acme.io',
    'abuse@acme.io',
  ]);
  assert.equal(jsonResult.invalidCount, 3);

  const malformedJson = parseAliasImport('{not-valid-json', 'json');
  assert.deepEqual(malformedJson, { validAliases: [], invalidCount: 1 });
});

test('progressive disclosure state machine enforces valid and invalid transitions', () => {
  assert.ok(Array.isArray(VALID_STAGE_TRANSITIONS.started));
  assert.equal(isValidStageTransition('started', 'import_parsed'), true);
  assert.equal(isValidStageTransition('started', 'template_selected'), true);
  assert.equal(
    isValidStageTransition('import_parsed', 'template_selected'),
    true,
  );
  assert.equal(
    isValidStageTransition('template_selected', 'domain_verified'),
    true,
  );
  assert.equal(isValidStageTransition('template_selected', 'completed'), true);
  assert.equal(isValidStageTransition('domain_verified', 'completed'), true);

  assert.equal(isValidStageTransition('started', 'completed'), false);
  assert.equal(isValidStageTransition('started', 'domain_verified'), false);
  assert.equal(isValidStageTransition('import_parsed', 'completed'), false);
  assert.equal(isValidStageTransition('completed', 'started'), false);
  assert.equal(
    isValidStageTransition('domain_verified', 'template_selected'),
    false,
  );
  assert.equal(isValidStageTransition('started', 'started'), false);
});

test('createProgress auto-advances stage, computes SHA-256/HMAC-SHA256 integrity, and replays idempotently', async () => {
  const { sqlite, d1 } = createSqliteD1Harness();
  try {
    const repo = new OnboardingImporterRepository(
      d1,
      'test-signing-secret-f19-prod',
    );

    const withImport = await repo.createProgress(
      'tenant-alpha',
      'actor-1',
      {
        workspaceName: 'Alpha Support',
        templateId: 'saas_support',
        rawImportText: 'Help@Alpha.io\nhelp@alpha.io\ninvalid-address',
        importFormat: 'csv',
      },
      'idem-alpha-1',
    );

    assert.equal(withImport.stage, 'import_parsed');
    assert.equal(withImport.status, 'in_progress');
    assert.equal(withImport.importedCount, 1);
    assert.equal(withImport.invalidCount, 1);
    assert.deepEqual(withImport.importedAliases, ['help@alpha.io']);
    assert.match(withImport.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(withImport.progressHmac, /^[0-9a-f]{64}$/);
    assert.equal(await repo.verifyIntegrity(withImport), true);
    assert.equal(
      await repo.verifyIntegrity({
        ...withImport,
        workspaceName: 'Tampered Workspace',
      }),
      false,
    );

    const replayed = await repo.createProgress(
      'tenant-alpha',
      'actor-1',
      {
        workspaceName: 'Different Name Ignored On Replay',
        templateId: 'founder_inbox',
      },
      'idem-alpha-1',
    );

    assert.equal(replayed.id, withImport.id);
    assert.equal(replayed.workspaceName, 'Alpha Support');
    assert.equal(replayed.progressHmac, withImport.progressHmac);

    const withoutImport = await repo.createProgress('tenant-alpha', 'actor-1', {
      workspaceName: 'Blank Start',
      templateId: 'ci_ephemeral',
    });
    assert.equal(withoutImport.stage, 'started');
    assert.equal(withoutImport.importedCount, 0);
    assert.equal(withoutImport.invalidCount, 0);

    const list = await repo.listProgress('tenant-alpha');
    assert.equal(list.length, 2);
  } finally {
    sqlite.close();
  }
});

test('updateProgress enforces progressive transitions, auto-completes status, and raises 409 on stale version', async () => {
  const { sqlite, d1 } = createSqliteD1Harness();
  try {
    const repo = new OnboardingImporterRepository(
      d1,
      'test-signing-secret-f19-update',
    );

    const created = await repo.createProgress('tenant-beta', 'actor-2', {
      workspaceName: 'Beta SecOps',
      templateId: 'security_ops',
      rawImportText: JSON.stringify(['soc@beta.io']),
      importFormat: 'json',
    });
    assert.equal(created.stage, 'import_parsed');
    assert.equal(created.version, 1);

    await assert.rejects(
      () =>
        repo.updateProgress('tenant-beta', 'actor-2', created.id, {
          expectedVersion: 1,
          stage: 'completed',
        }),
      (err) => err instanceof OnboardingTransitionError && err.statusCode === 422,
    );

    const step2 = await repo.updateProgress(
      'tenant-beta',
      'actor-2',
      created.id,
      {
        expectedVersion: 1,
        stage: 'template_selected',
      },
    );
    assert.equal(step2.stage, 'template_selected');
    assert.equal(step2.status, 'in_progress');
    assert.equal(step2.version, 2);
    assert.equal(await repo.verifyIntegrity(step2), true);

    await assert.rejects(
      () =>
        repo.updateProgress('tenant-beta', 'actor-2', created.id, {
          expectedVersion: 1,
          stage: 'domain_verified',
        }),
      (err) => err instanceof OnboardingConflictError && err.statusCode === 409,
    );

    const step3 = await repo.updateProgress(
      'tenant-beta',
      'actor-2',
      created.id,
      {
        expectedVersion: 2,
        stage: 'domain_verified',
      },
    );
    assert.equal(step3.version, 3);

    const completed = await repo.updateProgress(
      'tenant-beta',
      'actor-2',
      created.id,
      {
        expectedVersion: 3,
        stage: 'completed',
      },
    );
    assert.equal(completed.stage, 'completed');
    assert.equal(completed.status, 'completed');
    assert.equal(completed.version, 4);
    assert.equal(await repo.verifyIntegrity(completed), true);
  } finally {
    sqlite.close();
  }
});

test('deleteProgress soft-deletes record, preserves immutable ledger, and enforces strict tenant isolation', async () => {
  const { sqlite, d1 } = createSqliteD1Harness();
  try {
    const repo = new OnboardingImporterRepository(
      d1,
      'test-signing-secret-f19-isolation',
    );

    const tenantARecord = await repo.createProgress(
      'tenant-a',
      'actor-a',
      {
        workspaceName: 'Tenant A Workspace',
        templateId: 'founder_inbox',
      },
      'shared-idem-key',
    );

    const tenantBRecord = await repo.createProgress(
      'tenant-b',
      'actor-b',
      {
        workspaceName: 'Tenant B Workspace',
        templateId: 'saas_support',
      },
      'shared-idem-key',
    );

    assert.notEqual(tenantARecord.id, tenantBRecord.id);

    assert.equal(await repo.getProgress('tenant-b', tenantARecord.id), null);

    await assert.rejects(
      () =>
        repo.updateProgress('tenant-b', 'actor-b', tenantARecord.id, {
          expectedVersion: 1,
          stage: 'template_selected',
        }),
      (err) => err instanceof OnboardingNotFoundError && err.statusCode === 404,
    );

    await assert.rejects(
      () => repo.deleteProgress('tenant-b', 'actor-b', tenantARecord.id),
      (err) => err instanceof OnboardingNotFoundError && err.statusCode === 404,
    );

    await repo.deleteProgress('tenant-a', 'actor-a', tenantARecord.id);

    assert.equal(await repo.getProgress('tenant-a', tenantARecord.id), null);
    assert.deepEqual(await repo.listProgress('tenant-a'), []);

    const rawRow = sqlite
      .prepare('SELECT deleted_at, version FROM f19_onboarding_progress WHERE id = ?')
      .get(tenantARecord.id);
    assert.ok(rawRow);
    assert.ok(typeof rawRow.deleted_at === 'string' && rawRow.deleted_at.length > 0);
    assert.equal(rawRow.version, 2);

    const ledgerRows = sqlite
      .prepare(
        'SELECT action FROM f19_onboarding_usage_ledger WHERE tenant_id = ? AND progress_id = ? ORDER BY created_at ASC',
      )
      .all('tenant-a', tenantARecord.id);
    assert.equal(ledgerRows.length, 2);
    assert.equal(ledgerRows[0].action, 'create_progress:actor-a');
    assert.equal(ledgerRows[1].action, 'delete_progress:actor-a');

    await assert.rejects(
      () => repo.deleteProgress('tenant-a', 'actor-a', tenantARecord.id),
      (err) => err instanceof OnboardingNotFoundError && err.statusCode === 404,
    );
  } finally {
    sqlite.close();
  }
});

test('rejects non-alias columns and oversized uploads without writing onboarding rows', async () => {
  const { sqlite, d1 } = createSqliteD1Harness();
  const repo = new OnboardingImporterRepository(d1, 'synthetic-import-signing-secret');
  const input = { workspaceName: 'Fixture import', templateId: 'saas_support' };
  for (const candidate of [
    { importFormat: 'csv', rawImportText: 'email,notes\nfixture@example.com,synthetic private note' },
    { importFormat: 'json', rawImportText: JSON.stringify([{ email: 'fixture@example.com', notes: 'synthetic private note' }]) },
    { importFormat: 'csv', rawImportText: 'x'.repeat(131_073) },
    { importFormat: 'json', rawImportText: JSON.stringify(Array(2001).fill('fixture@example.com')) },
  ]) {
    await assert.rejects(
      () => repo.createProgress('tenant-fixture', 'actor-fixture', { ...input, ...candidate }),
      /import/i,
    );
  }
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM f19_onboarding_progress').get().n, 0);
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM f19_onboarding_usage_ledger').get().n, 0);
  sqlite.close();
});
