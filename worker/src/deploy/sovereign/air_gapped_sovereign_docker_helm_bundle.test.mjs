import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  reconcileGitOpsManifest,
  validateCreateSovereignReleaseInput,
  validateUpdateSovereignReleaseInput,
} from './air_gapped_sovereign_docker_helm_bundle_schema.ts';
import {
  SovereignReleaseConflictError,
  SovereignReleaseNotFoundError,
  SovereignReleaseRepository,
} from './air_gapped_sovereign_docker_helm_bundle_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f31_air_gapped_sovereign_docker_helm_bundle.sql', import.meta.url),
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

test('R25-F31 schema validation and declarative GitOps reconciliation', () => {
  const good = validateCreateSovereignReleaseInput({
    releaseName: 'sovereign-mail-prod',
    chartVersion: '2.4.1',
    airgapRegistry: 'registry.internal.local:5000/sovereign',
    replicas: 5,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    const reconciled = reconcileGitOpsManifest(good.value);
    assert.equal(reconciled.manifest.apiVersion, 'sovereign.helm.io/v1');
    assert.equal(reconciled.manifest.releaseName, 'sovereign-mail-prod');
    assert.equal(reconciled.manifest.chartVersion, '2.4.1');
    assert.equal(reconciled.manifest.airgapRegistry, 'registry.internal.local:5000/sovereign');
    assert.equal(reconciled.manifest.replicas, 5);
    assert.equal(reconciled.manifest.offlineOnly, true);
    assert.ok(reconciled.bootEstimateSeconds < 90);
  }

  const maxBoot = reconcileGitOpsManifest({
    releaseName: 'max-cluster',
    chartVersion: '3.0.0',
    airgapRegistry: 'airgap.local',
    replicas: 20,
  });
  assert.ok(maxBoot.bootEstimateSeconds < 90);

  const badCreate = validateCreateSovereignReleaseInput({
    releaseName: 'INVALID_NAME!',
    chartVersion: 'v1',
    airgapRegistry: 'bad registry',
    replicas: 99,
  });
  assert.equal(badCreate.ok, false);

  const badUpdate = validateUpdateSovereignReleaseInput({ expectedVersion: 0 });
  assert.equal(badUpdate.ok, false);

  const badUpdateStatus = validateUpdateSovereignReleaseInput({
    expectedVersion: 1,
    status: 'invalid_status',
  });
  assert.equal(badUpdateStatus.ok, false);
});

test('R25-F31 repository enforces digest, idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new SovereignReleaseRepository(db, 'test-sovereign-secret-31');

  const first = await repo.create(
    'tenant-a',
    {
      releaseName: 'airgap-core-eu',
      chartVersion: '1.8.0',
      airgapRegistry: 'registry.eu.internal:5000/mail',
      replicas: 3,
    },
    'idem-f31-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.status, 'reconciled');
  assert.equal(first.record.gitopsDigestSha256.length, 64);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.releaseHmac.length, 64);
  assert.equal(first.record.gitopsManifest.offlineOnly, true);
  assert.ok(first.record.bootEstimateSeconds < 90);

  const replay = await repo.create(
    'tenant-a',
    {
      releaseName: 'airgap-core-eu',
      chartVersion: '1.8.0',
      airgapRegistry: 'registry.eu.internal:5000/mail',
      replicas: 3,
    },
    'idem-f31-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'drifted',
    replicas: 6,
    chartVersion: '1.9.0',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'drifted');
  assert.equal(updated.replicas, 6);
  assert.equal(updated.chartVersion, '1.9.0');
  assert.notEqual(updated.gitopsDigestSha256, first.record.gitopsDigestSha256);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);
  assert.ok(updated.bootEstimateSeconds < 90);

  await assert.rejects(
    () =>
      repo.update('tenant-a', first.record.id, {
        expectedVersion: 1,
        status: 'rolled_back',
      }),
    SovereignReleaseConflictError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(
    () => repo.softDelete('tenant-a', first.record.id),
    SovereignReleaseNotFoundError,
  );
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
});
