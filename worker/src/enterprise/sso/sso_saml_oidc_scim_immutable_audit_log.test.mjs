import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  ScimSyncConflictError,
  ScimSyncNotFoundError,
  ScimSyncRepository,
} from './sso_saml_oidc_scim_immutable_audit_log_adapter.ts';
import {
  mapScimGroupsToRebacTuples,
  validateCreateScimSyncInput,
  validateUpdateScimSyncInput,
} from './sso_saml_oidc_scim_immutable_audit_log_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = fs.readFileSync(new URL('../../../../db/migrations/r25-f27_sso_saml_oidc_scim_immutable_audit_log.sql', import.meta.url), 'utf8');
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

test('R25-F27 schema validation and deterministic SCIM-to-ReBAC tuple mapping', () => {
  const valid = validateCreateScimSyncInput({
    idpProtocol: 'oidc',
    idpIssuer: 'https://login.example.com/oauth2/default',
    scimExternalId: 'ext-user-42',
    scimGroups: ['Security-Auditors', 'Platform Admins', 'Engineering Writers'],
  });
  assert.equal(valid.ok, true);

  assert.equal(
    validateCreateScimSyncInput({
      idpProtocol: 'ldap',
      idpIssuer: 'https://login.example.com',
      scimExternalId: 'ext-1',
      scimGroups: ['admins'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateScimSyncInput({
      idpProtocol: 'saml',
      idpIssuer: 'not-a-url',
      scimExternalId: 'ext-1',
      scimGroups: ['admins'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateScimSyncInput({
      idpProtocol: 'saml',
      idpIssuer: 'https://idp.example.com',
      scimExternalId: 'ext-1',
      scimGroups: [],
    }).ok,
    false,
  );

  assert.equal(validateUpdateScimSyncInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateScimSyncInput({ expectedVersion: 0, status: 'suspended' }).ok, false);
  assert.equal(validateUpdateScimSyncInput({ expectedVersion: 1, status: 'suspended' }).ok, true);

  const tuplesA = mapScimGroupsToRebacTuples('tenant-a', 'ext-42', [
    'Engineering',
    'Org-Admins',
    'Security-Auditors',
    'org admins',
    'Support',
  ]);
  const tuplesB = mapScimGroupsToRebacTuples('tenant-a', 'ext-42', [
    'Support',
    'Security-Auditors',
    'Engineering',
    'Org-Admins',
  ]);
  assert.deepEqual(tuplesA, tuplesB);
  assert.equal(tuplesA.length, 4);
  assert.deepEqual(tuplesA, [
    { object: 'tenant:tenant-a/group/engineering', relation: 'editor', subject: 'user:ext-42' },
    { object: 'tenant:tenant-a/group/org_admins', relation: 'admin', subject: 'user:ext-42' },
    { object: 'tenant:tenant-a/group/security_auditors', relation: 'auditor', subject: 'user:ext-42' },
    { object: 'tenant:tenant-a/group/support', relation: 'viewer', subject: 'user:ext-42' },
  ]);
});

test('R25-F27 enforces hash-chain linkage, idempotency replay, tenant isolation, locking, and immutable ledger', async () => {
  const db = createSqliteD1();
  const repo = new ScimSyncRepository(db, 'test-f27-signing-secret-123456');

  const first = await repo.create(
    'tenant-a',
    {
      idpProtocol: 'oidc',
      idpIssuer: 'https://okta.example.com/oauth2/aus1',
      scimExternalId: 'alice-001',
      scimGroups: ['Platform Admins', 'Security-Auditors'],
    },
    'idem-f27-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.previousChecksum, '0'.repeat(64));
  assert.equal(first.record.status, 'synced');
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.syncHmac.length, 64);
  assert.ok(first.latencyMs >= 0);

  const replayed = await repo.create(
    'tenant-a',
    {
      idpProtocol: 'saml',
      idpIssuer: 'https://other.example.com',
      scimExternalId: 'alice-001',
      scimGroups: ['Support'],
    },
    'idem-f27-1',
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);

  const second = await repo.create('tenant-a', {
    idpProtocol: 'saml',
    idpIssuer: 'https://okta.example.com/saml/metadata',
    scimExternalId: 'bob-002',
    scimGroups: ['Engineering'],
  });
  assert.equal(second.replayed, false);
  assert.equal(second.record.previousChecksum, first.record.auditChecksum);

  const tenantBFirst = await repo.create('tenant-b', {
    idpProtocol: 'oidc',
    idpIssuer: 'https://idp-b.example.com',
    scimExternalId: 'carol-001',
    scimGroups: ['Support'],
  });
  assert.equal(tenantBFirst.record.previousChecksum, '0'.repeat(64));

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'suspended',
    scimGroups: ['Compliance'],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'suspended');
  assert.equal(updated.previousChecksum, first.record.auditChecksum);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);
  assert.deepEqual(updated.mappedRebacTuples, [
    { object: 'tenant:tenant-a/group/compliance', relation: 'auditor', subject: 'user:alice-001' },
  ]);

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'deprovisioned' }),
    ScimSyncConflictError,
  );

  const usageBeforeDelete = await repo.countUsageEvents('tenant-a');
  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBeforeDelete + 1);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), ScimSyncNotFoundError);
});
