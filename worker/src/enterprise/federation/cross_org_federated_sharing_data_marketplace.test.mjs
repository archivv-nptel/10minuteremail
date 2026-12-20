import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  negotiateCapabilities,
  validateCreateFederationLinkInput,
  validateUpdateFederationLinkInput,
} from './cross_org_federated_sharing_data_marketplace_schema.ts';
import {
  FederationLinkConflictError,
  FederationLinkNotFoundError,
  FederationLinkRepository,
} from './cross_org_federated_sharing_data_marketplace_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f37_cross_org_federated_sharing_data_marketplace.sql', import.meta.url),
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

test('R25-F37 schema validation and deterministic capability handshake negotiation', () => {
  const good = validateCreateFederationLinkInput({
    partnerOrgId: 'org-acme_01',
    partnerDomain: 'Federated.ACME.example',
    requestedCapabilities: ['mailbox:share', 'dataset:read', 'mailbox:share'],
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.equal(good.value.partnerOrgId, 'org-acme_01');
    assert.equal(good.value.partnerDomain, 'federated.acme.example');
    assert.deepEqual(good.value.requestedCapabilities, ['dataset:read', 'mailbox:share']);
  }

  assert.deepEqual(
    negotiateCapabilities(['mailbox:share', 'e2ee:relay', 'audit:attest', 'mailbox:share']),
    ['audit:attest', 'e2ee:relay', 'mailbox:share'],
  );
  assert.deepEqual(
    negotiateCapabilities(['mailbox:share', 'dataset:read', 'e2ee:relay'], ['e2ee:relay', 'audit:attest']),
    ['e2ee:relay'],
  );

  assert.equal(validateCreateFederationLinkInput(null).ok, false);
  assert.equal(
    validateCreateFederationLinkInput({
      partnerOrgId: 'a',
      partnerDomain: 'acme.example',
      requestedCapabilities: ['dataset:read'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateFederationLinkInput({
      partnerOrgId: 'org-acme',
      partnerDomain: 'not a domain',
      requestedCapabilities: ['dataset:read'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateFederationLinkInput({
      partnerOrgId: 'org-acme',
      partnerDomain: 'acme.example',
      requestedCapabilities: ['unknown:cap'],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateFederationLinkInput({
      partnerOrgId: 'org-acme',
      partnerDomain: 'acme.example',
      requestedCapabilities: [],
    }).ok,
    false,
  );

  const goodUpd = validateUpdateFederationLinkInput({
    expectedVersion: 1,
    status: 'suspended',
    requestedCapabilities: ['audit:attest', 'dataset:read'],
  });
  assert.equal(goodUpd.ok, true);

  assert.equal(validateUpdateFederationLinkInput({ expectedVersion: 0, status: 'suspended' }).ok, false);
  assert.equal(validateUpdateFederationLinkInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateFederationLinkInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
});

test('R25-F37 repository enforces idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new FederationLinkRepository(db, 'test-federation-secret-37');

  const first = await repo.create(
    'tenant-a',
    {
      partnerOrgId: 'org-beta',
      partnerDomain: 'beta.example.com',
      requestedCapabilities: ['mailbox:share', 'audit:attest'],
    },
    'idem-f37-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.status, 'active');
  assert.deepEqual(first.record.negotiatedCapabilities, ['audit:attest', 'mailbox:share']);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.federationHmac.length, 64);

  const replay = await repo.create(
    'tenant-a',
    {
      partnerOrgId: 'org-beta',
      partnerDomain: 'beta.example.com',
      requestedCapabilities: ['mailbox:share', 'audit:attest'],
    },
    'idem-f37-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    status: 'suspended',
    requestedCapabilities: ['e2ee:relay', 'dataset:read'],
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'suspended');
  assert.deepEqual(updated.negotiatedCapabilities, ['dataset:read', 'e2ee:relay']);
  assert.notEqual(updated.auditChecksum, first.record.auditChecksum);
  assert.notEqual(updated.federationHmac, first.record.federationHmac);

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'revoked' }),
    FederationLinkConflictError,
  );

  await assert.rejects(
    () => repo.update('tenant-b', first.record.id, { expectedVersion: 2, status: 'revoked' }),
    FederationLinkNotFoundError,
  );

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), FederationLinkNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
});
