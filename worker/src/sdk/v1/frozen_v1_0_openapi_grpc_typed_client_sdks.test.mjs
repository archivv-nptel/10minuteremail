import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import {
  synthesizeTypedSdkManifest,
  validateCreateApiKeyGrantInput,
  validateUpdateApiKeyGrantInput,
} from './frozen_v1_0_openapi_grpc_typed_client_sdks_schema.ts';
import {
  SdkGrantConflictError,
  SdkGrantNotFoundError,
  SdkGrantRepository,
} from './frozen_v1_0_openapi_grpc_typed_client_sdks_adapter.ts';

const F16_DDL = `
CREATE TABLE IF NOT EXISTS f16_api_key_grants (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    grant_name TEXT NOT NULL,
    sdk_target TEXT NOT NULL,
    contract_version TEXT NOT NULL DEFAULT 'v1.0',
    scopes_json TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash_sha256 TEXT NOT NULL,
    generated_artifact_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    expires_at TEXT,
    audit_checksum TEXT NOT NULL,
    grant_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f16_grants_tenant_created
    ON f16_api_key_grants (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f16_grants_tenant_idempotency
    ON f16_api_key_grants (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f16_sdk_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    grant_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f16_ledger_tenant
    ON f16_sdk_usage_ledger (tenant_id, created_at DESC);
`;

function createSqliteD1Bridge() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(F16_DDL);

  const d1 = {
    prepare(sql) {
      let boundValues = [];
      const stmt = sqlite.prepare(sql);
      const statement = {
        bind(...values) {
          boundValues = values.map((v) => (v === undefined ? null : v));
          return statement;
        },
        async first() {
          const row = stmt.get(...boundValues);
          return row === undefined ? null : row;
        },
        async all() {
          const results = stmt.all(...boundValues);
          return {
            results,
            success: true,
            meta: { changes: 0 },
          };
        },
        async run() {
          const info = stmt.run(...boundValues);
          return {
            results: [],
            success: true,
            meta: { changes: Number(info.changes) },
          };
        },
      };
      return statement;
    },
  };

  return { sqlite, d1 };
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(value),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

test('validators accept valid inputs and reject malformed payloads', () => {
  const validCreate = validateCreateApiKeyGrantInput({
    grantName: 'Production TS SDK Key',
    sdkTarget: 'typescript',
    scopes: ['messages:write', 'inbox:read', 'inbox:read'],
    expiresAt: '2027-06-01T00:00:00Z',
  });
  assert.equal(validCreate.ok, true);
  assert.equal(validCreate.value.contractVersion, 'v1.0');
  assert.deepEqual(validCreate.value.scopes, ['inbox:read', 'messages:write']);

  const invalidCreate = validateCreateApiKeyGrantInput({
    grantName: 'x',
    sdkTarget: 'ruby',
    contractVersion: 'v2.0',
    scopes: ['INVALID_SCOPE'],
    expiresAt: 'not-a-date',
  });
  assert.equal(invalidCreate.ok, false);
  assert.ok(invalidCreate.errors.length >= 5);

  const validUpdate = validateUpdateApiKeyGrantInput({
    expectedVersion: 2,
    status: 'rotated',
    scopes: ['webhooks:write', 'inbox:read'],
    expiresAt: null,
  });
  assert.equal(validUpdate.ok, true);
  assert.deepEqual(validUpdate.value.scopes, ['inbox:read', 'webhooks:write']);
  assert.equal(validUpdate.value.expiresAt, null);

  const emptyUpdate = validateUpdateApiKeyGrantInput({ expectedVersion: 1 });
  assert.equal(emptyUpdate.ok, false);

  const badVersionUpdate = validateUpdateApiKeyGrantInput({
    expectedVersion: 0,
    status: 'revoked',
  });
  assert.equal(badVersionUpdate.ok, false);
});

test('synthesizeTypedSdkManifest is deterministic across targets and scope ordering', () => {
  const m1 = synthesizeTypedSdkManifest('typescript', 'v1.0', [
    'messages:write',
    'inbox:read',
  ]);
  const m2 = synthesizeTypedSdkManifest('typescript', 'v1.0', [
    'inbox:read',
    'messages:write',
    'inbox:read',
  ]);
  assert.deepEqual(m1, m2);
  assert.equal(m1.protocol, 'openapi-3.1');
  assert.equal(m1.frozen, true);
  assert.match(m1.clientStub, /TenMinuteRemailV1Client/);

  const grpc = synthesizeTypedSdkManifest('grpc-proto', 'v1.0', [
    'inbox:read',
    'messages:write',
  ]);
  assert.equal(grpc.protocol, 'grpc-proto3');
  assert.equal(grpc.endpoints[0].method, 'RPC');
  assert.match(grpc.clientStub, /syntax = "proto3";/);

  for (const target of ['python', 'go', 'rust']) {
    const manifest = synthesizeTypedSdkManifest(target, 'v1.0', ['inbox:read']);
    assert.equal(manifest.sdkTarget, target);
    assert.equal(manifest.protocol, 'openapi-3.1');
    assert.ok(manifest.clientStub.length > 20);
  }
});

test('createGrant hashes API key with SHA-256, never persists plaintext key, and verifies HMAC-SHA256', async () => {
  const { sqlite, d1 } = createSqliteD1Bridge();
  const secret = 'test-signing-secret-f16-prod-suite';
  const repo = new SdkGrantRepository(d1, secret);

  const created = await repo.createGrant(
    'tenant-alpha',
    'actor-1',
    {
      grantName: 'Primary Go SDK',
      sdkTarget: 'go',
      contractVersion: 'v1.0',
      scopes: ['inbox:read', 'messages:write'],
    },
    'idem-key-001',
  );

  assert.equal(created.replayed, false);
  assert.ok(created.rawKey !== null);
  assert.match(created.rawKey, /^tmr_v1_[0-9a-f]{64}$/);
  assert.equal(created.grant.keyPrefix, created.rawKey.slice(0, 15));

  const expectedHash = await sha256Hex(created.rawKey);
  assert.equal(created.grant.keyHashSha256, expectedHash);

  const expectedArtifactHash = await sha256Hex(JSON.stringify(created.manifest));
  assert.equal(created.grant.generatedArtifactSha256, expectedArtifactHash);

  const rawRow = sqlite
    .prepare('SELECT * FROM f16_api_key_grants WHERE id = ?')
    .get(created.grant.id);
  const serializedRow = JSON.stringify(rawRow);
  assert.equal(serializedRow.includes(created.rawKey), false);
  assert.equal(rawRow.key_hash_sha256, expectedHash);

  assert.equal(await repo.verifyGrantHmac(created.grant), true);
  assert.equal(
    await repo.verifyGrantHmac({
      ...created.grant,
      status: 'revoked',
    }),
    false,
  );

  const wrongSecretRepo = new SdkGrantRepository(d1, 'different-secret');
  assert.equal(await wrongSecretRepo.verifyGrantHmac(created.grant), false);
});

test('idempotency key replays existing grant without leaking rawKey or duplicating rows', async () => {
  const { sqlite, d1 } = createSqliteD1Bridge();
  const repo = new SdkGrantRepository(d1, 'secret-idempotency');

  const first = await repo.createGrant(
    'tenant-a',
    'actor-1',
    {
      grantName: 'Python Worker SDK',
      sdkTarget: 'python',
      scopes: ['inbox:read'],
    },
    'req-idem-42',
  );

  const second = await repo.createGrant(
    'tenant-a',
    'actor-1',
    {
      grantName: 'Python Worker SDK',
      sdkTarget: 'python',
      scopes: ['inbox:read'],
    },
    'req-idem-42',
  );

  assert.equal(first.replayed, false);
  assert.ok(first.rawKey !== null);
  assert.equal(second.replayed, true);
  assert.equal(second.rawKey, null);
  assert.equal(second.grant.id, first.grant.id);
  assert.equal(second.grant.keyHashSha256, first.grant.keyHashSha256);

  const otherTenant = await repo.createGrant(
    'tenant-b',
    'actor-2',
    {
      grantName: 'Tenant B Same Idem Key',
      sdkTarget: 'python',
      scopes: ['inbox:read'],
    },
    'req-idem-42',
  );
  assert.equal(otherTenant.replayed, false);
  assert.notEqual(otherTenant.grant.id, first.grant.id);

  const countRow = sqlite
    .prepare('SELECT COUNT(*) AS count FROM f16_api_key_grants WHERE tenant_id = ?')
    .get('tenant-a');
  assert.equal(countRow.count, 1);

  const ledgerActions = sqlite
    .prepare(
      'SELECT action FROM f16_sdk_usage_ledger WHERE tenant_id = ? ORDER BY rowid ASC',
    )
    .all('tenant-a')
    .map((r) => r.action);
  assert.deepEqual(ledgerActions, ['grant.create', 'grant.create.replay']);
});

test('optimistic locking enforces 409 conflicts and 404 on missing grants', async () => {
  const { d1 } = createSqliteD1Bridge();
  const repo = new SdkGrantRepository(d1, 'secret-locking');

  const { grant } = await repo.createGrant('tenant-a', 'actor-1', {
    grantName: 'Rust Edge SDK',
    sdkTarget: 'rust',
    scopes: ['inbox:read'],
  });

  const updated = await repo.updateGrant('tenant-a', 'actor-2', grant.id, {
    expectedVersion: 1,
    status: 'rotated',
    scopes: ['inbox:read', 'webhooks:write'],
  });

  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'rotated');
  assert.deepEqual(updated.scopes, ['inbox:read', 'webhooks:write']);
  assert.notEqual(updated.generatedArtifactSha256, grant.generatedArtifactSha256);
  assert.notEqual(updated.grantHmac, grant.grantHmac);
  assert.equal(await repo.verifyGrantHmac(updated), true);

  await assert.rejects(
    () =>
      repo.updateGrant('tenant-a', 'actor-3', grant.id, {
        expectedVersion: 1,
        status: 'revoked',
      }),
    (err) => err instanceof SdkGrantConflictError && err.statusCode === 409,
  );

  await assert.rejects(
    () =>
      repo.updateGrant('tenant-a', 'actor-3', 'non-existent-id', {
        expectedVersion: 1,
        status: 'revoked',
      }),
    (err) => err instanceof SdkGrantNotFoundError && err.statusCode === 404,
  );
});

test('soft delete hides grant from queries while preserving immutable ledger and tenant isolation', async () => {
  const { sqlite, d1 } = createSqliteD1Bridge();
  const repo = new SdkGrantRepository(d1, 'secret-isolation');

  const createdA = await repo.createGrant('tenant-a', 'actor-a', {
    grantName: 'gRPC Internal Client',
    sdkTarget: 'grpc-proto',
    scopes: ['inbox:read', 'messages:write'],
  });

  await repo.createGrant('tenant-b', 'actor-b', {
    grantName: 'Tenant B Client',
    sdkTarget: 'typescript',
    scopes: ['inbox:read'],
  });

  assert.equal(await repo.getGrant('tenant-b', createdA.grant.id), null);
  const tenantBList = await repo.listGrants('tenant-b');
  assert.equal(tenantBList.length, 1);
  assert.equal(tenantBList[0].tenantId, 'tenant-b');

  await assert.rejects(
    () =>
      repo.updateGrant('tenant-b', 'actor-b', createdA.grant.id, {
        expectedVersion: 1,
        status: 'revoked',
      }),
    (err) => err instanceof SdkGrantNotFoundError && err.statusCode === 404,
  );

  await assert.rejects(
    () => repo.deleteGrant('tenant-b', 'actor-b', createdA.grant.id),
    (err) => err instanceof SdkGrantNotFoundError && err.statusCode === 404,
  );

  const deleted = await repo.deleteGrant('tenant-a', 'actor-a', createdA.grant.id);
  assert.equal(deleted.status, 'revoked');
  assert.ok(deleted.deletedAt !== null);
  assert.equal(deleted.version, 2);
  assert.equal(await repo.verifyGrantHmac(deleted), true);

  assert.equal(await repo.getGrant('tenant-a', createdA.grant.id), null);
  assert.deepEqual(await repo.listGrants('tenant-a'), []);

  await assert.rejects(
    () => repo.deleteGrant('tenant-a', 'actor-a', createdA.grant.id),
    (err) => err instanceof SdkGrantNotFoundError && err.statusCode === 404,
  );

  const persistedGrant = sqlite
    .prepare('SELECT status, deleted_at FROM f16_api_key_grants WHERE id = ?')
    .get(createdA.grant.id);
  assert.equal(persistedGrant.status, 'revoked');
  assert.ok(persistedGrant.deleted_at !== null);

  const ledgerRows = sqlite
    .prepare(
      'SELECT action, grant_id FROM f16_sdk_usage_ledger WHERE tenant_id = ? ORDER BY rowid ASC',
    )
    .all('tenant-a');
  assert.deepEqual(
    ledgerRows.map((r) => r.action),
    ['grant.create', 'grant.delete'],
  );
  assert.equal(ledgerRows[0].grant_id, createdA.grant.id);
  assert.equal(ledgerRows[1].grant_id, createdA.grant.id);
});

test('retired grants cannot be revived or returned as successful create retries', async () => {
  const { sqlite, d1 } = createSqliteD1Bridge();
  const repo = new SdkGrantRepository(d1, 'synthetic-lifecycle-signing-secret');
  const input = { grantName: 'Fixture SDK', sdkTarget: 'python', scopes: ['inbox:read'] };
  const { grant } = await repo.createGrant('tenant-a', 'actor-1', input, 'key-fixture');
  await assert.rejects(
    () => repo.createGrant('tenant-a', 'actor-1', { ...input, grantName: 'Different fixture' }, 'key-fixture'),
    SdkGrantConflictError,
  );
  const revoked = await repo.updateGrant('tenant-a', 'actor-1', grant.id, { expectedVersion: 1, status: 'revoked' });
  assert.equal(revoked.status, 'revoked');
  await assert.rejects(
    () => repo.updateGrant('tenant-a', 'actor-1', grant.id, { expectedVersion: 2, status: 'active' }),
    SdkGrantConflictError,
  );
  await assert.rejects(() => repo.createGrant('tenant-a', 'actor-1', input, 'key-fixture'), SdkGrantConflictError);
  assert.equal((await repo.getGrant('tenant-a', grant.id)).status, 'revoked');
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS count FROM f16_api_key_grants').get().count, 1);
});
