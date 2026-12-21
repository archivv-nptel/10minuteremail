import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import {
  PROD_AUTH_ERROR_CODES,
  signProdAuthToken,
} from '../../auth/prod_auth_guard.ts';
import { E2eeMailboxVaultRepository } from './r08_e2ee_mailbox_vault_adapter.ts';
import { R25_F04_ROUTE_BASE } from './r08_e2ee_mailbox_vault_schema.ts';
import { createE2eeMailboxVaultApp } from './r08_e2ee_mailbox_vault_service.ts';

const AUTH_SECRET = 'r25-f04-test-auth-signing-secret-key-2026';

describe('R25-F04 server-managed mailbox vault', () => {
  it('seals with AES-256-GCM + HKDF, never exposes plaintext/keys, rotates with optimistic lock, and preserves immutable usage on delete', async () => {
    const repo = new E2eeMailboxVaultRepository({
      masterKeyMaterial: 'test-master-material-32-bytes-minimum',
    });
    const app = createE2eeMailboxVaultApp({
      repository: repo,
      authConfig: { signingSecret: AUTH_SECRET },
    });

    const editorToken = await signProdAuthToken(
      { actorId: 'ed-1', tenantId: 'tenant-vault-a', roles: ['editor'] },
      AUTH_SECRET,
    );
    const adminToken = await signProdAuthToken(
      { actorId: 'adm-1', tenantId: 'tenant-vault-a', roles: ['admin'] },
      AUTH_SECRET,
    );

    const secretBody = 'Synthetic mailbox payload fixture #9981';
    const sealRes = await app.request(`${R25_F04_ROUTE_BASE}/seal`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${editorToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-vault-001',
        mailboxId: 'mbx-01',
        keyId: 'key-2026-q1',
        plaintext: secretBody,
      }),
    });
    assert.equal(sealRes.status, 201);
    const sealed = await sealRes.json();
    assert.equal(sealed.ok, true);
    assert.equal(sealed.entry.version, 1);
    assert.ok(!JSON.stringify(sealed).includes(secretBody));
    assert.ok(!JSON.stringify(sealed).includes('test-master-material'));

    // Verify AES-256-GCM decryption round-trip
    const decrypted = await repo.unsealPlaintext('tenant-vault-a', sealed.entry.id);
    assert.equal(decrypted, secretBody);

    // Rotate key with matching expectedVersion=1 -> version 2
    const rotRes = await app.request(
      `${R25_F04_ROUTE_BASE}/entries/${sealed.entry.id}/rotate`,
      {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${editorToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 1,
          newKeyId: 'key-2026-q2',
          status: 'rotated',
        }),
      },
    );
    assert.equal(rotRes.status, 200);
    const rotated = await rotRes.json();
    assert.equal(rotated.entry.version, 2);
    assert.equal(rotated.entry.keyId, 'key-2026-q2');
    assert.equal(
      await repo.unsealPlaintext('tenant-vault-a', sealed.entry.id),
      secretBody,
    );

    // Negative: stale expectedVersion=1 -> 409 CONFLICT
    const staleRes = await app.request(
      `${R25_F04_ROUTE_BASE}/entries/${sealed.entry.id}/rotate`,
      {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${editorToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1, newKeyId: 'key-2026-q3' }),
      },
    );
    assert.equal(staleRes.status, 409);

    // Admin delete preserves immutable usage count and prevents resurrection
    const delRes = await app.request(
      `${R25_F04_ROUTE_BASE}/entries/${sealed.entry.id}`,
      {
        method: 'DELETE',
        headers: { authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(delRes.status, 200);
    assert.equal((await delRes.json()).usage.totalSealedItems, 1);
    assert.equal(repo.listEntries('tenant-vault-a').length, 0);
  });

  it('enforces 401/403 fail-closed auth and per-tenant degraded isolation', async () => {
    const db = createSqliteD1Database();
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f04-e2ee-vault.sql', import.meta.url), 'utf8'));
    const repo = new E2eeMailboxVaultRepository({
      db,
      masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
      sealSecret: 'independent-test-seal-secret-32-bytes-min',
    });
    const app = createE2eeMailboxVaultApp({
      repository: repo,
      authConfig: { signingSecret: AUTH_SECRET },
    });

    const spoofRes = await app.request(`${R25_F04_ROUTE_BASE}/entries`, {
      headers: { 'x-tenant-id': 'tenant-vault-a', 'x-actor-roles': 'admin' },
    });
    assert.equal(spoofRes.status, 401);
    assert.equal(
      (await spoofRes.json()).error.code,
      PROD_AUTH_ERROR_CODES.UNAUTHENTICATED,
    );

    const viewerToken = await signProdAuthToken(
      { actorId: 'v1', tenantId: 'tenant-vault-a', roles: ['viewer'] },
      AUTH_SECRET,
    );
    const viewerSeal = await app.request(`${R25_F04_ROUTE_BASE}/seal`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${viewerToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-denied',
        mailboxId: 'mbx-1',
        keyId: 'key-1',
        plaintext: 'blocked',
      }),
    });
    assert.equal(viewerSeal.status, 403);

    const crossTenant = await app.request(`${R25_F04_ROUTE_BASE}/entries`, {
      headers: {
        authorization: `Bearer ${viewerToken}`,
        'x-tenant-id': 'tenant-vault-b',
      },
    });
    assert.equal(crossTenant.status, 403);
    assert.equal(
      (await crossTenant.json()).error.code,
      PROD_AUTH_ERROR_CODES.TENANT_HEADER_MISMATCH,
    );

    // Per-tenant degraded isolation
    repo.setTenantDegraded('tenant-vault-a', true);
    const viewerB = await signProdAuthToken(
      { actorId: 'v2', tenantId: 'tenant-vault-b', roles: ['viewer'] },
      AUTH_SECRET,
    );
    const healthA = await (
      await app.request(`${R25_F04_ROUTE_BASE}/health`, {
        headers: { authorization: `Bearer ${viewerToken}` },
      })
    ).json();
    const healthB = await (
      await app.request(`${R25_F04_ROUTE_BASE}/health`, {
        headers: { authorization: `Bearer ${viewerB}` },
      })
    ).json();
    assert.equal(healthA.status, 'degraded');
    assert.equal(healthB.status, 'healthy');
    assert.equal(healthB.encryptionMode, 'server_managed_at_rest');
    const response = await app.request(`${R25_F04_ROUTE_BASE}/entries`, {
      headers: { authorization: `Bearer ${viewerB}` },
    });
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual((await response.json()).entries, []);
  });
});

it('refuses an unconfigured vault and never reports a missing database as healthy', async () => {
  const authConfig = { signingSecret: AUTH_SECRET };
  const viewerToken = await signProdAuthToken(
    { actorId: 'v1', tenantId: 'tenant-fixture', roles: ['viewer'] }, AUTH_SECRET,
  );
  const request = { headers: { authorization: `Bearer ${viewerToken}` } };
  const path = `${R25_F04_ROUTE_BASE}/health`;
  const absent = createE2eeMailboxVaultApp({ authConfig });
  assert.equal((await absent.request(path)).status, 401);
  const response = await absent.request(path, request);
  assert.equal(response.status, 503);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal((await response.json()).error.code, 'VAULT_UNAVAILABLE');

  const memory = createE2eeMailboxVaultApp({ authConfig, repository: new E2eeMailboxVaultRepository() });
  const health = await (await memory.request(path, request)).json();
  assert.equal(health.status, 'degraded');
  assert.equal(health.storageMode, 'local_fallback');
  const db = createSqliteD1Database(); // intentionally unmigrated
  const broken = createE2eeMailboxVaultApp({ authConfig, repository: new E2eeMailboxVaultRepository({
    db,
    masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
    sealSecret: 'independent-test-seal-secret-32-bytes-min',
  }) });
  assert.equal((await (await broken.request(path, request)).json()).storageMode, 'local_fallback');
});

it('awaits persisted listing from a fresh repository and keeps it tenant-scoped', async () => {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f04-e2ee-vault.sql', import.meta.url), 'utf8'));
  const options = {
    db,
    masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
    sealSecret: 'independent-test-seal-secret-32-bytes-min',
  };
  const origin = new E2eeMailboxVaultRepository(options);
  const { entry } = await origin.sealEntry('tenant-a', {
    idempotencyKey: 'persisted-test', mailboxId: 'fixture', keyId: 'key-1',
    plaintext: 'synthetic listing test',
  });
  const app = createE2eeMailboxVaultApp({
    repository: new E2eeMailboxVaultRepository(options),
    authConfig: { signingSecret: AUTH_SECRET },
  });
  for (const tenantId of ['tenant-a', 'tenant-b']) {
    const token = await signProdAuthToken({ actorId: 'viewer', tenantId, roles: ['viewer'] }, AUTH_SECRET);
    const response = await app.request(`${R25_F04_ROUTE_BASE}/entries`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.deepEqual(result.entries.map(row => row.id), tenantId === 'tenant-a' ? [entry.id] : []);
    assert.equal(result.usage.totalSealedItems, tenantId === 'tenant-a' ? 1 : 0);
    assert.doesNotMatch(JSON.stringify(result), /synthetic listing test/);
  }
});

it('does not acknowledge or cache new seals when configured D1 fails to write', async () => {
  const sqlite = createSqliteD1Database();
  sqlite.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f04-e2ee-vault.sql', import.meta.url), 'utf8'));
  sqlite.exec(`CREATE TRIGGER fail_vault_meter BEFORE INSERT ON prod_r25_f04_usage
    BEGIN SELECT RAISE(ABORT, 'synthetic metering failure'); END;`);
  const db = sqlite;
  const repo = new E2eeMailboxVaultRepository({
    db,
    masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
    sealSecret: 'independent-test-seal-secret-32-bytes-min',
  });
  const app = createE2eeMailboxVaultApp({ repository: repo, authConfig: { signingSecret: AUTH_SECRET } });
  const token = await signProdAuthToken({ actorId: 'editor', tenantId: 'fixture', roles: ['editor'] }, AUTH_SECRET);
  const send = () => app.request(`${R25_F04_ROUTE_BASE}/seal`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ idempotencyKey: 'failed-write-fixture', mailboxId: 'fixture', keyId: 'k-1', plaintext: 'Synthetic test.' }),
  });
  const failed = await send();
  assert.equal(failed.status, 503);
  assert.equal((await failed.json()).error.code, 'VAULT_STORAGE_UNAVAILABLE');
  assert.equal((await repo.getUsage('fixture')).totalSealedItems, 0);
  assert.deepEqual(await repo.listEntries('fixture'), []);
  sqlite.exec('DROP TRIGGER fail_vault_meter');
  const stored = await send();
  assert.equal(stored.status, 201);
  assert.equal((await stored.json()).replayed, false);
  const replay = await send();
  assert.equal(replay.status, 200);
  assert.equal((await replay.json()).replayed, true);
  assert.equal((await repo.getUsage('fixture')).totalSealedItems, 1);
});

it('does not fall back to cached vault entries or acknowledge failed rotation and deletion', async () => {
  const sqlite = createSqliteD1Database();
  sqlite.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f04-e2ee-vault.sql', import.meta.url), 'utf8'));
  let blocked = null;
  const db = {
    batch: (statements) => sqlite.batch(statements),
    prepare(sql) {
      const stmt = sqlite.prepare(sql);
      if (blocked === 'write' && /^\s*(UPDATE|DELETE)/.test(sql)) {
        stmt.run = async () => ({ success: false, meta: { changes: 0 } });
      }
      if (blocked === 'read' && /^\s*SELECT/.test(sql)) {
        stmt.first = stmt.all = async () => { throw new Error('fixture unavailable'); };
      }
      return stmt;
    },
  };
  const repo = new E2eeMailboxVaultRepository({
    db, masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
    sealSecret: 'independent-test-seal-secret-32-bytes-min',
  });
  const app = createE2eeMailboxVaultApp({ repository: repo, authConfig: { signingSecret: AUTH_SECRET } });
  const token = await signProdAuthToken({ actorId: 'fixture-admin', tenantId: 'fixture', roles: ['admin'] }, AUTH_SECRET);
  const send = (method, suffix, body) => app.request(`${R25_F04_ROUTE_BASE}${suffix}`, {
    method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const created = await send('POST', '/seal', {
    idempotencyKey: 'rotation-storage-fixture', mailboxId: 'fixture', keyId: 'k-1', plaintext: 'Synthetic test.',
  });
  assert.equal(created.status, 201);
  const { entry: { id } } = await created.json();
  const endpoint = `/entries/${id}`;
  const rotation = { newKeyId: 'k-2', expectedVersion: 1 };
  blocked = 'write';
  assert.equal((await send('PUT', endpoint + '/rotate', rotation)).status, 503);
  const failedDelete = await send('DELETE', endpoint);
  assert.equal(failedDelete.status, 503);
  assert.equal(failedDelete.headers.get('cache-control'), 'no-store');
  blocked = 'read';
  assert.equal((await send('GET', '/entries')).status, 503);
  blocked = null;
  assert.equal((await repo.getEntry('fixture', id)).version, 1);
  assert.equal((await send('PUT', endpoint + '/rotate', rotation)).status, 200);
  assert.equal((await send('DELETE', endpoint)).status, 200);
  assert.equal((await send('DELETE', endpoint)).status, 404);
});

it('replays concurrent seal requests across repositories without counting twice', async () => {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f04-e2ee-vault.sql', import.meta.url), 'utf8'));
  const options = {
    db,
    masterKeyMaterial: 'independent-test-material-32-bytes-minimum',
    sealSecret: 'independent-test-seal-secret-32-bytes-min',
  };
  const left = new E2eeMailboxVaultRepository(options);
  const right = new E2eeMailboxVaultRepository(options);
  const input = {
    idempotencyKey: 'concurrent-fixture', mailboxId: 'fixture',
    keyId: 'key-1', plaintext: 'Synthetic note',
  };
  const results = await Promise.all([
    left.sealEntry('tenant-a', input),
    right.sealEntry('tenant-a', input),
  ]);
  assert.equal(results[0].entry.id, results[1].entry.id);
  assert.equal(results.filter(result => result.replayed).length, 1);
  assert.equal((await left.getUsage('tenant-a')).totalSealedItems, 1);
  assert.equal((await right.listEntries('tenant-a')).length, 1);
  const other = await right.sealEntry('tenant-b', input);
  assert.equal(other.replayed, false);
  assert.notEqual(other.entry.id, results[0].entry.id);
  assert.equal((await left.getUsage('tenant-b')).totalSealedItems, 1);
});
