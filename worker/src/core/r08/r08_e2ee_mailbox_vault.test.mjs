import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  PROD_AUTH_ERROR_CODES,
  signProdAuthToken,
} from '../../auth/prod_auth_guard.ts';
import { E2eeMailboxVaultRepository } from './r08_e2ee_mailbox_vault_adapter.ts';
import { R25_F04_ROUTE_BASE } from './r08_e2ee_mailbox_vault_schema.ts';
import { createE2eeMailboxVaultApp } from './r08_e2ee_mailbox_vault_service.ts';

const AUTH_SECRET = 'r25-f04-test-auth-signing-secret-key-2026';

describe('R25-F04 R08 Zero-Knowledge E2EE Mailbox Vault (4-Layer Production Suite)', () => {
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

    const secretBody = 'Top secret zero-knowledge mailbox payload #9981';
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
    const repo = new E2eeMailboxVaultRepository();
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
  });
});
