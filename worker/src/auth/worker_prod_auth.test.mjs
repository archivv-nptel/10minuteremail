import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  authenticateWorkerRequest,
  hashApiKeySha256,
  signWorkerJwt,
} from './worker_prod_auth.ts';

function createMockD1(rows) {
  return {
    prepare() {
      let bound = [];
      const stmt = {
        bind(...args) {
          bound = args;
          return stmt;
        },
        async first() {
          const hash = bound[0];
          return rows.find((r) => r.lookup_hash_sha256 === hash) ?? null;
        },
      };
      return stmt;
    },
  };
}

describe('worker_prod_auth — live D1 SHA-256 API key & env.JWT_SECRET HS256 JWT auth', () => {
  it('authenticates valid Bearer HS256 JWT signed with env.JWT_SECRET', async () => {
    const secret = 'prod-env-jwt-secret-32-chars-minimum';
    const jwt = await signWorkerJwt(
      { sub: 'user-42', tenantId: 'tenant-alpha', roles: ['editor'] },
      secret,
    );
    const headers = new Headers({ Authorization: `Bearer ${jwt}` });
    const res = await authenticateWorkerRequest(headers, { JWT_SECRET: secret }, 'editor');
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.principal.actorId, 'user-42');
      assert.equal(res.principal.tenantId, 'tenant-alpha');
      assert.deepEqual(res.principal.roles, ['editor']);
    }
  });

  it('rejects JWT signed with wrong secret and spoofed-only identity headers with 401', async () => {
    const jwt = await signWorkerJwt(
      { sub: 'user-42', tenantId: 'tenant-alpha', roles: ['admin'] },
      'wrong-secret',
    );
    const badJwt = await authenticateWorkerRequest(
      new Headers({ Authorization: `Bearer ${jwt}` }),
      { JWT_SECRET: 'real-secret' },
      'viewer',
    );
    assert.equal(badJwt.ok, false);
    if (!badJwt.ok) assert.equal(badJwt.failure.status, 401);

    const spoofed = await authenticateWorkerRequest(
      new Headers({
        'x-tenant-id': 'tenant-alpha',
        'x-actor-id': 'admin-spoof',
        'x-actor-roles': 'admin',
        'x-actor-permissions': '*',
      }),
      { JWT_SECRET: 'real-secret' },
      'viewer',
    );
    assert.equal(spoofed.ok, false);
    if (!spoofed.ok) assert.equal(spoofed.failure.status, 401);
  });

  it('authenticates D1 SHA-256 API key and rejects revoked or expired keys with 401', async () => {
    const activeRaw = 'remail_live_active_key_99887766';
    const revokedRaw = 'remail_live_revoked_key_11223344';
    const expiredRaw = 'remail_live_expired_key_55667788';
    const db = createMockD1([
      {
        id: 'k1',
        tenant_id: 'tenant-api',
        actor_id: 'svc-1',
        roles_json: '["admin"]',
        lookup_hash_sha256: await hashApiKeySha256(activeRaw),
        revoked_at: null,
        expires_at: '2099-01-01T00:00:00Z',
      },
      {
        id: 'k2',
        tenant_id: 'tenant-api',
        actor_id: 'svc-2',
        roles_json: '["admin"]',
        lookup_hash_sha256: await hashApiKeySha256(revokedRaw),
        revoked_at: '2026-01-01T00:00:00Z',
        expires_at: null,
      },
      {
        id: 'k3',
        tenant_id: 'tenant-api',
        actor_id: 'svc-3',
        roles_json: '["admin"]',
        lookup_hash_sha256: await hashApiKeySha256(expiredRaw),
        revoked_at: null,
        expires_at: '2020-01-01T00:00:00Z',
      },
    ]);

    const okRes = await authenticateWorkerRequest(
      new Headers({ Authorization: `ApiKey ${activeRaw}` }),
      { DB: db },
      'admin',
    );
    assert.equal(okRes.ok, true);

    const revRes = await authenticateWorkerRequest(
      new Headers({ 'x-api-key': revokedRaw }),
      { DB: db },
      'viewer',
    );
    assert.equal(revRes.ok, false);
    if (!revRes.ok) assert.equal(revRes.failure.status, 401);

    const expRes = await authenticateWorkerRequest(
      new Headers({ Authorization: `ApiKey ${expiredRaw}` }),
      { DB: db },
      'viewer',
    );
    assert.equal(expRes.ok, false);
    if (!expRes.ok) assert.equal(expRes.failure.status, 401);
  });

  it('rejects cross-tenant x-tenant-id header mismatch and empty/insufficient roles with 403', async () => {
    const secret = 'prod-env-jwt-secret-32-chars-minimum';
    const jwt = await signWorkerJwt(
      { sub: 'user-1', tenantId: 'tenant-a', roles: ['viewer'] },
      secret,
    );
    const mismatch = await authenticateWorkerRequest(
      new Headers({ Authorization: `Bearer ${jwt}`, 'x-tenant-id': 'tenant-b' }),
      { JWT_SECRET: secret },
      'viewer',
    );
    assert.equal(mismatch.ok, false);
    if (!mismatch.ok) assert.equal(mismatch.failure.status, 403);

    const lowRole = await authenticateWorkerRequest(
      new Headers({ Authorization: `Bearer ${jwt}` }),
      { JWT_SECRET: secret },
      'admin',
    );
    assert.equal(lowRole.ok, false);
    if (!lowRole.ok) assert.equal(lowRole.failure.status, 403);

    const emptyRolesJwt = await signWorkerJwt(
      { sub: 'user-2', tenantId: 'tenant-a', roles: [] },
      secret,
    );
    const emptyRes = await authenticateWorkerRequest(
      new Headers({ Authorization: `Bearer ${emptyRolesJwt}` }),
      { JWT_SECRET: secret },
      'viewer',
    );
    assert.equal(emptyRes.ok, false);
    if (!emptyRes.ok) assert.equal(emptyRes.failure.status, 403);
  });
});
