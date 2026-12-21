import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Hono } from 'hono';
import {
  PROD_AUTH_ERROR_CODES,
  requireAuthenticatedPrincipal,
  sha256Hex,
  signProdAuthToken,
} from './prod_auth_guard.ts';

const TEST_SECRET = 'unit-test-hmac-sha256-secret-key-2026-10minuteremail';

function buildTestApp(apiKeys = []) {
  const app = new Hono();
  const config = { signingSecret: TEST_SECRET, apiKeys };

  app.get('/items', async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config,
    });
    if (!auth.ok) return auth.response;
    return c.json({ ok: true, principal: auth.principal });
  });

  app.post('/items', async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId: typeof body.tenantId === 'string' ? body.tenantId : undefined,
      config,
    });
    if (!auth.ok) return auth.response;
    return c.json({ ok: true, actor: auth.principal.actorId }, 201);
  });

  app.delete('/items/:id', async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      config,
    });
    if (!auth.ok) return auth.response;
    return c.json({ ok: true, deleted: c.req.param('id') });
  });

  return app;
}

describe('worker/src/auth/prod_auth_guard.ts', () => {
  it('returns 401 UNAUTHENTICATED with Cache-Control: no-store when missing credentials or only spoofed headers', async () => {
    const app = buildTestApp();
    const res = await app.request('/items', {
      headers: {
        'x-tenant-id': 'tenant-spoof',
        'x-actor-id': 'admin-spoof',
        'x-actor-roles': 'owner,admin',
        'x-actor-permissions': '*',
      },
    });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.equal(body.error.code, PROD_AUTH_ERROR_CODES.UNAUTHENTICATED);
  });

  it('rejects tampered and expired Bearer tokens with 401 UNAUTHENTICATED', async () => {
    const app = buildTestApp();
    const valid = await signProdAuthToken(
      { actorId: 'u1', tenantId: 't1', roles: ['viewer'] },
      TEST_SECRET,
    );
    const tampered = `${valid.slice(0, -2)}AA`;
    const resTampered = await app.request('/items', {
      headers: { authorization: `Bearer ${tampered}` },
    });
    assert.equal(resTampered.status, 401);

    const expired = await signProdAuthToken(
      { actorId: 'u1', tenantId: 't1', roles: ['viewer'], iat: 100, exp: 200 },
      TEST_SECRET,
    );
    const resExpired = await app.request('/items', {
      headers: { authorization: `Bearer ${expired}` },
    });
    assert.equal(resExpired.status, 401);
  });

  it('returns 403 TENANT_HEADER_MISMATCH when x-tenant-id contradicts authenticated principal', async () => {
    const app = buildTestApp();
    const token = await signProdAuthToken(
      { actorId: 'u1', tenantId: 'tenant-a', roles: ['editor'] },
      TEST_SECRET,
    );
    const res = await app.request('/items', {
      headers: {
        authorization: `Bearer ${token}`,
        'x-tenant-id': 'tenant-b',
      },
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.equal(body.error.code, PROD_AUTH_ERROR_CODES.TENANT_HEADER_MISMATCH);
  });

  it('returns 403 TENANT_MISMATCH when body or query tenantId contradicts authenticated principal', async () => {
    const app = buildTestApp();
    const token = await signProdAuthToken(
      { actorId: 'u1', tenantId: 'tenant-a', roles: ['editor'] },
      TEST_SECRET,
    );
    const res = await app.request('/items', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ tenantId: 'tenant-b' }),
    });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.error.code, PROD_AUTH_ERROR_CODES.TENANT_MISMATCH);
  });

  it('blocks empty-role RBAC bypass and insufficient role writes with 403 FORBIDDEN_ROLE', async () => {
    const app = buildTestApp();
    const emptyRolesToken = await signProdAuthToken(
      { actorId: 'u-empty', tenantId: 'tenant-a', roles: [] },
      TEST_SECRET,
    );
    const resEmpty = await app.request('/items', {
      headers: { authorization: `Bearer ${emptyRolesToken}` },
    });
    assert.equal(resEmpty.status, 403);
    assert.equal((await resEmpty.json()).error.code, PROD_AUTH_ERROR_CODES.FORBIDDEN_ROLE);

    const viewerToken = await signProdAuthToken(
      { actorId: 'u-view', tenantId: 'tenant-a', roles: ['viewer'] },
      TEST_SECRET,
    );
    const resWrite = await app.request('/items', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${viewerToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ tenantId: 'tenant-a' }),
    });
    assert.equal(resWrite.status, 403);
    assert.equal((await resWrite.json()).error.code, PROD_AUTH_ERROR_CODES.FORBIDDEN_ROLE);
  });

  it('authenticates valid Bearer token, API key, and signed session cookie across role tiers', async () => {
    const rawKey = '10m_live_test_api_key_998877';
    const keyHashHex = await sha256Hex(rawKey);
    const app = buildTestApp([
      {
        keyHashHex,
        actorId: 'svc-bot',
        tenantId: 'tenant-a',
        roles: ['admin'],
      },
    ]);

    const editorToken = await signProdAuthToken(
      { actorId: 'u-edit', tenantId: 'tenant-a', roles: ['editor'] },
      TEST_SECRET,
    );
    const postRes = await app.request('/items', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${editorToken}`,
        'x-tenant-id': 'tenant-a',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ tenantId: 'tenant-a' }),
    });
    assert.equal(postRes.status, 201);

    const delRes = await app.request('/items/item-1', {
      method: 'DELETE',
      headers: { 'x-api-key': rawKey },
    });
    assert.equal(delRes.status, 200);

    const cookieRes = await app.request('/items?tenantId=tenant-a', {
      headers: { cookie: `__Host-10m_session=${editorToken}` },
    });
    assert.equal(cookieRes.status, 200);
    const cookieBody = await cookieRes.json();
    assert.equal(cookieBody.principal.authMethod, 'session_cookie');
  });
});
