// Run with WORKER_BUNDLE pointing to a Wrangler dry-run bundle. Local workerd and D1 only.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env } from 'node:process';
import { test } from 'node:test';
import { signProdAuthToken } from '../prod_auth_guard.ts';
import { R25_F09_ROUTE_BASE as path } from './r22_authzed_rebac_tenant_isolation_schema.ts';

const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = createRequire(require.resolve('wrangler'))('miniflare');

test('bundled Worker authorizes only the signed tenant and subject, with admin-only mutations', async (t) => {
  const secret = 'integration-only-production-policy-auth-secret';
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, scriptPath: resolve(env.WORKER_BUNDLE),
    compatibilityDate: '2026-10-01', compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    bindings: {
      JWT_SECRET: 'integration-only-unused-legacy-jwt-secret',
      ENABLE_R25_F09_REBAC_API: 'true', PROD_AUTH_SIGNING_SECRET: secret,
      R25_F09_TUPLE_SIGNING_SECRET: 'integration-only-tuple-signing-secret',
    },
  }));
  t.after(() => mf.dispose());
  const sign = (tenantId, actorId, role) => signProdAuthToken({ tenantId, actorId, roles: [role] }, secret);
  const [admin, viewer, outsider, foreignAdmin] = await Promise.all([
    sign('a', 'maintainer', 'admin'), sign('a', 'person', 'viewer'),
    sign('b', 'person', 'viewer'), sign('b', 'maintainer', 'admin'),
  ]);
  const send = (method, endpoint, token, body, key = 'fixture') =>
    mf.dispatchFetch('http://worker.example.invalid' + path + endpoint, {
      method, headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(body ? { 'content-type': 'application/json', 'idempotency-key': key } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  const check = { schemaVersion: 1, objectType: 'mailbox', objectId: 'fixture', permission: 'read' };
  const tuple = { schemaVersion: 1, objectType: 'mailbox', objectId: 'fixture', subjectType: 'user', subjectId: 'person', relation: 'viewer', effect: 'allow' };
  assert.equal((await send('POST', '/check', undefined, check)).status, 401);
  const unavailable = await send('POST', '/check', viewer, check);
  assert.equal(unavailable.status, 503);
  assert.equal((await unavailable.json()).allowed, undefined);
  const db = await mf.getD1Database('DB');
  const sql = readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8');
  for (const statement of sql.replace(/^\s*--.*$/gm, '').split(';')) {
    if (statement.trim()) await db.prepare(statement).run();
  }
  assert.equal((await send('POST', '/tuples', viewer, tuple)).status, 403);
  assert.equal((await send('POST', '/check', viewer, { ...check, subjectId: 'someone-else' })).status, 403);
  assert.equal((await send('POST', '/check', viewer, { ...check, tenantId: 'b' })).status, 403);
  assert.equal((await send('POST', '/check', viewer, { ...check, schemaVersion: 9 })).status, 400);
  const posts = await Promise.all(Array.from({ length: 6 }, () => send('POST', '/tuples', admin, tuple)));
  assert.deepEqual(posts.map((r) => r.status).sort(), [200, 200, 200, 200, 200, 201]);
  const responses = await Promise.all(posts.map((r) => r.json()));
  const { id } = responses[0].tuple;
  assert.ok(responses.every((r) => r.tuple.id === id && !('tupleHmac' in r.tuple)));
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f09_rebac_usage_ledger').first('n'), 1);
  assert.equal((await send('DELETE', '/tuples/' + id, foreignAdmin)).status, 404);
  const same = await send('POST', '/check', viewer, check);
  assert.equal(same.headers.get('cache-control'), 'no-store');
  assert.equal((await same.json()).allowed, true);
  assert.equal((await (await send('POST', '/check', outsider, check)).json()).allowed, false);
  const deny = await send('POST', '/tuples', admin, { ...tuple, effect: 'deny' }, 'explicit-deny');
  assert.equal(deny.status, 201);
  assert.equal((await (await send('POST', '/check', viewer, check)).json()).allowed, false);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f09_reliability_incidents').first('n'), 0);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f09_rebac_usage_ledger').first('n'), 2);
});
