import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { HybridSearchAdapterRepository } from './r24_hybrid_lexical_vector_search_adapter_adapter.ts';
import { LOCAL_SEARCH_ROUTE, serveLocalHybridSearch } from './local_hybrid_search_http.ts';

test('local HTTP search is opt-in, tenant-scoped and never returns document bodies', async () => {
  const DB = createSqliteD1Database();
  const env = { DB, R25_F14_LOCAL_SEARCH: 'true',
    R25_F14_SEARCH_SIGNING_SECRET: 'search-fixture-signer-only',
    PROD_AUTH_SIGNING_SECRET: 'search-fixture-auth-only' };
  const repo = new HybridSearchAdapterRepository(DB, env.R25_F14_SEARCH_SIGNING_SECRET);
  await repo.ensureSchema();
  for (const tenant of ['tenant-a', 'tenant-b']) {
    await repo.indexDocument(tenant, 'fixture', { indexName: 'inbox', documentId: tenant,
      title: 'Shared fixture', bodyText: 'Private body', vector: [1, 0, 0, 0] });
  }
  const token = async (role) => signProdAuthToken({ tenantId: 'tenant-a', actorId: 'fixture', roles: [role] }, env.PROD_AUTH_SIGNING_SECRET);
  const admin = await token('admin');
  const send = (bindings, key, body, suffix = '') => serveLocalHybridSearch(new Request('https://worker.test' + LOCAL_SEARCH_ROUTE + suffix, {
    method: 'POST', headers: { 'content-type': 'application/json', ...(key ? { authorization: 'Bearer ' + key } : {}) },
    body: JSON.stringify(body),
  }), bindings);
  const query = { queryText: 'shared' };
  assert.equal((await send({ ...env, R25_F14_LOCAL_SEARCH: '' }, admin, query)).status, 404);
  assert.equal((await send(env, null, query)).status, 401);
  assert.equal((await send(env, await token('viewer'), query)).status, 403);
  assert.equal((await send(env, admin, query, '?tenantId=tenant-b')).status, 403);
  assert.equal((await send(env, admin, { ...query, tenantId: 'tenant-b' })).status, 403);
  assert.equal((await send(env, admin, { queryText: 'x'.repeat(26 * 1024) })).status, 413);
  assert.equal((await send({ ...env, DB: createSqliteD1Database() }, admin, query)).status, 503);
  const response = await send(env, admin, query);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const output = await response.json();
  assert.deepEqual(output.results.map((row) => row.documentId), ['tenant-a']);
  assert.equal(Object.hasOwn(output.results[0], 'bodyText'), false);
});
