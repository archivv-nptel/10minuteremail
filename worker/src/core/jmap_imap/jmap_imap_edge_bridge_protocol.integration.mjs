// Run the actual Wrangler dry-run bundle in local workerd + D1. No mailbox or network proxy is used.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env } from 'node:process';
import { test } from 'node:test';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { R25_F08_ROUTE_BASE as path } from './jmap_imap_edge_bridge_protocol_schema.ts';

const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = createRequire(require.resolve('wrangler'))('miniflare');

test('bundled Worker stores one tenant session for retries and streams only its metadata', async (t) => {
  const secret = 'integration-only-bridge-production-auth-secret';
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true,
    scriptPath: resolve(env.WORKER_BUNDLE),
    compatibilityDate: '2026-10-01',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    bindings: {
      JWT_SECRET: 'integration-only-unused-legacy-jwt-secret',
      ENABLE_R25_F08_SESSION_API: 'true',
      PROD_AUTH_SIGNING_SECRET: secret,
      R25_F08_SESSION_SIGNING_SECRET: 'integration-only-bridge-signing-secret',
    },
  }));
  t.after(() => mf.dispose());
  const makeToken = (tenantId, role) => signProdAuthToken({ actorId: 'fixture', tenantId, roles: [role] }, secret);
  const [editor, viewer, outsider] = await Promise.all([
    makeToken('a', 'editor'), makeToken('a', 'viewer'), makeToken('b', 'editor'),
  ]);
  const post = { schemaVersion: 1, protocol: 'dual', accountId: 'fixture-only',
    capabilities: ['urn:ietf:params:jmap:core', 'imap4rev2'] };
  const send = (method, endpoint, token, data) =>
    mf.dispatchFetch('http://worker.example.invalid' + endpoint, {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(data ? { 'content-type': 'application/json', 'idempotency-key': 'fixture' } : {}),
      },
      ...(data ? { body: JSON.stringify(data) } : {}),
    });
  assert.equal((await send('GET', path)).status, 401);
  assert.equal((await send('GET', path, viewer)).status, 503);
  const db = await mf.getD1Database('DB');
  const sql = readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8');
  for (const statement of sql.replace(/^\s*--.*$/gm, '').split(';')) {
    if (statement.trim()) await db.prepare(statement).run();
  }
  assert.equal((await send('POST', path, viewer, post)).status, 403);
  assert.equal((await send('POST', path, editor, { ...post, schemaVersion: 0 })).status, 400);
  const posts = await Promise.all(Array.from({ length: 6 }, () => send('POST', path, editor, post)));
  assert.deepEqual(posts.map((r) => r.status).sort(), [200, 200, 200, 200, 200, 201]);
  const results = await Promise.all(posts.map((r) => r.json()));
  const { id } = results[0].session;
  assert.ok(results.every((r) => r.session.id === id && !r.mailboxTransportConfigured && !r.runtimeQuotasEnforced));
  assert.ok(results.every((r) => !('accountId' in r.session) && !('sessionHmac' in r.session)));
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f08_jmap_usage_ledger').first('n'), 1);
  const endpoint = path + '/' + id;
  assert.equal((await send('GET', endpoint, outsider)).status, 404);
  assert.equal((await send('GET', endpoint + '/progress', outsider)).status, 404);
  const feed = await send('GET', endpoint + '/progress', viewer);
  assert.match(feed.headers.get('content-type'), /^text\/event-stream/);
  assert.equal(feed.headers.get('cache-control'), 'no-store');
  const stream = feed.body.getReader();
  const decoder = new TextDecoder();
  assert.match(decoder.decode((await stream.read()).value), /"status":"active"/);
  const patch = { schemaVersion: 1, expectedVersion: 1, status: 'suspended', highestModseq: 9 };
  assert.equal((await send('PATCH', endpoint, editor, patch)).status, 200);
  assert.match(decoder.decode((await stream.read()).value), /"status":"suspended"/);
  assert.equal((await send('PATCH', endpoint, editor, patch)).status, 409);
  assert.equal((await send('DELETE', endpoint, outsider)).status, 404);
  assert.equal((await send('DELETE', endpoint, editor)).status, 200);
  assert.match(decoder.decode((await stream.read()).value), /event: removed/);
  assert.equal((await stream.read()).done, true);
  assert.equal((await send('POST', path, editor, post)).status, 409);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f08_jmap_usage_ledger').first('n'), 3);
});
