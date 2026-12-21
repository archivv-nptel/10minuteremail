// Build the Worker with Wrangler --dry-run and run this separately with
// WORKER_BUNDLE set to the bundled script path. No remote Worker or mail services are called.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env } from 'node:process';
import { test } from 'node:test';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { R25_F07_ROUTE_BASE as route } from './transactional_template_batch_api_schema.ts';

const require = createRequire(import.meta.url);
const wranglerRequire = createRequire(require.resolve('wrangler'));
const { Miniflare, convertV4MiniflareOptions } = wranglerRequire('miniflare');

test('built Worker persists one authenticated tenant batch for concurrent retries without dispatch', async (t) => {
  const prodSecret = 'integration-only-prod-transactional-secret';
  const signingSecret = 'integration-only-f07-signing-separate-key';
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true,
    scriptPath: resolve(env.WORKER_BUNDLE),
    compatibilityDate: '2026-10-01',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    bindings: {
      ENABLE_R25_F07_BATCH_API: 'true',
      PROD_AUTH_SIGNING_SECRET: prodSecret,
      R25_F07_WEBHOOK_SIGNING_SECRET: signingSecret,
    },
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const sql = readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8');
  for (const statement of sql.replace(/^\s*--.*$/gm, '').split(';')) {
    if (statement.trim()) await db.prepare(statement).run();
  }
  const token = (tenantId, role) => signProdAuthToken({ actorId: 'fixture', tenantId, roles: [role] }, prodSecret);
  const [editor, viewer, outsider] = await Promise.all([
    token('tenant-a', 'editor'), token('tenant-a', 'viewer'), token('tenant-b', 'editor'),
  ]);
  const payload = {
    schemaVersion: 1,
    templateName: 'receipt',
    subjectTemplate: 'Hello {{name}}',
    htmlTemplate: '<p>Hello {{name}}</p>',
    recipients: [{ email: 'recipient@example.invalid', variables: { name: 'Fixture' } }],
  };
  const send = (method, path, credential, data, key = 'fixture-idempotency-key') =>
    mf.dispatchFetch('http://worker.example.invalid' + path, {
      method,
      headers: {
        ...(credential ? { authorization: `Bearer ${credential}` } : {}),
        ...(data ? { 'content-type': 'application/json', 'idempotency-key': key } : {}),
      },
      ...(data ? { body: JSON.stringify(data) } : {}),
    });
  assert.equal((await send('GET', route)).status, 401);
  assert.equal((await send('POST', route, viewer, payload)).status, 403);
  assert.equal((await send('POST', route, editor, { ...payload, schemaVersion: 2 })).status, 400);
  assert.equal((await send('POST', route, editor, { ...payload, tenantId: 'tenant-b' })).status, 403);
  assert.equal((await send('POST', route, editor, {
    ...payload,
    htmlTemplate: '{{name}}'.repeat(1000),
    recipients: [{ email: 'recipient@example.invalid', variables: { name: '<'.repeat(1000) } }],
  })).status, 413);

  const results = await Promise.all(Array.from({ length: 6 }, () => send('POST', route, editor, payload)));
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 200, 200, 200, 200, 201]);
  const responses = await Promise.all(results.map((r) => r.json()));
  const { id } = responses[0].batch;
  assert.ok(responses.every((r) => r.batch.id === id && r.deliveryConfigured === false));
  assert.ok(responses.every((r) => !('recipients' in r.batch) && !('htmlTemplate' in r.batch)));
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f07_transactional_usage_ledger').first('n'), 1);
  assert.equal((await send('GET', route + '/' + id, outsider)).status, 404);
  assert.equal((await send('DELETE', route + '/' + id, outsider)).status, 404);
  const own = await send('GET', route + '/' + id, viewer);
  assert.equal(own.status, 200);
  assert.equal(own.headers.get('cache-control'), 'no-store');
  const progressPath = route + '/' + id + '/progress';
  assert.equal((await send('GET', progressPath, outsider)).status, 404);
  const progress = await send('GET', progressPath, viewer);
  assert.match(progress.headers.get('content-type'), /^text\/event-stream/);
  assert.equal(progress.headers.get('cache-control'), 'no-store');
  const reader = progress.body.getReader();
  const decoder = new TextDecoder();
  const first = decoder.decode((await reader.read()).value);
  assert.match(first, /event: progress/);
  assert.match(first, /"status":"queued"/);
  assert.equal((await send('DELETE', route + '/' + id, editor)).status, 200);
  const second = decoder.decode((await reader.read()).value);
  assert.match(second, /"status":"cancelled"/);
  assert.equal((await reader.read()).done, true);
  assert.equal((await send('GET', route + '/' + id, editor)).status, 404);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f07_transactional_usage_ledger').first('n'), 2);
});
