// Run with the Wrangler dry-run bundle. All metrics and IDs are synthetic; no exporter runs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env } from 'node:process';
import { test } from 'node:test';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';

const base = '/api/v2/10minuteremail/r07-telemetry-error-usage-metering-hook/windows';
const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = createRequire(require.resolve('wrangler'))('miniflare');

test('bundled local telemetry scopes durable idempotent ingestion, status and removal', async (t) => {
  const secret = 'integration-only-production-metering-auth-secret';
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, scriptPath: resolve(env.WORKER_BUNDLE),
    compatibilityDate: '2026-10-01', compatibilityFlags: ['nodejs_compat'], d1Databases: ['DB'],
    bindings: {
      JWT_SECRET: 'integration-only-unused-legacy-jwt-secret',
      ENABLE_R25_F11_LOCAL_METERING: 'true', PROD_AUTH_SIGNING_SECRET: secret,
      R25_F11_METER_SIGNING_SECRET: 'integration-only-metering-signing-secret',
    },
  }));
  t.after(() => mf.dispose());
  const token = (tenantId, role) => signProdAuthToken({ actorId: 'fixture', tenantId, roles: [role] }, secret);
  const [editor, viewer, outsider, admin] = await Promise.all([
    token('a', 'editor'), token('a', 'viewer'), token('b', 'admin'), token('a', 'admin'),
  ]);
  const fixture = { schemaVersion: 1, serviceName: 'fixture-mail', spanName: 'fixture-ingest',
    traceId: '1234567890abcdef1234567890abcdef', latencyMs: 1234, errorCount: 1 };
  const send = (method, suffix, credential, body, key = 'fixture') =>
    mf.dispatchFetch('http://worker.example.invalid' + base + suffix, {
      method, headers: {
        ...(credential ? { authorization: `Bearer ${credential}` } : {}),
        ...(body ? { 'content-type': 'application/json', 'idempotency-key': key } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  assert.equal((await send('POST', '', undefined, fixture)).status, 401);
  assert.equal((await send('POST', '', viewer, fixture)).status, 403);
  assert.equal((await send('POST', '', editor, fixture)).status, 503);
  const db = await mf.getD1Database('DB');
  const sql = readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8');
  for (const statement of sql.replace(/^\s*--.*$/gm, '').split(';')) {
    if (statement.trim()) await db.prepare(statement).run();
  }
  assert.equal((await send('POST', '', editor, { ...fixture, attributes: {} })).status, 400);
  assert.equal((await send('POST', '', editor, { ...fixture, spanName: 'not/a/machine/name' })).status, 400);
  const ingests = await Promise.all(Array.from({ length: 6 }, () => send('POST', '', editor, fixture)));
  assert.deepEqual(ingests.map((r) => r.status).sort(), [200, 200, 200, 200, 200, 201]);
  const responses = await Promise.all(ingests.map((r) => r.json()));
  const first = responses[0].window;
  assert.ok(responses.every((r) => r.window.id === first.id && !r.exportEnabled));
  assert.equal(first.samplingReason, 'tail_error');
  assert.ok(!('traceId' in first) && !('traceHmac' in first));
  const endpoint = '/' + first.id;
  assert.equal((await send('GET', endpoint, outsider)).status, 404);
  const own = await send('GET', endpoint, viewer);
  assert.equal(own.status, 200);
  assert.equal(own.headers.get('cache-control'), 'no-store');
  const patch = { schemaVersion: 1, expectedVersion: 1, status: 'resolved' };
  assert.equal((await send('PATCH', endpoint, editor, patch)).status, 200);
  assert.equal((await send('PATCH', endpoint, editor, patch)).status, 409);
  assert.equal((await send('DELETE', endpoint, editor)).status, 403);
  assert.equal((await send('DELETE', endpoint, outsider)).status, 404);
  assert.equal((await send('DELETE', endpoint, admin)).status, 200);
  assert.equal((await send('POST', '', editor, fixture)).status, 409);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f11_telemetry_usage_ledger').first('n'), 3);
});
