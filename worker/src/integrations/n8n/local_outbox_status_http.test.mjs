import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Hono } from 'hono';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { LOCAL_OUTBOX_STATUS_ROUTE, serveLocalOutboxStatus } from './local_outbox_status_http.ts';

test('outbox summary is off by default and returns bounded counts for one tenant only', async () => {
  const DB = createSqliteD1Database();
  DB.exec(readFileSync(new URL('../../../../db/migrations/r25-f13_r03_cloudevents_durable_workflow_bridge.sql', import.meta.url), 'utf8'));
  const insert = `INSERT INTO f13_cloudevents_outbox
    (id,tenant_id,event_type,event_source,subject,target_webhook_url,payload_json,delivery_state,next_attempt_at,audit_checksum,webhook_signature_hmac,created_at,updated_at,deleted_at)
    VALUES(?,?,'fixture','/fixture','private','https://example.com','{}',?,'2026-01-01','test','test','2026-01-01',?,?)`;
  for (let i = 0; i < 101; i += 1) {
    await DB.prepare(insert).bind('a' + i, 'a', 'pending', String(i).padStart(4,'0'), null).run();
  }
  await DB.prepare(insert).bind('b1', 'b', 'delivered', '2100', null).run();
  await DB.prepare(insert).bind('a-deleted', 'a', 'delivered', '2100', '2100').run();
  const env = { DB, R25_F13_LOCAL_OUTBOX_STATUS: 'true', PROD_AUTH_SIGNING_SECRET: 'fixture-only-outbox-auth' };
  const app = new Hono().get(LOCAL_OUTBOX_STATUS_ROUTE, serveLocalOutboxStatus);
  const token = (roles) => signProdAuthToken({ actorId: 'fixture', tenantId: 'a', roles }, env.PROD_AUTH_SIGNING_SECRET);
  const request = (bindings, t, suffix = '') => app.request(LOCAL_OUTBOX_STATUS_ROUTE + suffix, {
    headers: t ? { authorization: 'Bearer ' + t } : undefined,
  }, bindings);
  const admin = await token(['admin']);
  assert.equal((await request({ DB }, admin)).status, 404);
  assert.equal((await request(env)).status, 401);
  assert.equal((await request(env, await token(['viewer']))).status, 403);
  assert.equal((await request(env, admin, '?tenantId=b')).status, 403);
  assert.equal((await request({ ...env, DB: createSqliteD1Database() }, admin)).status, 503);
  const ok = await request(env, admin);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await ok.json(), { ok: true, mode: 'status-only', sampled: 100, truncated: true,
    counts: { pending: 100, dispatched: 0, delivered: 0, dead_letter: 0, unknown: 0 } });
});
