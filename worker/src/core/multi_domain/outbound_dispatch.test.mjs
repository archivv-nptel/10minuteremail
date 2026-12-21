import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { dispatchViaOutboundProvider } from './outbound_dispatch.ts';

test('dispatch selects only the owned sender domain and never silently reroutes', async () => {
  const DB = createSqliteD1Database();
  DB.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
  const add = (id, tenant, domain, direction, status, pool) => DB.prepare(
    `INSERT INTO prod_r25_f01_domain_routes
     (id,tenant_id,idempotency_key,domain,direction,status,target_pool,dag_rules_json,audit_checksum,created_at,updated_at)
     VALUES(?,?,?,?,?,?,?,'{}','fixture','now','now')`,
  ).bind(id, tenant, id, domain, direction, status, pool).run();
  await add('a','tenant-a','owned.test','outbound','active','smtp');
  await add('b','tenant-b','owned.test','outbound','active','cloudflare');
  await add('c','tenant-a','owned.test','inbound','active','cloudflare');
  await add('d','tenant-a','owned.test','outbound','paused','resend');
  const env = { DB, R25_F01_DOMAIN_TENANTS: JSON.stringify({ 'owned.test': 'tenant-a' }) };
  const calls = [];
  const send = (domain, bindings = env, providers = {
    resend: async () => { calls.push('resend'); },
    smtp: async () => { calls.push('smtp'); },
    cloudflare: async () => { calls.push('cloudflare'); },
  }) => dispatchViaOutboundProvider(bindings, domain, providers);
  await send('owned.test');
  env.ENABLE_R25_F01_OUTBOUND = 'true';
  await send('unowned.test');
  await send('OWNED.TEST');
  assert.deepEqual(calls, ['resend', 'resend', 'smtp']);
  await assert.rejects(send('owned.test', env, {}), /not configured/);
  await assert.rejects(send('owned.test', env, {
    smtp: async () => { throw new Error('SMTP not accepted'); },
    resend: async () => { calls.push('unexpected'); },
  }), /SMTP not accepted/);
  env.R25_F01_OUTBOUND_FALLBACKS = '{"owned.test":"cloudflare","other.test":"resend"}';
  await send('OWNED.TEST', env, {
    resend: async () => { calls.push('wrong provider'); },
    cloudflare: async () => { calls.push('explicit fallback'); },
  });
  await assert.rejects(send('owned.test', env, {
    resend: async () => { calls.push('wrong provider'); },
  }), /not configured/);
  await assert.rejects(send('owned.test', env, {
    smtp: async () => { throw new Error('delivery uncertain'); },
    cloudflare: async () => { calls.push('unexpected fallback'); },
  }), /delivery uncertain/);
  env.R25_F01_OUTBOUND_FALLBACKS = '{"other.test":"resend"}';
  await assert.rejects(send('owned.test', env, {
    resend: async () => { calls.push('wrong domain'); },
  }), /not configured/);
  env.R25_F01_OUTBOUND_FALLBACKS = '{"owned.test":"external"}';
  await assert.rejects(send('owned.test', env, {}), /unsupported/);
  env.R25_F01_OUTBOUND_FALLBACKS = '{"owned.test":"cloudflare"}';
  await add('e','tenant-a','owned.test','bidirectional','active','resend');
  await assert.rejects(send('owned.test'), /More than one/);
  assert.deepEqual(calls, ['resend', 'resend', 'smtp', 'explicit fallback']);
});
