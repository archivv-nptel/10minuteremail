// Build the Worker using Wrangler's deploy --dry-run, then pass the absolute
// bundled entry path as WORKER_BUNDLE and run this file with node --test.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { env as processEnv } from 'node:process';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { R25_F01_ROUTE_BASE } from './multi_domain_router_schema.ts';

test('bundled Worker gates router registration, auth and durable reads', async () => {
  // The bundled management route does not call the Worker-only SMTP socket API.
  globalThis.self = globalThis;
  const mock = registerHooks({ resolve(specifier, context, next) {
    if (specifier === 'cloudflare:sockets') {
      return next('data:text/javascript,export function connect(){throw new Error("Unexpected SMTP connection")}', context);
    }
    return next(specifier, context);
  } });
  const { default: worker } = await import(pathToFileURL(processEnv.WORKER_BUNDLE).href)
    .finally(() => mock.deregister());
  const db = createSqliteD1Database();
  const authSecret = 'test-only-prod-auth-worker-router-2026';
  const env = { DB: db, JWT_SECRET: 'test-only-legacy-auth', PROD_AUTH_SIGNING_SECRET: authSecret,
    R25_F01_CHECKPOINT_SECRET: 'test-only-worker-checkpoint-secret-2026' };
  const url = 'https://worker.example.test';
  const send = (path, bindings = env, token) => worker.fetch(new Request(url + path, {
    headers: token ? { authorization: `Bearer ${token}` } : {},
  }), bindings);
  const path = `${R25_F01_ROUTE_BASE}/routes`;
  assert.equal((await send(path)).status, 404);
  env.ENABLE_R25_F01_ROUTER = 'true';
  assert.equal((await send(path, { ...env, PROD_AUTH_SIGNING_SECRET: '' })).status, 503);
  assert.equal((await send(path, { ...env, R25_F01_CHECKPOINT_SECRET: '' })).status, 503);
  assert.equal((await send(path)).status, 401);
  const token = await signProdAuthToken({ actorId: 'worker-test', tenantId: 'tenant-a', roles: ['viewer'] }, authSecret);
  assert.equal((await send(path, env, token)).status, 503);
  db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
  const response = await send(path, env, token);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.storageMode, 'd1');
  assert.equal(body.tenantId, 'tenant-a');
  assert.deepEqual(body.routes, []);
  assert.equal((await send(path + '?tenantId=tenant-b', env, token)).status, 403);
  assert.equal((await send('/api/settings', env, token)).status, 401);
});
