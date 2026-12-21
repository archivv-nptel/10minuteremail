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

  // Same built Worker, now exercising the actual inbound email entry point.
  db.exec(`CREATE TABLE address (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    INSERT INTO address(name) VALUES ('box@owned.test');
    CREATE TABLE raw_mails (id INTEGER PRIMARY KEY, source TEXT, address TEXT, raw TEXT, message_id TEXT);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    INSERT INTO prod_r25_f01_domain_routes
      (id,tenant_id,idempotency_key,domain,direction,status,target_pool,dag_rules_json,audit_checksum,created_at,updated_at)
      VALUES ('in','tenant-a','in','owned.test','inbound','active','mailbox-only','{}','fixture','now','now');`);
  const prepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    const statement = prepare(sql);
    if (!sql.startsWith('INSERT INTO raw_mails')) return statement;
    const run = statement.run.bind(statement);
    statement.run = async () => {
      const result = await run();
      result.meta.last_row_id = await prepare('SELECT last_insert_rowid() AS id').first('id');
      return result;
    };
    return statement;
  };
  const emailEnv = { ...env, ENABLE_R25_F01_INBOUND: 'true', R25_F01_DOMAIN_TENANTS: '{"owned.test":"tenant-a"}' };
  const raw = "From: fixture@example.test\r\nSubject: Local test\r\n\r\nSample";
  const rejects = [];
  const deliver = (to) => worker.email({
    to, from: 'fixture@example.test', headers: new Headers({ 'Message-ID': '<fixture>' }),
    raw: new Response(raw).body, rawSize: raw.length, setReject: (reason) => rejects.push(reason),
    forward: () => assert.fail('mailbox-only must not forward'),
  }, emailEnv, {});
  await deliver('box@owned.test');
  assert.deepEqual(rejects, []);
  const stored = await db.prepare('SELECT address, raw FROM raw_mails').first();
  assert.equal(stored.address, 'box@owned.test');
  assert.equal(stored.raw, raw);
  await deliver('missing@owned.test');
  assert.deepEqual(rejects, ['Unknown address']);
  assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM raw_mails').first('count'), 1);

  emailEnv.ENABLE_R25_F01_DISPATCH_DAG = 'true';
  const updateGraph = (dagRules) => db.prepare(
    'UPDATE prod_r25_f01_domain_routes SET dag_rules_json = ? WHERE id = ?',
  ).bind(JSON.stringify(dagRules), 'in').run();
  // The earlier fixture has no executable graph. Strict mode rejects it before storing.
  await assert.rejects(deliver('box@owned.test'), /Invalid route dispatch graph/);
  await updateGraph({
    nodes: [{ id: 'start', type: 'ingress' }, { id: 'end', type: 'pool_dispatch' }],
    edges: Array.from({ length: 513 }, (_, priority) => ({ from: 'start', to: 'end', priority })),
  });
  await assert.rejects(deliver('box@owned.test'), /Route dispatch graph is too large/);
  assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM raw_mails').first('count'), 1);
  await updateGraph({
    nodes: [{ id: 'start', type: 'ingress' }, { id: 'end', type: 'pool_dispatch' }],
    edges: [{ from: 'start', to: 'end', condition: 'inbound' }],
  });
  await deliver('box@owned.test');
  assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM raw_mails').first('count'), 2);

  const streamPath = `${R25_F01_ROUTE_BASE}/stream`;
  assert.equal((await send(streamPath, env)).status, 401);
  assert.equal((await send(streamPath + '?tenantId=foreign', env, token)).status, 403);
  const stream = await send(streamPath, env, token);
  assert.equal(stream.status, 200);
  assert.match(stream.headers.get('content-type'), /text\/event-stream/);
  assert.equal(stream.headers.get('cache-control'), 'no-store');
  const reader = stream.body.getReader();
  const decoder = new TextDecoder();
  const initial = decoder.decode((await reader.read()).value);
  assert.match(initial, /event: progress/);
  assert.match(initial, /"records":1/);
  await db.prepare('UPDATE prod_r25_f01_domain_routes SET version = 2 WHERE id = ?').bind('in').run();
  let observed = '';
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    observed += decoder.decode(chunk.value, { stream: true });
  }
  assert.match(observed, /"revisions":2/);
  assert.match(observed, /event: done/);
  assert.doesNotMatch(observed, /fixture@example|rawMime|target_pool/);
});
