import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { resolveInboundMode } from './inbound_dispatch.ts';

test('inbound mailbox-only policy is opt-in, tenant scoped and cannot redirect mail', async () => {
  const DB = createSqliteD1Database();
  DB.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
  const insert = (id, tenant, direction, pool) => DB.prepare(
    `INSERT INTO prod_r25_f01_domain_routes
     (id,tenant_id,idempotency_key,domain,direction,status,target_pool,dag_rules_json,audit_checksum,created_at,updated_at)
     VALUES(?,?,?,'owned.test',?,'active',?,'{}','fixture','now','now')`,
  ).bind(id, tenant, id, direction, pool).run();
  await insert('other','other-tenant','inbound','mailbox-only');
  await insert('outbound','owner','outbound','smtp');
  const env = { DB, R25_F01_DOMAIN_TENANTS: JSON.stringify({ 'owned.test': 'owner' }) };
  const check = (to = 'box@Owned.test') => resolveInboundMode(env, to);
  assert.equal(await check(), 'legacy');
  env.ENABLE_R25_F01_INBOUND = 'true';
  assert.equal(await check(), 'legacy');
  await insert('owned','owner','inbound','mailbox-only');
  assert.equal(await check(), 'mailbox-only');
  assert.equal(await check('box@unowned.test'), 'legacy');
  await insert('ambiguous','owner','inbound','mailbox');
  await assert.rejects(check(), /More than one/);
  await DB.prepare('DELETE FROM prod_r25_f01_domain_routes WHERE id = ?').bind('ambiguous').run();
  await DB.prepare('UPDATE prod_r25_f01_domain_routes SET target_pool = ? WHERE id = ?')
    .bind('endpoint.example.test','owned').run();
  await assert.rejects(check(), /unsupported policy/);
});
