/**
 * Layer 4 Backend Positive & Negative Test Suite (node:test + node:assert/strict)
 * Feature R25-F01: Multi-Domain Inbound/Outbound Router
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import {
  R25_F01_FEATURE_ID,
  R25_F01_ROUTE_BASE,
  validateDagAcyclic,
} from './multi_domain_router_schema.ts';
import {
  MultiDomainRouterRepository,
  buildRouteCheckpointPayload,
  computeSha256AuditDigest,
  verifyRouteCheckpoint,
} from './multi_domain_router_adapter.ts';
import { createMultiDomainRouterApp } from './multi_domain_router_service.ts';

const TEST_AUTH_SECRET = 'r25-f01-test-auth-signing-secret-2026-prod';
const TEST_CHECKPOINT_SECRET = 'r25-f01-test-checkpoint-signing-secret-2026';

const VALID_DAG = {
  nodes: [
    { id: 'in-1', type: 'ingress', label: 'SMTP Ingress' },
    { id: 'flt-1', type: 'filter', label: 'DMARC Filter' },
    { id: 'pool-1', type: 'pool_dispatch', label: 'Primary Pool' },
  ],
  edges: [
    { from: 'in-1', to: 'flt-1', priority: 1 },
    { from: 'flt-1', to: 'pool-1', condition: 'dmarc=pass', priority: 2 },
  ],
};

const CYCLIC_DAG = {
  nodes: [
    { id: 'n1', type: 'ingress' },
    { id: 'n2', type: 'filter' },
    { id: 'n3', type: 'rewrite' },
  ],
  edges: [
    { from: 'n1', to: 'n2' },
    { from: 'n2', to: 'n3' },
    { from: 'n3', to: 'n1' },
  ],
};

function withSqliteBatch(db) {
  return Object.assign(db, {
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  });
}

function makeAuthConfig() {
  return { signingSecret: TEST_AUTH_SECRET };
}

async function bearerHeader(actorId, tenantId, roles) {
  const token = await signProdAuthToken(
    { actorId, tenantId, roles },
    TEST_AUTH_SECRET,
  );
  return `Bearer ${token}`;
}

/**
 * Lightweight D1 mock supporting per-tenant fault injection to prove
 * degraded-mode isolation across tenants.
 */
function createFaultInjectableD1(failingTenants = new Set()) {
  const routes = new Map();
  const usage = new Map();

  function assertHealthy(tenantId) {
    if (failingTenants.has(tenantId)) {
      throw new Error(`Simulated D1 outage for tenant ${tenantId}`);
    }
  }

  return {
    async batch(statements) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
    prepare(sql) {
      let bound = [];
      return {
        bind(...args) {
          bound = args;
          return this;
        },
        async first() {
          if (sql.includes('FROM prod_r25_f01_route_usage')) {
            const tenantId = bound[0];
            assertHealthy(tenantId);
            return usage.get(tenantId) ?? null;
          }
          if (sql.includes('FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND idempotency_key = ?')) {
            const [tenantId, idem] = bound;
            assertHealthy(tenantId);
            for (const row of routes.values()) {
              if (row.tenant_id === tenantId && row.idempotency_key === idem) {
                return row;
              }
            }
            return null;
          }
          if (sql.includes('FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND id = ?')) {
            const [tenantId, id] = bound;
            assertHealthy(tenantId);
            const row = routes.get(`${tenantId}::${id}`);
            return row ?? null;
          }
          return null;
        },
        async all() {
          if (sql.includes('FROM prod_r25_f01_domain_routes WHERE tenant_id = ?')) {
            const tenantId = bound[0];
            assertHealthy(tenantId);
            const results = [];
            for (const row of routes.values()) {
              if (row.tenant_id === tenantId) {
                results.push(row);
              }
            }
            return { results };
          }
          return { results: [] };
        },
        async run() {
          if (sql.startsWith('INSERT INTO prod_r25_f01_domain_routes')) {
            const [
              id,
              tenantId,
              idempotencyKey,
              domain,
              direction,
              targetPool,
              dagRulesJson,
              status,
              auditChecksum,
              createdAt,
              updatedAt,
            ] = bound;
            assertHealthy(tenantId);
            routes.set(`${tenantId}::${id}`, {
              id,
              tenant_id: tenantId,
              idempotency_key: idempotencyKey,
              domain,
              direction,
              target_pool: targetPool,
              dag_rules_json: dagRulesJson,
              status,
              version: 1,
              audit_checksum: auditChecksum,
              created_at: createdAt,
              updated_at: updatedAt,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.startsWith('INSERT INTO prod_r25_f01_route_usage')) {
            const [tenantId, updatedAt] = bound;
            assertHealthy(tenantId);
            const current = usage.get(tenantId);
            usage.set(tenantId, {
              tenant_id: tenantId,
              total_dispatches: (current?.total_dispatches ?? 0) + 1,
              updated_at: updatedAt,
            });
            return { success: true, meta: { changes: 1 } };
          }
          return { success: true, meta: { changes: 1 } };
        },
      };
    },
  };
}

describe('R25-F01 Multi-Domain Inbound/Outbound Router — Positive Flows', () => {
  it('replays the durable winner when two writers share a route idempotency key', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
    const makeRepo = () => new MultiDomainRouterRepository({ db, checkpointSigningKey: TEST_CHECKPOINT_SECRET });
    const tenant = 'tenant-race';
    const input = { domain: 'example.test', direction: 'inbound', targetPool: 'pool-a',
      idempotencyKey: 'race-key', status: 'active', dagRules: VALID_DAG };
    const batch = db.batch.bind(db);
    let winner;
    db.batch = async (statements) => {
      db.batch = batch;
      winner = await makeRepo().createRoute(tenant, input);
      return batch(statements);
    };
    const replay = await makeRepo().createRoute(tenant, input);
    assert.equal(winner.idempotentReplay, false);
    assert.equal(replay.idempotentReplay, true);
    assert.equal(replay.storageMode, 'd1');
    assert.equal(replay.route.id, winner.route.id);
    assert.equal(replay.usage.totalDispatches, 1);
    assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f01_route_rules').first('count'), 2);
    const other = await makeRepo().createRoute('tenant-other', input);
    assert.equal(other.idempotentReplay, false);
    assert.notEqual(other.route.id, winner.route.id);
  });

  it('rolls back durable route creation when a child rule write fails', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
    db.exec(`CREATE TRIGGER reject_bad_rule BEFORE INSERT ON prod_r25_f01_route_rules
      WHEN NEW.tenant_id = 'tenant-bad' BEGIN SELECT RAISE(ABORT, 'rule rejected'); END;`);
    const repo = new MultiDomainRouterRepository({ db, checkpointSigningKey: TEST_CHECKPOINT_SECRET });
    const app = createMultiDomainRouterApp({ repository: repo, authConfig: makeAuthConfig() });
    const create = async (tenant) => app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: { authorization: await bearerHeader('editor', tenant, ['editor']), 'content-type': 'application/json', 'idempotency-key': 'atomic-route' },
      body: JSON.stringify({ domain: 'example.test', direction: 'inbound', targetPool: 'pool-a', dagRules: VALID_DAG }),
    });
    const bad = await create('tenant-bad');
    assert.equal(bad.status, 201);
    assert.equal((await bad.json()).storageMode, 'local_fallback');
    for (const table of ['prod_r25_f01_domain_routes', 'prod_r25_f01_route_rules', 'prod_r25_f01_route_usage']) {
      assert.equal(await db.prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE tenant_id = ?`).bind('tenant-bad').first('count'), 0);
    }
    const good = await create('tenant-good');
    assert.equal(good.status, 201);
    assert.equal((await good.json()).storageMode, 'd1');
    assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f01_route_rules WHERE tenant_id = ?').bind('tenant-good').first('count'), 2);
  });

  it('rolls back failed rule replacement and failed parent deletion', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f01-multi-domain-router.sql', import.meta.url), 'utf8'));
    const makeRepo = () => new MultiDomainRouterRepository({ db, checkpointSigningKey: TEST_CHECKPOINT_SECRET });
    const tenant = 'tenant-atomic';
    const repo = makeRepo();
    const created = await repo.createRoute(tenant, {
      domain: 'example.test', direction: 'inbound', targetPool: 'pool-a',
      idempotencyKey: 'test-atomic', status: 'active', dagRules: VALID_DAG,
    });
    const id = created.route.id;
    const version = () => db.prepare('SELECT version FROM prod_r25_f01_domain_routes WHERE id = ?').bind(id).first('version');
    const ruleCount = () => db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f01_route_rules WHERE route_id = ?').bind(id).first('count');
    const original = await ruleCount();
    assert.ok(original > 0);
    db.exec("CREATE TRIGGER reject_rule BEFORE INSERT ON prod_r25_f01_route_rules BEGIN SELECT RAISE(ABORT, 'rule rejected'); END;");
    await makeRepo().updateRoute(tenant, id, { expectedVersion: 1, dagRules: VALID_DAG }).catch(() => {});
    assert.equal(await version(), 1);
    assert.equal(await ruleCount(), original);
    db.exec('DROP TRIGGER reject_rule');
    await makeRepo().updateRoute(tenant, id, { expectedVersion: 1, dagRules: VALID_DAG });
    assert.equal(await version(), 2);
    assert.equal(await ruleCount(), original);
    // Simulate another writer winning after the SELECT but before the batch.
    const batch = db.batch.bind(db);
    db.batch = async (statements) => {
      await db.prepare('UPDATE prod_r25_f01_domain_routes SET version = 3 WHERE id = ?').bind(id).run();
      await db.prepare("UPDATE prod_r25_f01_route_rules SET condition_expr = 'winner' WHERE route_id = ?").bind(id).run();
      return batch(statements);
    };
    await assert.rejects(makeRepo().updateRoute(tenant, id, { expectedVersion: 2, dagRules: VALID_DAG }), /Optimistic lock conflict/);
    db.batch = batch;
    assert.equal(await ruleCount(), original);
    assert.equal(await db.prepare('SELECT condition_expr FROM prod_r25_f01_route_rules WHERE route_id = ?').bind(id).first('condition_expr'), 'winner');
    db.exec("CREATE TRIGGER reject_delete BEFORE DELETE ON prod_r25_f01_domain_routes BEGIN SELECT RAISE(ABORT, 'delete rejected'); END;");
    await makeRepo().deleteRoute(tenant, id).catch(() => {});
    assert.equal(await version(), 3);
    assert.equal(await ruleCount(), original);
    db.exec('DROP TRIGGER reject_delete');
    const deleted = await makeRepo().deleteRoute(tenant, id);
    assert.equal(deleted.usage.totalDispatches, 1);
    assert.equal(await version(), null);
    assert.equal(await ruleCount(), 0);
  });

  it('validates acyclic DAG with Kahn topological sort', () => {
    const res = validateDagAcyclic(VALID_DAG.nodes, VALID_DAG.edges);
    assert.equal(res.ok, true);
    assert.deepEqual(res.value.topologicalOrder, ['in-1', 'flt-1', 'pool-1']);
  });

  it('creates a route with valid DAG, verifies HMAC-SHA256 checkpoint + SHA-256 digest, and replays idempotently', async () => {
    const repo = new MultiDomainRouterRepository({
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });
    const app = createMultiDomainRouterApp({
      repository: repo,
      authConfig: makeAuthConfig(),
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });

    const editorAuth = await bearerHeader('u-ed-1', 'tenant-alpha', ['editor']);
    const body = {
      domain: 'Mail.Alpha.Example.com',
      direction: 'bidirectional',
      targetPool: 'eu-west-pool-01',
      dagRules: VALID_DAG,
    };

    const res1 = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-alpha-route-001',
      },
      body: JSON.stringify(body),
    });

    assert.equal(res1.status, 201);
    const data1 = await res1.json();
    assert.equal(data1.ok, true);
    assert.equal(data1.featureId, R25_F01_FEATURE_ID);
    assert.equal(data1.idempotentReplay, false);
    assert.equal(data1.route.domain, 'mail.alpha.example.com');
    assert.equal(data1.route.version, 1);
    assert.equal(data1.usageCount, 1);
    assert.equal(typeof data1.serverLatencyMs, 'number');
    assert.ok(data1.serverLatencyMs >= 0);

    // Verify SHA-256 canonical audit digest and HMAC-SHA256 checkpoint signature
    const payload = buildRouteCheckpointPayload(data1.route);
    const expectedDigest = await computeSha256AuditDigest(payload);
    assert.equal(data1.route.auditChecksum, expectedDigest);
    assert.match(data1.route.auditChecksum, /^[a-f0-9]{64}$/);
    assert.match(data1.route.checkpointSignature, /^[a-f0-9]{64}$/);

    const verified = await verifyRouteCheckpoint(
      payload,
      data1.route.checkpointSignature,
      TEST_CHECKPOINT_SECRET,
    );
    assert.equal(verified, true);

    const tamperedVerified = await verifyRouteCheckpoint(
      { ...payload, targetPool: 'hijacked-pool' },
      data1.route.checkpointSignature,
      TEST_CHECKPOINT_SECRET,
    );
    assert.equal(tamperedVerified, false);

    // Idempotent replay with same Idempotency-Key returns same route and does NOT increment usageCount
    const res2 = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-alpha-route-001',
      },
      body: JSON.stringify(body),
    });

    assert.equal(res2.status, 200);
    const data2 = await res2.json();
    assert.equal(data2.idempotentReplay, true);
    assert.equal(data2.route.id, data1.route.id);
    assert.equal(data2.usageCount, 1);
  });

  it('updates route with matching expectedVersion, lists routes, checks health, and performs admin cascading delete', async () => {
    const repo = new MultiDomainRouterRepository({
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });
    const app = createMultiDomainRouterApp({
      repository: repo,
      authConfig: makeAuthConfig(),
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });

    const viewerAuth = await bearerHeader('u-vw-1', 'tenant-beta', ['viewer']);
    const editorAuth = await bearerHeader('u-ed-1', 'tenant-beta', ['editor']);
    const adminAuth = await bearerHeader('u-ad-1', 'tenant-beta', ['admin']);

    const createRes = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-beta-001',
      },
      body: JSON.stringify({
        domain: 'inbound.beta.io',
        direction: 'inbound',
        targetPool: 'us-east-pool-1',
        dagRules: VALID_DAG,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    const routeId = created.route.id;
    assert.equal(repo.getChildRuleCountForRoute('tenant-beta', routeId), 2);

    // Update with matching expectedVersion = 1
    const updateRes = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'PUT',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: 1,
        targetPool: 'us-east-pool-2',
        status: 'draining',
      }),
    });
    assert.equal(updateRes.status, 200);
    const updated = await updateRes.json();
    assert.equal(updated.route.version, 2);
    assert.equal(updated.route.targetPool, 'us-east-pool-2');
    assert.equal(updated.route.status, 'draining');

    // Health check & list as viewer
    const healthRes = await app.request(`${R25_F01_ROUTE_BASE}/health`, {
      headers: { authorization: viewerAuth },
    });
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, 'degraded');
    assert.equal(health.storageMode, 'local_fallback');
    assert.equal(health.tenantId, 'tenant-beta');
    assert.ok(health.serverLatencyMs >= 0);

    const listRes = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      headers: { authorization: viewerAuth },
    });
    assert.equal(listRes.status, 200);
    const listed = await listRes.json();
    assert.equal(listed.routes.length, 1);
    assert.equal(listed.usageCount, 1);

    // Admin cascading delete
    const deleteRes = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'DELETE',
      headers: { authorization: adminAuth },
    });
    assert.equal(deleteRes.status, 200);
    const deleted = await deleteRes.json();
    assert.equal(deleted.deleted, true);
    assert.equal(deleted.routeId, routeId);
    assert.equal(repo.getChildRuleCountForRoute('tenant-beta', routeId), 0);
    // Immutable usage accounting: DELETE NEVER decrements usageCount
    assert.equal(deleted.usageCount, 1);
  });
});

describe('R25-F01 Multi-Domain Inbound/Outbound Router — Negative & Security Flows', () => {
  it('returns 401 on spoofed x-tenant-id and x-actor-roles headers without cryptographic credentials', async () => {
    const app = createMultiDomainRouterApp({ authConfig: makeAuthConfig() });
    const res = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'GET',
      headers: {
        'x-tenant-id': 'tenant-victim',
        'x-actor-roles': 'owner,admin',
      },
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error.code, 'UNAUTHENTICATED');
  });

  it('returns 403 on x-tenant-id header mismatch, cross-tenant query/body access, viewer write, and empty roles', async () => {
    const app = createMultiDomainRouterApp({ authConfig: makeAuthConfig() });
    const viewerAuth = await bearerHeader('u-v1', 'tenant-a', ['viewer']);
    const editorAuth = await bearerHeader('u-e1', 'tenant-a', ['editor']);
    const emptyRoleAuth = await bearerHeader('u-empty', 'tenant-a', []);

    // x-tenant-id header mismatch
    const headerMismatch = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      headers: {
        authorization: viewerAuth,
        'x-tenant-id': 'tenant-b',
      },
    });
    assert.equal(headerMismatch.status, 403);
    assert.equal((await headerMismatch.json()).error.code, 'TENANT_HEADER_MISMATCH');

    // Cross-tenant query access
    const queryMismatch = await app.request(
      `${R25_F01_ROUTE_BASE}/routes?tenantId=tenant-b`,
      { headers: { authorization: viewerAuth } },
    );
    assert.equal(queryMismatch.status, 403);
    assert.equal((await queryMismatch.json()).error.code, 'TENANT_MISMATCH');

    // Viewer attempting POST write
    const viewerPost = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: viewerAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-denied-1',
      },
      body: JSON.stringify({
        domain: 'denied.example.com',
        direction: 'inbound',
        targetPool: 'pool-a',
        dagRules: VALID_DAG,
      }),
    });
    assert.equal(viewerPost.status, 403);
    assert.equal((await viewerPost.json()).error.code, 'FORBIDDEN_ROLE');

    // Editor attempting admin DELETE
    const editorDelete = await app.request(`${R25_F01_ROUTE_BASE}/routes/rt-any`, {
      method: 'DELETE',
      headers: { authorization: editorAuth },
    });
    assert.equal(editorDelete.status, 403);
    assert.equal((await editorDelete.json()).error.code, 'FORBIDDEN_ROLE');

    // Empty roles [] rejected fail-closed
    const emptyRoleRes = await app.request(`${R25_F01_ROUTE_BASE}/health`, {
      headers: { authorization: emptyRoleAuth },
    });
    assert.equal(emptyRoleRes.status, 403);
    assert.equal((await emptyRoleRes.json()).error.code, 'FORBIDDEN_ROLE');
  });

  it('rejects cyclic routing DAG graphs with 400 CYCLIC_ROUTING_DAG', async () => {
    const app = createMultiDomainRouterApp({ authConfig: makeAuthConfig() });
    const editorAuth = await bearerHeader('u-e1', 'tenant-cycle', ['editor']);

    const res = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-cycle-001',
      },
      body: JSON.stringify({
        domain: 'cycle.example.com',
        direction: 'outbound',
        targetPool: 'pool-cycle',
        dagRules: CYCLIC_DAG,
      }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, 'CYCLIC_ROUTING_DAG');
  });

  it('returns 409 VERSION_CONFLICT on stale expectedVersion during PUT', async () => {
    const app = createMultiDomainRouterApp({ authConfig: makeAuthConfig() });
    const editorAuth = await bearerHeader('u-e1', 'tenant-lock', ['editor']);

    const createRes = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-lock-001',
      },
      body: JSON.stringify({
        domain: 'lock.example.com',
        direction: 'inbound',
        targetPool: 'pool-v1',
        dagRules: VALID_DAG,
      }),
    });
    const created = await createRes.json();
    const routeId = created.route.id;

    // First valid update advances version 1 -> 2
    const okUpdate = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'PUT',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, targetPool: 'pool-v2' }),
    });
    assert.equal(okUpdate.status, 200);

    // Stale update with expectedVersion: 1 must fail with 409
    const staleUpdate = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'PUT',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, targetPool: 'pool-stale' }),
    });
    assert.equal(staleUpdate.status, 409);
    const staleBody = await staleUpdate.json();
    assert.equal(staleBody.error.code, 'VERSION_CONFLICT');
  });

  it('isolates degraded mode per tenant so tenant A outage does NOT degrade tenant B', async () => {
    const failingTenants = new Set(['tenant-degraded']);
    const mockDb = createFaultInjectableD1(failingTenants);
    const repo = new MultiDomainRouterRepository({
      db: mockDb,
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });
    const app = createMultiDomainRouterApp({
      repository: repo,
      authConfig: makeAuthConfig(),
    });

    const tenantAAuth = await bearerHeader('u-a', 'tenant-degraded', ['editor']);
    const tenantBAuth = await bearerHeader('u-b', 'tenant-healthy', ['editor']);

    // Tenant A hits simulated D1 outage and falls back to local_fallback
    const resA = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: tenantAAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-deg-a',
      },
      body: JSON.stringify({
        domain: 'a.degraded.test',
        direction: 'inbound',
        targetPool: 'pool-a',
        dagRules: VALID_DAG,
      }),
    });
    assert.equal(resA.status, 201);
    const dataA = await resA.json();
    assert.equal(dataA.storageMode, 'local_fallback');

    const healthA = await app.request(`${R25_F01_ROUTE_BASE}/health`, {
      headers: { authorization: tenantAAuth },
    });
    const healthAData = await healthA.json();
    assert.equal(healthAData.status, 'degraded');
    assert.equal(healthAData.storageMode, 'local_fallback');

    // Tenant B remains completely healthy on D1
    const resB = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: tenantBAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-hlth-b',
      },
      body: JSON.stringify({
        domain: 'b.healthy.test',
        direction: 'outbound',
        targetPool: 'pool-b',
        dagRules: VALID_DAG,
      }),
    });
    assert.equal(resB.status, 201);
    const dataB = await resB.json();
    assert.equal(dataB.storageMode, 'd1');

    const healthB = await app.request(`${R25_F01_ROUTE_BASE}/health`, {
      headers: { authorization: tenantBAuth },
    });
    const healthBData = await healthB.json();
    assert.equal(healthBData.status, 'healthy');
    assert.equal(healthBData.storageMode, 'd1');
  });

  it('prevents route resurrection after delete and preserves immutable usageCount', async () => {
    const repo = new MultiDomainRouterRepository({
      checkpointSigningKey: TEST_CHECKPOINT_SECRET,
    });
    const app = createMultiDomainRouterApp({
      repository: repo,
      authConfig: makeAuthConfig(),
    });

    const editorAuth = await bearerHeader('u-ed', 'tenant-imm', ['editor']);
    const adminAuth = await bearerHeader('u-ad', 'tenant-imm', ['admin']);

    const createRes = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      method: 'POST',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
        'idempotency-key': 'idem-imm-001',
      },
      body: JSON.stringify({
        domain: 'immutable.example.org',
        direction: 'bidirectional',
        targetPool: 'pool-imm',
        dagRules: VALID_DAG,
      }),
    });
    const created = await createRes.json();
    const routeId = created.route.id;
    assert.equal(created.usageCount, 1);

    const delRes = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'DELETE',
      headers: { authorization: adminAuth },
    });
    assert.equal(delRes.status, 200);
    assert.equal((await delRes.json()).usageCount, 1);

    // Subsequent PUT and DELETE must return 404 (no resurrection)
    const putAfterDel = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'PUT',
      headers: {
        authorization: editorAuth,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, targetPool: 'pool-zombie' }),
    });
    assert.equal(putAfterDel.status, 404);

    const delAgain = await app.request(`${R25_F01_ROUTE_BASE}/routes/${routeId}`, {
      method: 'DELETE',
      headers: { authorization: adminAuth },
    });
    assert.equal(delAgain.status, 404);

    // GET /routes shows 0 active routes while immutable usageCount remains 1
    const listAfterDel = await app.request(`${R25_F01_ROUTE_BASE}/routes`, {
      headers: { authorization: editorAuth },
    });
    const listData = await listAfterDel.json();
    assert.equal(listData.routes.length, 0);
    assert.equal(listData.usageCount, 1);
  });
});
