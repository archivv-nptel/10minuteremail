import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  validateCreateDualEdgeRouteInput,
  validateUpdateDualEdgeRouteInput,
} from './dual_edge_cloudflare_workers_rust_smtp_schema.ts';
import {
  DualEdgeRouteConflictError,
  DualEdgeRouteNotFoundError,
  DualEdgeRouteRepository,
} from './dual_edge_cloudflare_workers_rust_smtp_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const baseSchemaSql = fs.readFileSync(
    new URL('../../../../db/schema.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(baseSchemaSql);
  const batch9Sql = fs.readFileSync(
    new URL('../../../../db/migrations/r25-f41_dual_edge_cloudflare_workers_rust_smtp.sql', import.meta.url),
    'utf8',
  );
  sqlite.exec(batch9Sql);

  return {
    prepare(query) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(query).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(query).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(query).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F41 schema validation applies defaults and rejects invalid inputs', () => {
  const okDefaults = validateCreateDualEdgeRouteInput({
    idempotencyKey: 'idem-f41-001',
    routeName: 'Primary Inbound Edge',
    primaryEdge: 'cf_worker',
    fallbackSmtpHost: 'SMTP.Fallback.Example.COM',
  });
  assert.equal(okDefaults.ok, true);
  if (okDefaults.ok) {
    assert.equal(okDefaults.value.fallbackSmtpHost, 'smtp.fallback.example.com');
    assert.equal(okDefaults.value.tlsMode, 'tls_1_3_strict');
    assert.equal(okDefaults.value.mtastsEnforced, true);
    assert.equal(okDefaults.value.maxLatencyMs, 40);
    assert.equal(okDefaults.value.targetRps, 10000);
  }

  // Invalid idempotencyKey length
  assert.equal(
    validateCreateDualEdgeRouteInput({
      idempotencyKey: 'abc',
      routeName: 'Edge',
      primaryEdge: 'cf_worker',
      fallbackSmtpHost: 'smtp.example.com',
    }).ok,
    false,
  );

  // Invalid primaryEdge
  assert.equal(
    validateCreateDualEdgeRouteInput({
      idempotencyKey: 'idem-f41-002',
      routeName: 'Edge',
      primaryEdge: 'envoy_proxy',
      fallbackSmtpHost: 'smtp.example.com',
    }).ok,
    false,
  );

  // Invalid fallbackSmtpHost
  assert.equal(
    validateCreateDualEdgeRouteInput({
      idempotencyKey: 'idem-f41-003',
      routeName: 'Edge',
      primaryEdge: 'rust_smtp',
      fallbackSmtpHost: 'https://bad-host/path',
    }).ok,
    false,
  );

  // Out-of-range maxLatencyMs and targetRps
  assert.equal(
    validateCreateDualEdgeRouteInput({
      idempotencyKey: 'idem-f41-004',
      routeName: 'Edge',
      primaryEdge: 'cf_worker',
      fallbackSmtpHost: 'smtp.example.com',
      maxLatencyMs: 9000,
    }).ok,
    false,
  );
  assert.equal(
    validateCreateDualEdgeRouteInput({
      idempotencyKey: 'idem-f41-005',
      routeName: 'Edge',
      primaryEdge: 'cf_worker',
      fallbackSmtpHost: 'smtp.example.com',
      targetRps: 0,
    }).ok,
    false,
  );

  // Invalid update inputs
  assert.equal(validateUpdateDualEdgeRouteInput({ expectedVersion: 0, status: 'paused' }).ok, false);
  assert.equal(validateUpdateDualEdgeRouteInput({ expectedVersion: 1 }).ok, false);

  const okUpdate = validateUpdateDualEdgeRouteInput({
    expectedVersion: 1,
    status: 'degraded',
    maxLatencyMs: 120,
    mtastsEnforced: false,
  });
  assert.equal(okUpdate.ok, true);
});

test('R25-F41 repository enforces idempotency, tenant isolation, optimistic locking, failover probe, and immutable usage ledger', async () => {
  const db = createTestDb();
  let tick = Date.parse('2026-12-19T10:00:00.000Z');
  const repo = new DualEdgeRouteRepository(db, () => {
    tick += 1000;
    return tick;
  });

  // Create
  const created = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f41-create-1',
    routeName: 'EU Dual Edge',
    primaryEdge: 'cf_worker',
    fallbackSmtpHost: 'mx-rust.example.com',
    tlsMode: 'tls_1_3_strict',
    mtastsEnforced: true,
    maxLatencyMs: 40,
    targetRps: 15000,
  });
  assert.equal(created.replayed, false);
  assert.equal(created.record.version, 1);
  assert.equal(created.record.status, 'active');
  assert.equal(created.record.auditChecksum.length, 64);

  // Idempotency replay
  const replay = await repo.create('tenant-a', {
    idempotencyKey: 'idem-f41-create-1',
    routeName: 'EU Dual Edge',
    primaryEdge: 'cf_worker',
    fallbackSmtpHost: 'mx-rust.example.com',
    tlsMode: 'tls_1_3_strict',
    mtastsEnforced: true,
    maxLatencyMs: 40,
    targetRps: 15000,
  });
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, created.record.id);

  // Tenant isolation
  assert.equal(await repo.getById('tenant-b', created.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);
  assert.equal((await repo.getById('tenant-a', created.record.id))?.id, created.record.id);

  // Update with optimistic locking
  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    status: 'degraded',
    maxLatencyMs: 50,
    tlsMode: 'tls_1_2_min',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'degraded');
  assert.equal(updated.maxLatencyMs, 50);
  assert.equal(updated.tlsMode, 'tls_1_2_min');
  assert.notEqual(updated.auditChecksum, created.record.auditChecksum);

  // Optimistic locking conflict (409)
  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'paused' }),
    DualEdgeRouteConflictError,
  );

  // Failover probe: healthy latency stays on primaryEdge
  const healthyProbe = await repo.probeFailover('tenant-a', created.record.id, 35);
  assert.equal(healthyProbe.failoverTriggered, false);
  assert.equal(healthyProbe.selectedEdge, 'cf_worker');
  assert.equal(healthyProbe.status, 'active');

  // Failover probe: latency > maxLatencyMs triggers Rust SMTP fallback & increments totalFailovers
  const failoverProbe = await repo.probeFailover('tenant-a', created.record.id, 95);
  assert.equal(failoverProbe.failoverTriggered, true);
  assert.equal(failoverProbe.selectedEdge, 'rust_smtp');
  assert.equal(failoverProbe.status, 'failover');

  // Usage before delete: create + replay + update + healthyProbe + failoverProbe = 5 requests, 1 failover
  const usageBeforeDelete = await repo.getUsage('tenant-a');
  assert.equal(usageBeforeDelete.totalRequests, 5);
  assert.equal(usageBeforeDelete.totalFailovers, 1);

  // Delete preserves immutable usage ledger
  await repo.delete('tenant-a', created.record.id);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  await assert.rejects(
    () => repo.delete('tenant-a', created.record.id),
    DualEdgeRouteNotFoundError,
  );

  const usageAfterDelete = await repo.getUsage('tenant-a');
  assert.equal(usageAfterDelete.totalRequests, 5);
  assert.equal(usageAfterDelete.totalFailovers, 1);
  assert.equal((await repo.getUsage('tenant-b')).totalRequests, 0);
  assert.equal((await repo.getUsage('tenant-b')).totalFailovers, 0);
});
