import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  IpWarmupConflictError,
  IpWarmupGuardRepository,
  IpWarmupNotFoundError,
} from './automated_ip_warmup_fbl_reputation_guard_adapter.ts';
import {
  validateCreateIpWarmupPlanInput,
  validateUpdateIpWarmupPlanInput,
} from './automated_ip_warmup_fbl_reputation_guard_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f59_ip_warmups (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      dedicated_ip TEXT NOT NULL,
      ramp_day INTEGER NOT NULL DEFAULT 1,
      daily_cap INTEGER NOT NULL DEFAULT 500,
      target_daily_volume INTEGER NOT NULL DEFAULT 100000,
      max_fbl_complaint_bps INTEGER NOT NULL DEFAULT 10,
      max_bounce_spike_bps INTEGER NOT NULL DEFAULT 300,
      observed_fbl_bps INTEGER NOT NULL DEFAULT 0,
      observed_bounce_bps INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'warming',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f59_usage (
      tenant_id TEXT PRIMARY KEY,
      total_ips_managed INTEGER NOT NULL DEFAULT 0,
      total_auto_throttles INTEGER NOT NULL DEFAULT 0,
      total_ramp_advances INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );
  `);
  return {
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          return sqlite.prepare(sql).get(...this._params) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...this._params), success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}

describe('R25-F59 Automated IP-Warmup & FBL Reputation Guard', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateIpWarmupPlanInput(null).ok, false);
    assert.equal(
      validateCreateIpWarmupPlanInput({
        idempotencyKey: 'abc',
        dedicatedIp: '203.0.113.10',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateIpWarmupPlanInput({
        idempotencyKey: 'idem-ip-1',
        dedicatedIp: '999.0.113.10',
      }).ok,
      false,
    );

    const validCreate = validateCreateIpWarmupPlanInput({
      idempotencyKey: 'idem-ip-1',
      dedicatedIp: '203.0.113.10',
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.targetDailyVolume, 100000);
      assert.equal(validCreate.value.initialDailyCap, 500);
      assert.equal(validCreate.value.maxFblComplaintBps, 10);
      assert.equal(validCreate.value.maxBounceSpikeBps, 300);
    }

    assert.equal(validateUpdateIpWarmupPlanInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateIpWarmupPlanInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
    assert.equal(validateUpdateIpWarmupPlanInput({ expectedVersion: 1, status: 'paused', dailyCap: 1500 }).ok, true);
  });

  it('doubles daily cap on clean metrics, auto-throttles on bounce/FBL spike, and enforces idempotency/isolation/409/immutable usage', async () => {
    const repo = new IpWarmupGuardRepository(createTestD1());

    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-warmup-1',
      dedicatedIp: '198.51.100.25',
      initialDailyCap: 500,
      targetDailyVolume: 1800,
      maxFblComplaintBps: 10,
      maxBounceSpikeBps: 300,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.rampDay, 1);
    assert.equal(created.record.dailyCap, 500);
    assert.equal(created.record.status, 'warming');
    assert.equal(created.record.auditChecksum.length, 64);

    // Idempotency replay
    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-warmup-1',
      dedicatedIp: '198.51.100.25',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    // Tenant isolation
    await assert.rejects(() => repo.getById('tenant-b', created.record.id), IpWarmupNotFoundError);

    // Clean daily ramp -> doubles 500 to 1000
    const day2 = await repo.evaluateDailyRamp('tenant-a', created.record.id, 100, 5);
    assert.equal(day2.rampDay, 2);
    assert.equal(day2.dailyCap, 1000);
    assert.equal(day2.status, 'warming');
    assert.equal(day2.version, 2);

    // Bounce spike -> auto-throttle, halves 1000 to 500
    const throttledBounce = await repo.evaluateDailyRamp('tenant-a', created.record.id, 350, 5);
    assert.equal(throttledBounce.rampDay, 2);
    assert.equal(throttledBounce.dailyCap, 500);
    assert.equal(throttledBounce.status, 'throttled');
    assert.equal(throttledBounce.version, 3);

    // FBL spike -> auto-throttle, halves 500 to 250
    const throttledFbl = await repo.evaluateDailyRamp('tenant-a', created.record.id, 50, 20);
    assert.equal(throttledFbl.dailyCap, 250);
    assert.equal(throttledFbl.status, 'throttled');

    // Clean ramp reaches floor test via second IP with low cap
    const lowCap = await repo.create('tenant-a', {
      idempotencyKey: 'idem-warmup-low',
      dedicatedIp: '198.51.100.26',
      initialDailyCap: 150,
      targetDailyVolume: 1000,
    });
    const floored = await repo.evaluateDailyRamp('tenant-a', lowCap.record.id, 400, 5);
    assert.equal(floored.dailyCap, 100);
    assert.equal(floored.status, 'throttled');

    // Optimistic locking update & 409 conflict
    const paused = await repo.update('tenant-a', created.record.id, {
      expectedVersion: throttledFbl.version,
      status: 'paused',
      dailyCap: 1000,
    });
    assert.equal(paused.status, 'paused');
    assert.equal(paused.dailyCap, 1000);

    await assert.rejects(
      () =>
        repo.update('tenant-a', created.record.id, {
          expectedVersion: throttledFbl.version,
          status: 'warming',
        }),
      IpWarmupConflictError,
    );

    // Clean ramp caps at targetDailyVolume (1800) and transitions to completed
    const completed = await repo.evaluateDailyRamp('tenant-a', created.record.id, 50, 2);
    assert.equal(completed.dailyCap, 1800);
    assert.equal(completed.status, 'completed');

    // Delete leaves usage ledger immutable
    await repo.delete('tenant-a', created.record.id);
    await assert.rejects(() => repo.getById('tenant-a', created.record.id), IpWarmupNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalIpsManaged, 2);
    assert.equal(usage.totalRampAdvances, 2);
    assert.equal(usage.totalAutoThrottles, 3);
  });
});
