import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  EdgeStreamConflictError,
  EdgeStreamNotFoundError,
  TransactionalStreamRepository,
} from './isolated_transactional_edge_streams_adapter.ts';
import {
  validateCreateEdgeStreamInput,
  validateUpdateEdgeStreamInput,
} from './isolated_transactional_edge_streams_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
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

describe('R25-F52 Isolated Transactional Edge Streams', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateEdgeStreamInput(null).ok, false);
    assert.equal(validateCreateEdgeStreamInput({ idempotencyKey: 'ab', streamName: 'otp' }).ok, false);
    assert.equal(validateCreateEdgeStreamInput({ idempotencyKey: 'idem-f52-1', streamName: 'a' }).ok, false);
    assert.equal(
      validateCreateEdgeStreamInput({
        idempotencyKey: 'idem-f52-1',
        streamName: 'auth-otp-stream',
        maxBounceRateBps: 5,
      }).ok,
      false,
    );
    assert.equal(
      validateCreateEdgeStreamInput({
        idempotencyKey: 'idem-f52-1',
        streamName: 'auth-otp-stream',
        targetP95LatencyMs: 50,
      }).ok,
      false,
    );

    const validCreate = validateCreateEdgeStreamInput({
      idempotencyKey: 'idem-f52-1',
      streamName: 'auth-otp-stream',
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.poolClass, 'otp_priority');
      assert.equal(validCreate.value.dedicatedIpPool, 'pool-tx-01');
      assert.equal(validCreate.value.dkimStrictAlign, true);
      assert.equal(validCreate.value.maxBounceRateBps, 200);
      assert.equal(validCreate.value.targetP95LatencyMs, 1500);
    }

    assert.equal(validateUpdateEdgeStreamInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateEdgeStreamInput({ expectedVersion: 1, poolClass: 'broadcast_isolated', status: 'warming' }).ok,
      true,
    );
  });

  it('creates streams, records healthy telemetry, replays idempotently, and isolates tenants', async () => {
    const repo = new TransactionalStreamRepository(createTestD1());
    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-txs-1',
      streamName: 'otp-login-edge',
      poolClass: 'otp_priority',
      dedicatedIpPool: 'pool-tx-02',
      maxBounceRateBps: 150,
      targetP95LatencyMs: 800,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'active');
    assert.equal(created.record.observedBounceRateBps, 0);
    assert.equal(created.record.auditChecksum.length, 64);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-txs-1',
      streamName: 'otp-login-edge',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    const healthy = await repo.recordTelemetry('tenant-a', created.record.id, 1200, 80);
    assert.equal(healthy.quarantined, false);
    assert.equal(healthy.record.status, 'active');
    assert.equal(healthy.record.observedBounceRateBps, 80);
    assert.equal(healthy.record.version, 2);

    const listed = await repo.list('tenant-a');
    assert.equal(listed.length, 1);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), EdgeStreamNotFoundError);
  });

  it('auto-quarantines on bounce threshold breach, enforces optimistic locking 409, and keeps immutable usage on delete', async () => {
    const repo = new TransactionalStreamRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-txs-2',
      streamName: 'receipts-tx',
      maxBounceRateBps: 100,
    });
    assert.equal(record.status, 'active');

    const breached = await repo.recordTelemetry('tenant-a', record.id, 500, 250);
    assert.equal(breached.quarantined, true);
    assert.equal(breached.record.status, 'quarantined');
    assert.equal(breached.record.observedBounceRateBps, 250);
    assert.equal(breached.record.version, 2);

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'paused' }),
      EdgeStreamConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: breached.record.version,
      status: 'paused',
    });
    assert.equal(updated.status, 'paused');
    assert.equal(updated.version, 3);

    await repo.delete('tenant-a', record.id);
    await assert.rejects(() => repo.getById('tenant-a', record.id), EdgeStreamNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalStreamsCreated, 1);
    assert.equal(usage.totalMessagesDispatched, 500);
    assert.equal(usage.totalPoolQuarantines, 1);
  });
});
