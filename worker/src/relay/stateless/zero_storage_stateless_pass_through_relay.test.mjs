import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  StatelessRelayConflictError,
  StatelessRelayNotFoundError,
  StatelessRelayRepository,
} from './zero_storage_stateless_pass_through_relay_adapter.ts';
import {
  validateCreateStatelessRelayInput,
  validateUpdateStatelessRelayInput,
} from './zero_storage_stateless_pass_through_relay_schema.ts';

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

describe('R25-F61 Zero-Storage Stateless Pass-Through Relay', () => {
  it('validates create and update inputs with defaults for upstreamPort and tlsRequired', () => {
    const valid = validateCreateStatelessRelayInput({
      idempotencyKey: 'idem-rly-1',
      relayName: 'Primary EU Relay',
      upstreamMxHost: 'mx1.example.com',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.upstreamPort, 587);
      assert.equal(valid.value.tlsRequired, true);
      assert.equal(valid.value.upstreamMxHost, 'mx1.example.com');
    }

    assert.equal(
      validateCreateStatelessRelayInput({
        idempotencyKey: 'a',
        relayName: 'Relay',
        upstreamMxHost: 'mx1.example.com',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateStatelessRelayInput({
        idempotencyKey: 'idem-rly-2',
        relayName: 'Relay',
        upstreamMxHost: 'invalid host',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateStatelessRelayInput({
        idempotencyKey: 'idem-rly-3',
        relayName: 'Relay',
        upstreamMxHost: 'mx1.example.com',
        upstreamPort: 10,
      }).ok,
      false,
    );

    assert.equal(validateUpdateStatelessRelayInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateStatelessRelayInput({
        expectedVersion: 1,
        upstreamMxHost: 'mx2.example.com',
        upstreamPort: 465,
        status: 'degraded_451',
      }).ok,
      true,
    );
  });

  it('enforces 0-byte persistence, 250/451 forward behavior, idempotency, tenant isolation, optimistic locking, and immutable usage', async () => {
    const repo = new StatelessRelayRepository(createTestD1());
    const input = validateCreateStatelessRelayInput({
      idempotencyKey: 'idem-zero-1',
      relayName: 'Zero-Storage Edge',
      upstreamMxHost: 'mx.upstream.example.com',
    });
    assert.equal(input.ok, true);

    const created = await repo.create('tenant-a', input.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.persistedBodyBytes, 0);
    assert.equal(created.record.status, 'active');

    const replay = await repo.create('tenant-a', input.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    const okForward = await repo.simulateForward('tenant-a', created.record.id, true);
    assert.equal(okForward.smtpCode, 250);
    assert.equal(okForward.persistedBodyBytes, 0);
    assert.equal(okForward.message, 'Forwarded in RAM with 0 bytes persisted.');

    const failForward = await repo.simulateForward('tenant-a', created.record.id, false);
    assert.equal(failForward.smtpCode, 451);
    assert.equal(failForward.persistedBodyBytes, 0);
    assert.equal(
      failForward.message,
      'Upstream unavailable; transient SMTP 451 returned without disk buffering.',
    );

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), StatelessRelayNotFoundError);

    const degraded = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      status: 'degraded_451',
    });
    assert.equal(degraded.status, 'degraded_451');
    assert.equal(degraded.version, 2);
    assert.equal(degraded.persistedBodyBytes, 0);

    const degradedForward = await repo.simulateForward('tenant-a', created.record.id, true);
    assert.equal(degradedForward.smtpCode, 451);
    assert.equal(degradedForward.persistedBodyBytes, 0);

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'paused' }),
      StatelessRelayConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalRelaysConfigured, 1);
    assert.equal(usage.totalMessagesForwarded, 1);
    assert.equal(usage.totalTransient451, 2);
  });
});
