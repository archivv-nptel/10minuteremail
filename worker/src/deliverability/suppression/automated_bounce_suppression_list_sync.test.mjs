import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  BounceSuppressionRepository,
  SuppressionConflictError,
  SuppressionNotFoundError,
} from './automated_bounce_suppression_list_sync_adapter.ts';
import {
  validateCreateSuppressionEntryInput,
  validateUpdateSuppressionEntryInput,
} from './automated_bounce_suppression_list_sync_schema.ts';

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

describe('R25-F63 Automated Bounce & Suppression List Sync', () => {
  it('validates create and update payloads with defaults and bounds', () => {
    const valid = validateCreateSuppressionEntryInput({
      idempotencyKey: 'idem-sup-1',
      recipientEmail: 'BounceUser@Example.COM',
      bounceClass: 'hard',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.recipientEmail, 'bounceuser@example.com');
      assert.equal(valid.value.dsnCode, '5.1.1');
      assert.equal(valid.value.reason, 'Mailbox rejected');
    }

    assert.equal(validateCreateSuppressionEntryInput({ idempotencyKey: 'ab', recipientEmail: 'a@b.co', bounceClass: 'hard' }).ok, false);
    assert.equal(validateCreateSuppressionEntryInput({ idempotencyKey: 'idem-1', recipientEmail: 'not-an-email', bounceClass: 'hard' }).ok, false);
    assert.equal(validateCreateSuppressionEntryInput({ idempotencyKey: 'idem-1', recipientEmail: 'a@b.co', bounceClass: 'unknown' }).ok, false);

    assert.equal(validateUpdateSuppressionEntryInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateSuppressionEntryInput({ expectedVersion: 1, softStrikeCount: -1 }).ok, false);
    assert.equal(validateUpdateSuppressionEntryInput({ expectedVersion: 1, status: 'released' }).ok, true);
  });

  it('suppresses hard bounces immediately, promotes soft bounces on 3rd strike, supports release, idempotency, isolation, optimistic locking, and immutable usage', async () => {
    const repo = new BounceSuppressionRepository(createTestD1());

    // 1. Immediate hard-bounce suppression
    const hardInput = validateCreateSuppressionEntryInput({
      idempotencyKey: 'idem-hard-1',
      recipientEmail: 'dead@example.com',
      bounceClass: 'hard',
      dsnCode: '5.1.1',
      reason: 'User unknown',
    });
    assert.equal(hardInput.ok, true);
    const hardCreated = await repo.create('tenant-a', hardInput.value);
    assert.equal(hardCreated.replayed, false);
    assert.equal(hardCreated.record.status, 'suppressed');
    assert.equal(hardCreated.record.softStrikeCount, 3);
    assert.equal(hardCreated.record.recipientSha256.length, 64);
    assert.equal(hardCreated.record.auditChecksum.length, 64);

    // 2. Idempotency replay
    const hardReplay = await repo.create('tenant-a', hardInput.value);
    assert.equal(hardReplay.replayed, true);
    assert.equal(hardReplay.record.id, hardCreated.record.id);

    // 3. Tenant isolation
    await assert.rejects(() => repo.getById('tenant-b', hardCreated.record.id), SuppressionNotFoundError);

    // 4. Soft bounce starts at watching (strike 1), promotes to suppressed on strike 3
    const softInput = validateCreateSuppressionEntryInput({
      idempotencyKey: 'idem-soft-1',
      recipientEmail: 'full@example.com',
      bounceClass: 'soft',
      dsnCode: '4.2.2',
      reason: 'Mailbox full',
    });
    assert.equal(softInput.ok, true);
    const softCreated = await repo.create('tenant-a', softInput.value);
    assert.equal(softCreated.record.status, 'watching');
    assert.equal(softCreated.record.softStrikeCount, 1);

    const strike2 = await repo.recordSoftStrike('tenant-a', softCreated.record.id);
    assert.equal(strike2.status, 'watching');
    assert.equal(strike2.softStrikeCount, 2);

    const strike3 = await repo.recordSoftStrike('tenant-a', softCreated.record.id);
    assert.equal(strike3.status, 'suppressed');
    assert.equal(strike3.softStrikeCount, 3);

    // 5. Manual release
    const released = await repo.update('tenant-a', strike3.id, {
      expectedVersion: strike3.version,
      status: 'released',
    });
    assert.equal(released.status, 'released');
    assert.equal(released.version, strike3.version + 1);

    // 6. Optimistic locking conflict (stale version)
    await assert.rejects(
      () => repo.update('tenant-a', strike3.id, { expectedVersion: strike3.version, status: 'suppressed' }),
      SuppressionConflictError,
    );

    // 7. Immutable usage on delete
    await repo.delete('tenant-a', hardCreated.record.id);
    await assert.rejects(() => repo.getById('tenant-a', hardCreated.record.id), SuppressionNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalBouncesIngested, 4);
    assert.equal(usage.totalSuppressed, 2);
    assert.equal(usage.totalReleased, 1);
  });
});
