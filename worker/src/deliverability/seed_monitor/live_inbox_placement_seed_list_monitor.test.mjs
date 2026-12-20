import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  InboxPlacementSeedRepository,
  SeedMonitorConflictError,
  SeedMonitorNotFoundError,
} from './live_inbox_placement_seed_list_monitor_adapter.ts';
import {
  validateCreateSeedMonitorInput,
  validateUpdateSeedMonitorInput,
} from './live_inbox_placement_seed_list_monitor_schema.ts';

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

describe('R25-F68 Live Inbox-Placement Seed-List Monitor', () => {
  it('validates create and update payloads with defaults', () => {
    const parsed = validateCreateSeedMonitorInput({
      idempotencyKey: 'idem-seed-1',
      campaignName: 'spring-launch',
      senderDomain: 'Mail.Example.COM',
    });
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.value.senderDomain, 'mail.example.com');
      assert.equal(parsed.value.seedPoolId, 'pool-alpha');
      assert.equal(parsed.value.seedBurned, false);
    }

    assert.equal(
      validateCreateSeedMonitorInput({
        idempotencyKey: 'abc',
        campaignName: 'spring-launch',
        senderDomain: 'example.com',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateSeedMonitorInput({
        idempotencyKey: 'idem-seed-bad-domain',
        campaignName: 'spring-launch',
        senderDomain: 'not a domain',
      }).ok,
      false,
    );
    assert.equal(validateUpdateSeedMonitorInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateSeedMonitorInput({
        expectedVersion: 1,
        gmailPlacement: 'inbox',
        o365Placement: 'spam',
        yahooPlacement: 'promotions',
        rotateSeedPool: true,
        status: 'completed',
      }).ok,
      true,
    );
  });

  it('computes inbox placement rate, rotates burned pools, replays idempotently, isolates tenants, enforces optimistic locking, and preserves usage on delete', async () => {
    const repo = new InboxPlacementSeedRepository(createTestD1());

    const burnedCreate = validateCreateSeedMonitorInput({
      idempotencyKey: 'idem-seed-burned',
      campaignName: 'welcome-series',
      senderDomain: 'notify.example.com',
      seedPoolId: 'pool-alpha',
      seedBurned: true,
    });
    assert.equal(burnedCreate.ok, true);
    const created = await repo.create('tenant-a', burnedCreate.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.seedPoolId, 'pool-beta');
    assert.equal(created.record.seedRotated, true);
    assert.equal(created.record.status, 'rotated');
    assert.equal(created.record.inboxRatePct, 0);
    assert.equal(created.record.auditChecksum.length, 64);

    // Idempotency replay
    const replay = await repo.create('tenant-a', burnedCreate.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    // Tenant isolation
    await assert.rejects(() => repo.getById('tenant-b', created.record.id), SeedMonitorNotFoundError);

    // 1/3 inbox -> 33%
    const u1 = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      gmailPlacement: 'inbox',
      o365Placement: 'spam',
      yahooPlacement: 'promotions',
      status: 'completed',
    });
    assert.equal(u1.inboxRatePct, 33);
    assert.equal(u1.version, 2);

    // Optimistic locking 409
    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, gmailPlacement: 'spam' }),
      SeedMonitorConflictError,
    );

    // 2/3 inbox -> 67%
    const u2 = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 2,
      o365Placement: 'inbox',
    });
    assert.equal(u2.inboxRatePct, 67);

    // 3/3 inbox -> 100% and deterministic rotation pool-beta -> pool-gamma
    const u3 = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 3,
      yahooPlacement: 'inbox',
      rotateSeedPool: true,
    });
    assert.equal(u3.inboxRatePct, 100);
    assert.equal(u3.seedPoolId, 'pool-gamma');
    assert.equal(u3.seedRotated, true);
    assert.equal(u3.status, 'rotated');

    // Immutable usage on delete
    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalProbesRun, 1);
    assert.equal(usage.totalSeedRotations, 2);
  });
});
