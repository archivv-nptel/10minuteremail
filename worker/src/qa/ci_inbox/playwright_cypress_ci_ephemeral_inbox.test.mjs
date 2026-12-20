import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  CiInboxConflictError,
  CiInboxNotFoundError,
  CiInboxRepository,
} from './playwright_cypress_ci_ephemeral_inbox_adapter.ts';
import {
  validateCreateCiInboxInput,
  validateUpdateCiInboxInput,
} from './playwright_cypress_ci_ephemeral_inbox_schema.ts';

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

describe('R25-F45 Playwright/Cypress CI Ephemeral Inbox SDK', () => {
  it('validates create and update payloads strictly', () => {
    assert.equal(validateCreateCiInboxInput(null).ok, false);
    assert.equal(validateCreateCiInboxInput({ idempotencyKey: 'ab', runId: 'run-1' }).ok, false);
    assert.equal(
      validateCreateCiInboxInput({ idempotencyKey: 'idem-f45-1', runId: 'run-1', framework: 'bad' }).ok,
      false,
    );
    assert.equal(
      validateCreateCiInboxInput({ idempotencyKey: 'idem-f45-1', runId: 'run-1', inboxAddress: 'not-email' }).ok,
      false,
    );
    const valid = validateCreateCiInboxInput({
      idempotencyKey: 'idem-f45-1',
      runId: 'ci-run-42',
      framework: 'playwright',
      filterSubject: 'Verify your account',
    });
    assert.equal(valid.ok, true);
    assert.equal(validateUpdateCiInboxInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateCiInboxInput({ expectedVersion: 1, status: 'purged' }).ok, true);
  });

  it('creates collision-free CI inbox, replays idempotently, and isolates tenants', async () => {
    const repo = new CiInboxRepository(createTestD1());
    const first = await repo.create('tenant-a', {
      idempotencyKey: 'idem-ci-1',
      runId: 'gh-12345',
      framework: 'playwright',
      filterSubject: 'OTP Code',
    });
    assert.equal(first.replayed, false);
    assert.ok(first.record.inboxAddress.endsWith('@ci.10minuteremail.local'));
    assert.equal(first.record.status, 'ready');

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-ci-1',
      runId: 'gh-12345',
      framework: 'playwright',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    const otherList = await repo.list('tenant-b');
    assert.equal(otherList.length, 0);
    await assert.rejects(() => repo.getById('tenant-b', first.record.id), CiInboxNotFoundError);
  });

  it('enforces optimistic locking, matches wait filter, and preserves immutable usage on delete', async () => {
    const repo = new CiInboxRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-ci-2',
      runId: 'cy-99',
      framework: 'cypress',
      filterSubject: 'Magic Link',
    });

    const noMatch = await repo.simulateWaitMatch('tenant-a', record.id, 'Weekly Newsletter');
    assert.equal(noMatch.matched, false);

    const matched = await repo.simulateWaitMatch('tenant-a', record.id, 'Your Magic Link Inside');
    assert.equal(matched.matched, true);
    assert.equal(matched.record.matchedCount, 1);
    assert.equal(matched.record.status, 'matched');

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'purged' }),
      CiInboxConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: matched.record.version,
      status: 'purged',
    });
    assert.equal(updated.status, 'purged');

    await repo.delete('tenant-a', record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalInboxesCreated, 1);
    assert.equal(usage.totalMessagesMatched, 1);
  });
});
