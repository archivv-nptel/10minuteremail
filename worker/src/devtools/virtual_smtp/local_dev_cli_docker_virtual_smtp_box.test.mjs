import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  VirtualSmtpBoxRepository,
  VirtualSmtpConflictError,
  VirtualSmtpNotFoundError,
} from './local_dev_cli_docker_virtual_smtp_box_adapter.ts';
import {
  validateCreateVirtualSmtpBoxInput,
  validateUpdateVirtualSmtpBoxInput,
} from './local_dev_cli_docker_virtual_smtp_box_schema.ts';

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

describe('R25-F65 Local Dev CLI & Docker Virtual-SMTP Box', () => {
  it('applies privileged port 25 -> 1025 fallback and validates updates', () => {
    const fallback = validateCreateVirtualSmtpBoxInput({
      idempotencyKey: 'idem-vsmtp-1',
      boxName: 'qa-local-box',
      smtpPort: 25,
    });
    assert.equal(fallback.ok, true);
    if (fallback.ok) {
      assert.equal(fallback.value.smtpPort, 1025);
      assert.equal(fallback.value.portFallbackApplied, true);
      assert.equal(fallback.value.offlineOnly, true);
    }
    assert.equal(validateUpdateVirtualSmtpBoxInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateVirtualSmtpBoxInput({ expectedVersion: 1, status: 'running', capturedMessagesDelta: 5 }).ok, true);
  });

  it('creates localhost Docker config, replays idempotently, isolates tenants, and preserves usage ledger', async () => {
    const repo = new VirtualSmtpBoxRepository(createTestD1());
    const parsed = validateCreateVirtualSmtpBoxInput({
      idempotencyKey: 'idem-vsmtp-2',
      boxName: 'dev-mailtrap',
      smtpPort: 25,
      webUiPort: 8025,
    });
    assert.equal(parsed.ok, true);
    const created = await repo.create('tenant-a', parsed.value);
    assert.equal(created.replayed, false);
    assert.ok(created.dockerSnippet.includes('127.0.0.1:1025:1025'));

    const replay = await repo.create('tenant-a', parsed.value);
    assert.equal(replay.replayed, true);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), VirtualSmtpNotFoundError);

    const updated = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      status: 'running',
      capturedMessagesDelta: 12,
    });
    assert.equal(updated.capturedMessagesCount, 12);

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'stopped' }),
      VirtualSmtpConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalBoxesCreated, 1);
    assert.equal(usage.totalCapturedMessages, 12);
  });
});
