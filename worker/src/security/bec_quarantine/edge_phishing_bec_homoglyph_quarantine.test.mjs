import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  BecQuarantineRepository,
  BecScanConflictError,
  BecScanNotFoundError,
} from './edge_phishing_bec_homoglyph_quarantine_adapter.ts';
import {
  validateCreateBecScanInput,
  validateUpdateBecScanInput,
} from './edge_phishing_bec_homoglyph_quarantine_schema.ts';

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

describe('R25-F55 Edge Phishing, BEC & Homoglyph Quarantine', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateBecScanInput(null).ok, false);
    assert.equal(validateCreateBecScanInput({ idempotencyKey: 'ab', senderDomain: 'a.com', protectedBrandDomain: 'b.com' }).ok, false);
    assert.equal(
      validateCreateBecScanInput({
        idempotencyKey: 'idem-bec-1',
        senderDomain: 'paypa1.com',
        protectedBrandDomain: 'paypal.com',
      }).ok,
      true,
    );
    assert.equal(validateUpdateBecScanInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateBecScanInput({ expectedVersion: 1, status: 'released' }).ok, true);
  });

  it('quarantines homoglyph BEC spoof, allows legitimate aligned domain, and enforces isolation/409/immutable usage', async () => {
    const repo = new BecQuarantineRepository(createTestD1());

    const clean = await repo.create('tenant-a', {
      idempotencyKey: 'idem-clean-1',
      senderDomain: 'mail.acme.com',
      protectedBrandDomain: 'acme.com',
      subjectHint: 'Weekly product update',
      dmarcAligned: true,
    });
    assert.equal(clean.record.status, 'clean');
    assert.equal(clean.record.homoglyphDetected, false);

    const spoof = await repo.create('tenant-a', {
      idempotencyKey: 'idem-spoof-1',
      senderDomain: 'acrne.com',
      protectedBrandDomain: 'acme.com',
      subjectHint: 'Urgent invoice wire transfer required immediately',
      dmarcAligned: false,
    });
    assert.equal(spoof.record.homoglyphDetected, true);
    assert.equal(spoof.record.status, 'quarantined');
    assert.equal(spoof.record.quarantineAction, 'quarantine');

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-spoof-1',
      senderDomain: 'acrne.com',
      protectedBrandDomain: 'acme.com',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, spoof.record.id);

    await assert.rejects(() => repo.getById('tenant-b', spoof.record.id), BecScanNotFoundError);

    const released = await repo.update('tenant-a', spoof.record.id, {
      expectedVersion: 1,
      status: 'released',
      quarantineAction: 'allow',
    });
    assert.equal(released.status, 'released');

    await assert.rejects(
      () => repo.update('tenant-a', spoof.record.id, { expectedVersion: 1, status: 'clean' }),
      BecScanConflictError,
    );

    await repo.delete('tenant-a', spoof.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalScans, 2);
    assert.equal(usage.totalQuarantined, 1);
  });
});
