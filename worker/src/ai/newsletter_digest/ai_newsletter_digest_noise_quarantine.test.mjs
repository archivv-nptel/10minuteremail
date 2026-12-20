import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  NewsletterDigestConflictError,
  NewsletterDigestNotFoundError,
  NewsletterDigestRepository,
} from './ai_newsletter_digest_noise_quarantine_adapter.ts';
import {
  validateCreateNewsletterDigestInput,
  validateUpdateNewsletterDigestInput,
} from './ai_newsletter_digest_noise_quarantine_schema.ts';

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

describe('R25-F70 AI Newsletter Digest & Noise Quarantine', () => {
  it('enforces strict opt-in and detects urgent receipts to bypass digest', () => {
    const optOut = validateCreateNewsletterDigestInput({
      idempotencyKey: 'idem-ndig-optout',
      digestTitle: 'Daily roll-up',
      sourceAlias: 'news@example.com',
      optInEnabled: false,
      items: ['Promo 1'],
    });
    assert.equal(optOut.ok, false);

    const urgent = validateCreateNewsletterDigestInput({
      idempotencyKey: 'idem-ndig-urgent',
      digestTitle: 'Daily roll-up',
      sourceAlias: 'news@example.com',
      items: ['Order receipt #4412 from Stripe'],
    });
    assert.equal(urgent.ok, true);
    if (urgent.ok) assert.equal(urgent.value.containsUrgentReceipt, true);
    assert.equal(validateUpdateNewsletterDigestInput({ expectedVersion: 0 }).ok, false);
  });

  it('summarizes to 5 bullets, cuts noise >=80%, replays idempotently, and preserves usage ledger', async () => {
    const repo = new NewsletterDigestRepository(createTestD1());
    const parsed = validateCreateNewsletterDigestInput({
      idempotencyKey: 'idem-ndig-1',
      digestTitle: 'Tech News Roll-Up',
      sourceAlias: 'news@acme.example.com',
      items: ['Item 1', 'Item 2', 'Item 3', 'Item 4', 'Item 5', 'Item 6', 'Item 7'],
    });
    assert.equal(parsed.ok, true);
    const created = await repo.create('tenant-a', parsed.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.summaryBullets.length, 5);
    assert.ok(created.record.noiseReductionPct >= 80);
    assert.equal(created.record.status, 'quarantined');

    const replay = await repo.create('tenant-a', parsed.value);
    assert.equal(replay.replayed, true);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), NewsletterDigestNotFoundError);

    const bypassed = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      urgentReceiptBypass: true,
    });
    assert.equal(bypassed.status, 'bypassed_urgent');

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'delivered' }),
      NewsletterDigestConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalDigestsCreated, 1);
    assert.equal(usage.totalItemsRolledUp, 7);
    assert.equal(usage.totalUrgentBypasses, 1);
  });
});
