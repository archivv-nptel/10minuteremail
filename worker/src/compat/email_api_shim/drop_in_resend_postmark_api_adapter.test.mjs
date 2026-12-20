import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  ApiDispatchConflictError,
  ApiDispatchNotFoundError,
  EmailApiShimRepository,
} from './drop_in_resend_postmark_api_adapter_adapter.ts';
import {
  validateCreateEmailApiDispatchInput,
  validateUpdateEmailApiDispatchInput,
} from './drop_in_resend_postmark_api_adapter_schema.ts';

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

describe('R25-F60 Drop-In Resend & Postmark API Adapter', () => {
  it('validates both Resend and Postmark wire shapes and emits edge compat warnings', () => {
    const resend = validateCreateEmailApiDispatchInput({
      idempotencyKey: 'idem-res-1',
      from: 'Acme <hello@acme.example.com>',
      to: ['user@example.com'],
      subject: 'Welcome',
      scheduled_at: '2026-12-20T00:00:00Z',
    });
    assert.equal(resend.ok, true);
    if (resend.ok) {
      assert.equal(resend.value.providerDialect, 'resend');
      assert.ok(resend.value.compatWarnings.includes('RESEND_SCHEDULED_AT_EMULATED_AS_IMMEDIATE'));
    }

    const postmark = validateCreateEmailApiDispatchInput({
      idempotencyKey: 'idem-pm-1',
      From: 'alerts@acme.example.com',
      To: 'ops@example.com',
      Subject: 'OTP Code',
      TrackLinks: 'HtmlAndText',
    });
    assert.equal(postmark.ok, true);
    if (postmark.ok) {
      assert.equal(postmark.value.providerDialect, 'postmark');
      assert.ok(postmark.value.compatWarnings.includes('POSTMARK_TRACK_LINKS_OVERRIDDEN_BY_PRIVACY_POLICY'));
    }

    assert.equal(validateUpdateEmailApiDispatchInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateEmailApiDispatchInput({ expectedVersion: 1, status: 'delivered' }).ok, true);
  });

  it('produces dialect-native wire responses, replays idempotently, isolates tenants, and keeps immutable usage', async () => {
    const repo = new EmailApiShimRepository(createTestD1());
    const r1 = validateCreateEmailApiDispatchInput({
      idempotencyKey: 'idem-wire-1',
      from: 'hello@acme.example.com',
      to: ['u1@example.com'],
      subject: 'Resend Test',
    });
    assert.equal(r1.ok, true);
    const createdResend = await repo.create('tenant-a', r1.value);
    assert.equal(createdResend.wireResponse.id, createdResend.record.id);

    const r2 = validateCreateEmailApiDispatchInput({
      idempotencyKey: 'idem-wire-2',
      From: 'hello@acme.example.com',
      To: 'u2@example.com',
      Subject: 'Postmark Test',
    });
    assert.equal(r2.ok, true);
    const createdPm = await repo.create('tenant-a', r2.value);
    assert.equal(createdPm.wireResponse.ErrorCode, 0);
    assert.equal(createdPm.wireResponse.MessageID, createdPm.record.id);

    const replay = await repo.create('tenant-a', r1.value);
    assert.equal(replay.replayed, true);

    await assert.rejects(() => repo.getById('tenant-b', createdResend.record.id), ApiDispatchNotFoundError);

    const delivered = await repo.update('tenant-a', createdResend.record.id, {
      expectedVersion: 1,
      status: 'delivered',
    });
    assert.equal(delivered.status, 'delivered');

    await assert.rejects(
      () => repo.update('tenant-a', createdResend.record.id, { expectedVersion: 1, status: 'bounced' }),
      ApiDispatchConflictError,
    );

    await repo.delete('tenant-a', createdResend.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalDispatches, 2);
    assert.equal(usage.totalResendCalls, 1);
    assert.equal(usage.totalPostmarkCalls, 1);
  });
});
