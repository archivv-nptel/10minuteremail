import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  MimeWebhookConflictError,
  MimeWebhookNotFoundError,
  MimeWebhookRouterRepository,
  verifyWebhookSignature,
} from './verified_mime_to_typed_json_webhook_router_adapter.ts';
import {
  validateCreateMimeWebhookRouteInput,
  validateUpdateMimeWebhookRouteInput,
} from './verified_mime_to_typed_json_webhook_router_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f54_mime_webhooks (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      route_name TEXT NOT NULL,
      target_url TEXT NOT NULL,
      strip_quoted_replies INTEGER NOT NULL DEFAULT 1,
      require_spf_dkim_pass INTEGER NOT NULL DEFAULT 1,
      last_signature_hmac TEXT,
      dispatch_count INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'active',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );

    CREATE INDEX IF NOT EXISTS idx_prod_r25_f54_tenant_status
      ON prod_r25_f54_mime_webhooks (tenant_id, status, updated_at DESC);

    CREATE TABLE IF NOT EXISTS prod_r25_f54_usage (
      tenant_id TEXT PRIMARY KEY,
      total_routes_created INTEGER NOT NULL DEFAULT 0,
      total_webhooks_dispatched INTEGER NOT NULL DEFAULT 0,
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

const TEST_SECRET = 'whsec_r25_f54_test_signing_secret_9a8b7c6d';

describe('R25-F54 Verified MIME-to-Typed-JSON Webhook Router', () => {
  it('rejects empty or whitespace-only webhookSigningSecret', () => {
    const db = createTestD1();
    assert.throws(() => new MimeWebhookRouterRepository(db, ''), /non-empty/);
    assert.throws(() => new MimeWebhookRouterRepository(db, '   \t\n  '), /non-empty/);
  });

  it('validates create and update payloads', () => {
    assert.equal(validateCreateMimeWebhookRouteInput(null).ok, false);
    assert.equal(
      validateCreateMimeWebhookRouteInput({
        idempotencyKey: 'ab',
        routeName: 'Support',
        targetUrl: 'https://hooks.example.com/mime',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateMimeWebhookRouteInput({
        idempotencyKey: 'idem-f54-1',
        routeName: 'A',
        targetUrl: 'https://hooks.example.com/mime',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateMimeWebhookRouteInput({
        idempotencyKey: 'idem-f54-1',
        routeName: 'Support',
        targetUrl: 'http://insecure.example.com/mime',
      }).ok,
      false,
    );
    const validCreate = validateCreateMimeWebhookRouteInput({
      idempotencyKey: 'idem-f54-1',
      routeName: 'Support Inbound',
      targetUrl: 'https://hooks.example.com/mime',
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.stripQuotedReplies, true);
      assert.equal(validCreate.value.requireSpfDkimPass, true);
    }

    assert.equal(validateUpdateMimeWebhookRouteInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateMimeWebhookRouteInput({ expectedVersion: 1, targetUrl: 'http://bad.example.com' }).ok,
      false,
    );
    assert.equal(
      validateUpdateMimeWebhookRouteInput({ expectedVersion: 1, status: 'paused' }).ok,
      true,
    );
  });

  it('parses RFC822 MIME, strips quoted replies, verifies HMAC-SHA256, replays idempotently, and isolates tenants', async () => {
    const repo = new MimeWebhookRouterRepository(createTestD1(), TEST_SECRET);
    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-wh-1',
      routeName: 'Billing Receipts',
      targetUrl: 'https://hooks.example.com/billing',
      stripQuotedReplies: true,
      requireSpfDkimPass: true,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'active');
    assert.equal(created.record.dispatchCount, 0);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-wh-1',
      routeName: 'Billing Receipts',
      targetUrl: 'https://hooks.example.com/billing',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    const rawMime = [
      'From: Billing Bot <billing@sender.example.com>',
      'To: receipts@tenant-a.example.com',
      'Subject: Invoice #1042 Paid',
      'Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=sender.example.com; dkim=pass header.d=sender.example.com',
      '',
      'Payment of $49.00 received.',
      '',
      'On Thu, Dec 17, 2026 at 10:00 AM Alice <alice@example.com> wrote:',
      '> Please confirm my payment.',
      '> Thanks!',
    ].join('\r\n');

    const result = await repo.parseAndSignMime('tenant-a', created.record.id, rawMime);
    assert.equal(result.dispatched, true);
    assert.equal(result.from, 'Billing Bot <billing@sender.example.com>');
    assert.equal(result.to, 'receipts@tenant-a.example.com');
    assert.equal(result.subject, 'Invoice #1042 Paid');
    assert.equal(result.spfPass, true);
    assert.equal(result.dkimPass, true);
    assert.equal(result.body, 'Payment of $49.00 received.');
    assert.equal(result.payload.quotedRepliesStripped, true);
    assert.equal(result.record.dispatchCount, 1);
    assert.equal(result.record.lastSignatureHmac, result.signatureHmac);

    const verified = await verifyWebhookSignature(
      TEST_SECRET,
      result.canonicalPayloadJson,
      result.signatureHmac,
    );
    assert.equal(verified, true);

    const tampered = await verifyWebhookSignature(
      TEST_SECRET,
      `${result.canonicalPayloadJson} `,
      result.signatureHmac,
    );
    assert.equal(tampered, false);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), MimeWebhookNotFoundError);
  });

  it('enforces SPF/DKIM verification gate, optimistic locking 409, and immutable usage on delete', async () => {
    const repo = new MimeWebhookRouterRepository(createTestD1(), TEST_SECRET);
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-wh-2',
      routeName: 'Strict Auth Route',
      targetUrl: 'https://hooks.example.com/strict',
      requireSpfDkimPass: true,
    });

    const unverifiedMime = [
      'From: spoof@evil.example.com',
      'To: inbox@tenant-a.example.com',
      'Subject: Unverified Mail',
      'Authentication-Results: mx.example.com; spf=fail; dkim=none',
      '',
      'Suspicious body.',
    ].join('\n');

    const blocked = await repo.parseAndSignMime('tenant-a', record.id, unverifiedMime);
    assert.equal(blocked.dispatched, false);
    assert.equal(blocked.reason, 'SPF_DKIM_VERIFICATION_FAILED');
    assert.equal(blocked.spfPass, false);
    assert.equal(blocked.dkimPass, false);
    assert.equal(blocked.record.dispatchCount, 0);

    const validMime = [
      'From: ops@trusted.example.com',
      'To: inbox@tenant-a.example.com',
      'Subject: Alert Resolved',
      'Authentication-Results: mx.example.com; spf=pass; dkim=pass',
      '',
      'All systems nominal.',
    ].join('\n');

    const dispatched = await repo.parseAndSignMime('tenant-a', record.id, validMime);
    assert.equal(dispatched.dispatched, true);
    assert.equal(dispatched.record.dispatchCount, 1);

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'paused' }),
      MimeWebhookConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: dispatched.record.version,
      status: 'paused',
    });
    assert.equal(updated.status, 'paused');

    await repo.delete('tenant-a', record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalRoutesCreated, 1);
    assert.equal(usage.totalWebhooksDispatched, 1);
  });
});
