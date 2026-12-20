import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  TransactionalBatchRepository,
  TransactionalConflictError,
  TransactionalNotFoundError,
} from './transactional_template_batch_api_adapter.ts';
import {
  validateCreateBatchInput,
  validateUpdateBatchInput,
} from './transactional_template_batch_api_schema.ts';
import {
  computeAuditChecksum,
  computeExponentialJitterBackoff,
  renderTemplateSafely,
  signWebhookPayload,
  verifyWebhookPayload,
} from './transactional_template_batch_api_service.ts';

const TEST_SIGNING_SECRET = 'r25-f07-webhook-hmac-signing-secret-2026';

/**
 * Lightweight in-memory D1Database mock supporting f07_transactional_batches
 * and immutable f07_transactional_usage_ledger SQL statements.
 */
function createMockD1Database() {
  const batches = [];
  const ledger = [];

  return {
    _batches: batches,
    _ledger: ledger,
    prepare(sql) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          if (
            normalized.startsWith('SELECT') &&
            normalized.includes('FROM f07_transactional_batches') &&
            normalized.includes('idempotency_key = ?2')
          ) {
            const [tenantId, idemKey] = params;
            return (
              batches.find(
                (r) =>
                  r.tenant_id === tenantId && r.idempotency_key === idemKey,
              ) ?? null
            );
          }

          if (
            normalized.startsWith('SELECT') &&
            normalized.includes('FROM f07_transactional_batches') &&
            normalized.includes('id = ?2 AND deleted_at IS NULL')
          ) {
            const [tenantId, id] = params;
            return (
              batches.find(
                (r) =>
                  r.tenant_id === tenantId &&
                  r.id === id &&
                  r.deleted_at === null,
              ) ?? null
            );
          }

          return null;
        },
        async all() {
          if (
            normalized.startsWith('SELECT') &&
            normalized.includes('FROM f07_transactional_batches') &&
            normalized.includes('deleted_at IS NULL')
          ) {
            const [tenantId, limit] = params;
            const rows = batches
              .filter(
                (r) => r.tenant_id === tenantId && r.deleted_at === null,
              )
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .slice(0, limit);
            return { results: rows, success: true, meta: {} };
          }

          if (
            normalized.startsWith('SELECT') &&
            normalized.includes('FROM f07_transactional_usage_ledger')
          ) {
            if (normalized.includes('batch_id = ?2')) {
              const [tenantId, batchId] = params;
              const rows = ledger.filter(
                (r) => r.tenant_id === tenantId && r.batch_id === batchId,
              );
              return { results: rows, success: true, meta: {} };
            }
            const [tenantId] = params;
            const rows = ledger.filter((r) => r.tenant_id === tenantId);
            return { results: rows, success: true, meta: {} };
          }

          return { results: [], success: true, meta: {} };
        },
        async run() {
          if (normalized.startsWith('INSERT INTO f07_transactional_batches')) {
            const [
              id,
              tenant_id,
              idempotency_key,
              template_name,
              subject_template,
              html_template,
              recipients_json,
              rendered_count,
              status,
              backoff_schedule_json,
              audit_checksum,
              webhook_hmac,
              version,
              created_at,
              updated_at,
              deleted_at,
            ] = params;
            batches.push({
              id,
              tenant_id,
              idempotency_key,
              template_name,
              subject_template,
              html_template,
              recipients_json,
              rendered_count,
              status,
              backoff_schedule_json,
              audit_checksum,
              webhook_hmac,
              version,
              created_at,
              updated_at,
              deleted_at,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (
            normalized.startsWith('INSERT INTO f07_transactional_usage_ledger')
          ) {
            const [
              id,
              tenant_id,
              batch_id,
              action,
              recipient_count,
              latency_ms,
              created_at,
            ] = params;
            ledger.push({
              id,
              tenant_id,
              batch_id,
              action,
              recipient_count,
              latency_ms,
              created_at,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (
            normalized.startsWith('UPDATE f07_transactional_batches SET status')
          ) {
            const [
              status,
              subject_template,
              audit_checksum,
              webhook_hmac,
              version,
              updated_at,
              tenant_id,
              id,
              expectedVersion,
            ] = params;
            const row = batches.find(
              (r) =>
                r.tenant_id === tenant_id &&
                r.id === id &&
                r.version === expectedVersion &&
                r.deleted_at === null,
            );
            if (!row) {
              return { success: true, meta: { changes: 0 } };
            }
            row.status = status;
            row.subject_template = subject_template;
            row.audit_checksum = audit_checksum;
            row.webhook_hmac = webhook_hmac;
            row.version = version;
            row.updated_at = updated_at;
            return { success: true, meta: { changes: 1 } };
          }

          if (
            normalized.startsWith(
              'UPDATE f07_transactional_batches SET deleted_at',
            )
          ) {
            const [
              deleted_at,
              status,
              version,
              audit_checksum,
              webhook_hmac,
              tenant_id,
              id,
            ] = params;
            const row = batches.find(
              (r) =>
                r.tenant_id === tenant_id &&
                r.id === id &&
                r.deleted_at === null,
            );
            if (!row) {
              return { success: true, meta: { changes: 0 } };
            }
            row.deleted_at = deleted_at;
            row.updated_at = deleted_at;
            row.status = status;
            row.version = version;
            row.audit_checksum = audit_checksum;
            row.webhook_hmac = webhook_hmac;
            return { success: true, meta: { changes: 1 } };
          }

          throw new Error(`Unhandled SQL in mock D1: ${normalized}`);
        },
      };
      return stmt;
    },
  };
}

describe('R25-F07 Transactional Template & Batch API (Layer 2 Unit Suite)', () => {
  it('validates create and update payloads with strict bounds', () => {
    const validCreate = validateCreateBatchInput({
      templateName: 'welcome-email',
      subjectTemplate: 'Hello {{name}}',
      htmlTemplate: '<p>Welcome {{name}}</p>',
      recipients: [
        { email: 'alice@example.com', variables: { name: 'Alice' } },
      ],
      maxRetries: 4,
    });
    assert.equal(validCreate.ok, true);

    const tooManyRecipients = Array.from({ length: 501 }, (_, idx) => ({
      email: `user${String(idx)}@example.com`,
    }));
    const oversized = validateCreateBatchInput({
      templateName: 'bulk',
      subjectTemplate: 'Hi',
      htmlTemplate: '<p>Hi</p>',
      recipients: tooManyRecipients,
    });
    assert.equal(oversized.ok, false);

    const badRetries = validateCreateBatchInput({
      templateName: 'bulk',
      subjectTemplate: 'Hi',
      htmlTemplate: '<p>Hi</p>',
      recipients: [{ email: 'bob@example.com' }],
      maxRetries: 9,
    });
    assert.equal(badRetries.ok, false);

    const validUpdate = validateUpdateBatchInput({
      status: 'dispatched',
      expectedVersion: 1,
      subjectTemplate: 'Updated {{name}}',
    });
    assert.equal(validUpdate.ok, true);

    const badStatus = validateUpdateBatchInput({
      status: 'unknown',
      expectedVersion: 1,
    });
    assert.equal(badStatus.ok, false);
  });

  it('renders Mustache templates safely with XSS HTML entity escaping and deterministic missing variable detection', () => {
    const result = renderTemplateSafely(
      '<h1>Hello {{ user_name }}</h1><p>Bio: {{bio}}</p><span>{{zeta}} {{alpha}}</span>',
      {
        user_name: '<script>alert("xss")</script>',
        bio: `Tom & Jerry's "quoted" > all`,
      },
    );

    assert.equal(
      result.rendered,
      '<h1>Hello &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</h1><p>Bio: Tom &amp; Jerry&#39;s &quot;quoted&quot; &gt; all</p><span> </span>',
    );
    assert.ok(!result.rendered.includes('<script>'));
    assert.equal(result.escapedCount, 2);
    assert.deepEqual(result.missingVariables, ['alpha', 'zeta']);
  });

  it('computes exponential backoff schedule with deterministic bounded jitter', () => {
    const s1 = computeExponentialJitterBackoff(4, {
      baseMs: 500,
      maxJitterMs: 200,
      seed: 'tenant-a:welcome',
    });
    const s2 = computeExponentialJitterBackoff(4, {
      baseMs: 500,
      maxJitterMs: 200,
      seed: 'tenant-a:welcome',
    });

    assert.deepEqual(s1, s2);
    assert.equal(s1.length, 4);
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const floor = 500 * 2 ** attempt;
      assert.ok(s1[attempt] >= floor);
      assert.ok(s1[attempt] <= floor + 200);
    }
  });

  it('produces real WebCrypto SHA-256 audit checksums and HMAC-SHA256 webhook signatures', async () => {
    const checksum = await computeAuditChecksum('canonical-batch-payload');
    assert.match(checksum, /^[0-9a-f]{64}$/);
    const checksum2 = await computeAuditChecksum('canonical-batch-payload');
    assert.equal(checksum, checksum2);

    const payload = JSON.stringify({ batchId: 'batch_1', status: 'queued' });
    const sig = await signWebhookPayload(payload, TEST_SIGNING_SECRET);
    assert.match(sig, /^[0-9a-f]{64}$/);
    assert.equal(
      await verifyWebhookPayload(payload, TEST_SIGNING_SECRET, sig),
      true,
    );
    assert.equal(
      await verifyWebhookPayload(payload, 'wrong-secret', sig),
      false,
    );
  });

  it('deduplicates createBatch via idempotencyKey with zero duplicate side effects', async () => {
    const db = createMockD1Database();
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);

    const input = {
      templateName: 'receipt',
      subjectTemplate: 'Receipt #{{orderId}}',
      htmlTemplate: '<p>Thanks {{name}}</p>',
      recipients: [
        { email: 'a@example.com', variables: { orderId: '101', name: 'A' } },
        { email: 'b@example.com', variables: { orderId: '102', name: 'B' } },
      ],
      maxRetries: 3,
    };

    const first = await repo.createBatch(
      'tenant-a',
      'actor-1',
      input,
      'idem-key-001',
    );
    assert.equal(first.replayed, false);
    assert.equal(first.batch.renderedCount, 2);
    assert.equal(first.batch.version, 1);
    assert.match(first.batch.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(first.batch.webhookHmac, /^[0-9a-f]{64}$/);
    assert.equal(db._batches.length, 1);
    assert.equal(db._ledger.length, 1);

    const replay = await repo.createBatch(
      'tenant-a',
      'actor-1',
      input,
      'idem-key-001',
    );
    assert.equal(replay.replayed, true);
    assert.equal(replay.batch.id, first.batch.id);
    assert.equal(db._batches.length, 1);
    assert.equal(db._ledger.length, 1);
  });

  it('enforces optimistic locking (409 Conflict) on updateBatch and soft-delete preserves immutable usage ledger', async () => {
    const db = createMockD1Database();
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);

    const { batch } = await repo.createBatch('tenant-a', 'actor-1', {
      templateName: 'alert',
      subjectTemplate: 'Alert {{code}}',
      htmlTemplate: '<p>{{msg}}</p>',
      recipients: [
        { email: 'ops@example.com', variables: { code: 'E1', msg: 'Down' } },
      ],
    });

    const updated = await repo.updateBatch('tenant-a', 'actor-2', batch.id, {
      status: 'dispatched',
      expectedVersion: 1,
      subjectTemplate: 'Resolved {{code}}',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'dispatched');
    assert.equal(updated.subjectTemplate, 'Resolved {{code}}');
    assert.notEqual(updated.auditChecksum, batch.auditChecksum);

    await assert.rejects(
      () =>
        repo.updateBatch('tenant-a', 'actor-2', batch.id, {
          status: 'paused',
          expectedVersion: 1,
        }),
      (err) =>
        err instanceof TransactionalConflictError && err.status === 409,
    );

    const deleted = await repo.deleteBatch('tenant-a', 'admin-1', batch.id);
    assert.ok(deleted.deletedAt !== null);
    assert.equal(deleted.status, 'cancelled');

    // Soft-deleted batch is no longer returned by getBatch or listBatches
    assert.equal(await repo.getBatch('tenant-a', batch.id), null);
    assert.equal((await repo.listBatches('tenant-a')).length, 0);

    // Immutable usage ledger preserves creation, update, and deletion events
    const ledgerRows = await repo.listUsageLedger('tenant-a', batch.id);
    assert.equal(ledgerRows.length, 3);
    assert.equal(ledgerRows[0].action, 'batch.created');
    assert.equal(ledgerRows[0].recipientCount, 1);
    assert.equal(ledgerRows[1].action, 'batch.updated');
    assert.equal(ledgerRows[2].action, 'batch.deleted');
  });

  it('enforces strict tenant isolation across get, list, update, delete, and idempotency', async () => {
    const db = createMockD1Database();
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);

    const { batch: batchA } = await repo.createBatch(
      'tenant-a',
      'actor-a',
      {
        templateName: 'invoice',
        subjectTemplate: 'Invoice',
        htmlTemplate: '<p>Total</p>',
        recipients: [{ email: 'billing@tenant-a.test' }],
      },
      'shared-idem-key',
    );

    // Same idempotency key in tenant-b creates an independent batch
    const resB = await repo.createBatch(
      'tenant-b',
      'actor-b',
      {
        templateName: 'invoice',
        subjectTemplate: 'Invoice B',
        htmlTemplate: '<p>Total B</p>',
        recipients: [{ email: 'billing@tenant-b.test' }],
      },
      'shared-idem-key',
    );
    assert.equal(resB.replayed, false);
    assert.notEqual(resB.batch.id, batchA.id);

    // Tenant B cannot see, update, or delete Tenant A's batch
    assert.equal(await repo.getBatch('tenant-b', batchA.id), null);
    const listB = await repo.listBatches('tenant-b');
    assert.equal(listB.length, 1);
    assert.equal(listB[0].id, resB.batch.id);

    await assert.rejects(
      () =>
        repo.updateBatch('tenant-b', 'actor-b', batchA.id, {
          status: 'paused',
          expectedVersion: 1,
        }),
      (err) =>
        err instanceof TransactionalNotFoundError && err.status === 404,
    );

    await assert.rejects(
      () => repo.deleteBatch('tenant-b', 'actor-b', batchA.id),
      (err) =>
        err instanceof TransactionalNotFoundError && err.status === 404,
    );
  });
});
