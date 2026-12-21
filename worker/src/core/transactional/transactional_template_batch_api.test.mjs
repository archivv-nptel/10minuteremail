import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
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

// Run the repository SQL against SQLite, with D1-style ordered transactional batches.
function createTestD1(context) {
  const db = new DatabaseSync(':memory:');
  context.after(() => db.close());
  db.exec(readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8'));
  return {
    exec: (sql) => db.exec(sql),
    count: (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n,
    prepare(sql) {
      const stmt = db.prepare(sql);
      let args = {};
      return {
        bind(...values) {
          args = Object.fromEntries(values.map((value, index) => [`?${index + 1}`, value]));
          return this;
        },
        async first() { return stmt.get(args) ?? null; },
        async all() { return { success: true, results: stmt.all(args) }; },
        run() { return { success: true, meta: { changes: Number(stmt.run(args).changes) } }; },
      };
    },
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((stmt) => stmt.run());
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

const syntheticInput = {
  templateName: 'notice',
  subjectTemplate: 'Hello',
  htmlTemplate: '<p>Hello</p>',
  recipients: [{ email: 'recipient@example.invalid' }],
};

describe('R25-F07 Transactional Template & Batch API (Layer 2 Unit Suite)', () => {
  it('rejects missing or whitespace signing configuration', async (t) => {
    const db = createTestD1(t);
    for (const secret of ['', ' \t', undefined]) {
      assert.throws(() => new TransactionalBatchRepository(db, secret), /secret is required/);
      await assert.rejects(signWebhookPayload('fixture', secret), /secret is required/);
    }
    assert.equal(db.count('f07_transactional_batches'), 0);
  });

  it('deduplicates concurrent submission and records exactly one usage entry', async (t) => {
    const db = createTestD1(t);
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);
    const results = await Promise.all(
      Array.from({ length: 8 }, () => repo.createBatch('tenant-a', 'actor', syntheticInput, 'key')),
    );
    assert.equal(new Set(results.map(({ batch }) => batch.id)).size, 1);
    assert.equal(results.filter(({ replayed }) => !replayed).length, 1);
    assert.equal(db.count('f07_transactional_batches'), 1);
    assert.equal(db.count('f07_transactional_usage_ledger'), 1);
  });

  it('rolls back create, update, and cancellation when the audit write fails', async (t) => {
    const db = createTestD1(t);
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);
    const installFailure = () => db.exec(`CREATE TRIGGER fail_usage BEFORE INSERT ON f07_transactional_usage_ledger
      BEGIN SELECT RAISE(ABORT, 'fixture ledger unavailable'); END;`);
    installFailure();
    await assert.rejects(repo.createBatch('tenant-a', 'actor', syntheticInput, 'key'), /fixture ledger unavailable/);
    assert.equal(db.count('f07_transactional_batches'), 0);
    db.exec('DROP TRIGGER fail_usage');
    const created = await repo.createBatch('tenant-a', 'actor', syntheticInput, 'key');
    assert.equal(created.replayed, false);
    installFailure();
    const { id } = created.batch;
    await assert.rejects(repo.updateBatch('tenant-a', 'actor', id, { status: 'paused', expectedVersion: 1 }), /fixture ledger unavailable/);
    await assert.rejects(repo.deleteBatch('tenant-a', 'actor', id), /fixture ledger unavailable/);
    assert.equal((await repo.getBatch('tenant-a', id)).version, 1);
    assert.equal(db.count('f07_transactional_usage_ledger'), 1);
  });

  it('logs only the winning mutation when cancellation and editing race', async (t) => {
    const db = createTestD1(t);
    const repo = new TransactionalBatchRepository(db, TEST_SIGNING_SECRET);
    const { batch: { id } } = await repo.createBatch('tenant-a', 'actor', syntheticInput, 'key');
    const results = await Promise.allSettled([
      repo.updateBatch('tenant-a', 'actor', id, { status: 'paused', expectedVersion: 1 }),
      repo.deleteBatch('tenant-a', 'actor', id),
    ]);
    assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1);
    assert.ok(results.find(({ status }) => status === 'rejected').reason instanceof TransactionalConflictError);
    assert.equal(db.count('f07_transactional_usage_ledger'), 2);
  });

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

  it('deduplicates createBatch via idempotencyKey with zero duplicate side effects', async (t) => {
    const db = createTestD1(t);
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
    assert.equal(db.count('f07_transactional_batches'), 1);
    assert.equal(db.count('f07_transactional_usage_ledger'), 1);

    const replay = await repo.createBatch(
      'tenant-a',
      'actor-1',
      input,
      'idem-key-001',
    );
    assert.equal(replay.replayed, true);
    assert.equal(replay.batch.id, first.batch.id);
    assert.equal(db.count('f07_transactional_batches'), 1);
    assert.equal(db.count('f07_transactional_usage_ledger'), 1);
  });

  it('enforces optimistic locking (409 Conflict) on updateBatch and soft-delete preserves immutable usage ledger', async (t) => {
    const db = createTestD1(t);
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
    const actions = new Map(ledgerRows.map((row) => [row.action, row.recipientCount]));
    assert.deepEqual(actions, new Map([
      ['batch.created', 1],
      ['batch.updated', 1],
      ['batch.deleted', 0],
    ]));
  });

  it('enforces strict tenant isolation across get, list, update, delete, and idempotency', async (t) => {
    const db = createTestD1(t);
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
