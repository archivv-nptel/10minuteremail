/**
 * Feature R25-F07: Transactional Template & Batch API — Live D1 Repository Adapter
 *
 * Tables:
 * - f07_transactional_batches
 * - f07_transactional_usage_ledger (immutable append-only usage ledger)
 *
 * Implements:
 * - Idempotency replay with zero duplicate side effects
 * - Optimistic concurrency control (expectedVersion -> TransactionalConflictError 409)
 * - Soft-delete preserving immutable usage ledger
 * - Strict tenant isolation on all queries
 * - Real WebCrypto SHA-256 auditChecksum and HMAC-SHA256 webhookHmac
 */

import type {
  CreateBatchInput,
  TransactionalBatchRecord,
  TransactionalBatchStatus,
  TransactionalRecipient,
  TransactionalUsageLedgerEntry,
  UpdateBatchInput,
} from './transactional_template_batch_api_schema.ts';
import {
  validateCreateBatchInput,
  validateUpdateBatchInput,
} from './transactional_template_batch_api_schema.ts';
import {
  computeAuditChecksum,
  computeExponentialJitterBackoff,
  renderTemplateSafely,
  signWebhookPayload,
} from './transactional_template_batch_api_service.ts';

export {
  computeExponentialJitterBackoff,
  renderTemplateSafely,
  signWebhookPayload,
  validateCreateBatchInput,
  validateUpdateBatchInput,
};

export class TransactionalConflictError extends Error {
  readonly code: string;
  readonly status: 409;

  constructor(message: string) {
    super(message);
    this.name = 'TransactionalConflictError';
    this.code = 'R25_F07_VERSION_CONFLICT';
    this.status = 409;
  }
}

export class TransactionalNotFoundError extends Error {
  readonly code: string;
  readonly status: 404;

  constructor(message: string) {
    super(message);
    this.name = 'TransactionalNotFoundError';
    this.code = 'R25_F07_NOT_FOUND';
    this.status = 404;
  }
}

export interface CreateBatchResult {
  batch: TransactionalBatchRecord;
  replayed: boolean;
}

interface BatchRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  template_name: string;
  subject_template: string;
  html_template: string;
  recipients_json: string;
  rendered_count: number;
  status: string;
  backoff_schedule_json: string;
  audit_checksum: string;
  webhook_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface UsageLedgerRow {
  id: string;
  tenant_id: string;
  batch_id: string;
  action: string;
  recipient_count: number;
  latency_ms: number;
  created_at: string;
}

const DEFAULT_MAX_RETRIES = 3;

function mapBatchRow(row: BatchRow): TransactionalBatchRecord {
  const recipients = JSON.parse(row.recipients_json) as TransactionalRecipient[];
  const backoffScheduleMs = JSON.parse(row.backoff_schedule_json) as number[];
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    templateName: row.template_name,
    subjectTemplate: row.subject_template,
    htmlTemplate: row.html_template,
    recipients,
    renderedCount: row.rendered_count,
    status: row.status as TransactionalBatchStatus,
    backoffScheduleMs,
    auditChecksum: row.audit_checksum,
    webhookHmac: row.webhook_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function mapLedgerRow(row: UsageLedgerRow): TransactionalUsageLedgerEntry {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    batchId: row.batch_id,
    action: row.action,
    recipientCount: row.recipient_count,
    latencyMs: row.latency_ms,
    createdAt: row.created_at,
  };
}

export class TransactionalBatchRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;
  private readonly nowFn: () => Date;

  constructor(
    db: D1Database,
    signingSecret: string,
    nowFn: () => Date = () => new Date(),
  ) {
    if (typeof signingSecret !== 'string' || signingSecret.trim().length === 0) {
      throw new Error('Transactional webhook signing secret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
    this.nowFn = nowFn;
  }

  private usageLedgerStatement(
    tenantId: string,
    batchId: string,
    action: string,
    recipientCount: number,
    latencyMs: number,
    createdAt: string,
  ): D1PreparedStatement {
    const ledgerId = `usage_${crypto.randomUUID()}`;
    return this.db
      .prepare(
        `INSERT INTO f07_transactional_usage_ledger
         (id, tenant_id, batch_id, action, recipient_count, latency_ms, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE changes() = 1`,
      )
      .bind(
        ledgerId,
        tenantId,
        batchId,
        action,
        recipientCount,
        latencyMs,
        createdAt,
      );
  }

  private async runMutation(
    mutation: D1PreparedStatement,
    ledger: D1PreparedStatement,
  ): Promise<boolean> {
    // D1 executes the statements in order in one transaction. The ledger insert
    // checks the preceding write's row count so a stale edit leaves no entry.
    const [write, audit] = await this.db.batch([mutation, ledger]);
    if (!write?.success || !audit?.success || ![0, 1].includes(write.meta.changes) ||
        write.meta.changes !== audit.meta.changes) {
      throw new Error('Transactional batch storage returned an unexpected result.');
    }
    return write.meta.changes === 1;
  }

  private async findIdempotentBatch(tenantId: string, key: string): Promise<BatchRow | null> {
    return this.db
      .prepare(
          `SELECT id, tenant_id, idempotency_key, template_name, subject_template, html_template,
                  recipients_json, rendered_count, status, backoff_schedule_json, audit_checksum,
                  webhook_hmac, version, created_at, updated_at, deleted_at
           FROM f07_transactional_batches
           WHERE tenant_id = ?1 AND idempotency_key = ?2
           LIMIT 1`,
        )
      .bind(tenantId, key)
      .first<BatchRow>();
  }

  async createBatch(
    tenantId: string,
    actorId: string,
    input: CreateBatchInput,
    idempotencyKey?: string,
  ): Promise<CreateBatchResult> {
    const started = performance.now();
    const normalizedIdemKey =
      typeof idempotencyKey === 'string' && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdemKey !== null) {
      const existingRow = await this.findIdempotentBatch(tenantId, normalizedIdemKey);
      if (existingRow) return { batch: mapBatchRow(existingRow), replayed: true };
    }

    // Safely render each recipient template to verify and count rendered messages
    let renderedCount = 0;
    let remainingOutput = 2 * 1024 * 1024;
    for (const recipient of input.recipients) {
      remainingOutput -= renderTemplateSafely(input.subjectTemplate, recipient.variables, remainingOutput).rendered.length;
      remainingOutput -= renderTemplateSafely(input.htmlTemplate, recipient.variables, remainingOutput).rendered.length;
      renderedCount += 1;
    }

    const id = `batch_${crypto.randomUUID()}`;
    const status: TransactionalBatchStatus = 'queued';
    const version = 1;
    const nowIso = this.nowFn().toISOString();
    const backoffScheduleMs = computeExponentialJitterBackoff(
      input.maxRetries ?? DEFAULT_MAX_RETRIES,
      { seed: `${tenantId}:${input.templateName}` },
    );

    const recipientsJson = JSON.stringify(input.recipients);
    const backoffScheduleJson = JSON.stringify(backoffScheduleMs);

    const auditPayload = [
      tenantId,
      id,
      actorId,
      input.templateName,
      input.subjectTemplate,
      input.htmlTemplate,
      recipientsJson,
      status,
      `v${String(version)}`,
    ].join('|');
    const auditChecksum = await computeAuditChecksum(auditPayload);

    const webhookPayload = JSON.stringify({
      id,
      tenantId,
      templateName: input.templateName,
      status,
      renderedCount,
      version,
      auditChecksum,
    });
    const webhookHmac = await signWebhookPayload(
      webhookPayload,
      this.signingSecret,
    );

    const insert = this.db
      .prepare(
        `INSERT INTO f07_transactional_batches
         (id, tenant_id, idempotency_key, template_name, subject_template, html_template,
          recipients_json, rendered_count, status, backoff_schedule_json, audit_checksum,
          webhook_hmac, version, created_at, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`,
      )
      .bind(
        id,
        tenantId,
        normalizedIdemKey,
        input.templateName,
        input.subjectTemplate,
        input.htmlTemplate,
        recipientsJson,
        renderedCount,
        status,
        backoffScheduleJson,
        auditChecksum,
        webhookHmac,
        version,
        nowIso,
        nowIso,
        null,
      );

    const latencyMs = Number((performance.now() - started).toFixed(3));
    try {
      const created = await this.runMutation(
        insert,
        this.usageLedgerStatement(tenantId, id, 'batch.created', renderedCount, latencyMs, nowIso),
      );
      if (!created) throw new Error('Transactional batch was not stored.');
    } catch (error) {
      // A concurrent, committed request with this tenant/key may have won.
      // Without a committed winner, propagate the storage error.
      if (normalizedIdemKey !== null) {
        const existing = await this.findIdempotentBatch(tenantId, normalizedIdemKey);
        if (existing) return { batch: mapBatchRow(existing), replayed: true };
      }
      throw error;
    }

    const batch: TransactionalBatchRecord = {
      id,
      tenantId,
      idempotencyKey: normalizedIdemKey,
      templateName: input.templateName,
      subjectTemplate: input.subjectTemplate,
      htmlTemplate: input.htmlTemplate,
      recipients: input.recipients.map((r) => ({
        email: r.email,
        ...(r.variables ? { variables: { ...r.variables } } : {}),
      })),
      renderedCount,
      status,
      backoffScheduleMs,
      auditChecksum,
      webhookHmac,
      version,
      createdAt: nowIso,
      updatedAt: nowIso,
      deletedAt: null,
    };

    return { batch, replayed: false };
  }

  async getProgress(tenantId: string, id: string) {
    return this.db.prepare(
      `SELECT id, status, rendered_count AS renderedCount, version,
              updated_at AS updatedAt, deleted_at AS deletedAt
         FROM f07_transactional_batches WHERE tenant_id = ?1 AND id = ?2`,
    ).bind(tenantId, id).first<{
      id: string;
      status: TransactionalBatchStatus;
      renderedCount: number;
      version: number;
      updatedAt: string;
      deletedAt: string | null;
    }>();
  }

  async listBatches(
    tenantId: string,
    limit = 50,
  ): Promise<TransactionalBatchRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, template_name, subject_template, html_template,
                recipients_json, rendered_count, status, backoff_schedule_json, audit_checksum,
                webhook_hmac, version, created_at, updated_at, deleted_at
         FROM f07_transactional_batches
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<BatchRow>();

    return (result.results ?? []).map(mapBatchRow);
  }

  async getBatch(
    tenantId: string,
    id: string,
  ): Promise<TransactionalBatchRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, template_name, subject_template, html_template,
                recipients_json, rendered_count, status, backoff_schedule_json, audit_checksum,
                webhook_hmac, version, created_at, updated_at, deleted_at
         FROM f07_transactional_batches
         WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<BatchRow>();

    return row ? mapBatchRow(row) : null;
  }

  async updateBatch(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateBatchInput,
  ): Promise<TransactionalBatchRecord> {
    const started = performance.now();
    const existing = await this.getBatch(tenantId, id);
    if (!existing) {
      throw new TransactionalNotFoundError(
        `Transactional batch ${id} not found for tenant ${tenantId}.`,
      );
    }
    if (existing.version !== input.expectedVersion) {
      throw new TransactionalConflictError(
        `Expected version ${String(input.expectedVersion)}, current version is ${String(existing.version)}.`,
      );
    }

    const nextVersion = existing.version + 1;
    const nextSubjectTemplate = input.subjectTemplate ?? existing.subjectTemplate;
    const nowIso = this.nowFn().toISOString();
    const recipientsJson = JSON.stringify(existing.recipients);

    const auditPayload = [
      tenantId,
      id,
      actorId,
      existing.templateName,
      nextSubjectTemplate,
      existing.htmlTemplate,
      recipientsJson,
      input.status,
      `v${String(nextVersion)}`,
    ].join('|');
    const auditChecksum = await computeAuditChecksum(auditPayload);

    const webhookPayload = JSON.stringify({
      id,
      tenantId,
      templateName: existing.templateName,
      status: input.status,
      renderedCount: existing.renderedCount,
      version: nextVersion,
      auditChecksum,
    });
    const webhookHmac = await signWebhookPayload(
      webhookPayload,
      this.signingSecret,
    );

    const update = this.db
      .prepare(
        `UPDATE f07_transactional_batches
         SET status = ?1,
             subject_template = ?2,
             audit_checksum = ?3,
             webhook_hmac = ?4,
             version = ?5,
             updated_at = ?6
         WHERE tenant_id = ?7 AND id = ?8 AND version = ?9 AND deleted_at IS NULL`,
      )
      .bind(
        input.status,
        nextSubjectTemplate,
        auditChecksum,
        webhookHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      );

    const latencyMs = Number((performance.now() - started).toFixed(3));
    const updated = await this.runMutation(
      update,
      this.usageLedgerStatement(tenantId, id, 'batch.updated', existing.renderedCount, latencyMs, nowIso),
    );
    if (!updated) {
      throw new TransactionalConflictError(
        `Concurrent modification detected for batch ${id} at version ${String(input.expectedVersion)}.`,
      );
    }

    return {
      ...existing,
      status: input.status,
      subjectTemplate: nextSubjectTemplate,
      auditChecksum,
      webhookHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteBatch(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<TransactionalBatchRecord> {
    const started = performance.now();
    const existing = await this.getBatch(tenantId, id);
    if (!existing) {
      throw new TransactionalNotFoundError(
        `Transactional batch ${id} not found for tenant ${tenantId}.`,
      );
    }

    const nowIso = this.nowFn().toISOString();
    const nextVersion = existing.version + 1;
    const nextStatus: TransactionalBatchStatus = 'cancelled';
    const recipientsJson = JSON.stringify(existing.recipients);

    const auditPayload = [
      tenantId,
      id,
      actorId,
      existing.templateName,
      existing.subjectTemplate,
      existing.htmlTemplate,
      recipientsJson,
      nextStatus,
      `v${String(nextVersion)}`,
      `deleted:${nowIso}`,
    ].join('|');
    const auditChecksum = await computeAuditChecksum(auditPayload);

    const webhookPayload = JSON.stringify({
      id,
      tenantId,
      templateName: existing.templateName,
      status: nextStatus,
      renderedCount: existing.renderedCount,
      version: nextVersion,
      auditChecksum,
      deletedAt: nowIso,
    });
    const webhookHmac = await signWebhookPayload(
      webhookPayload,
      this.signingSecret,
    );

    // Soft-delete only: preserves immutable f07_transactional_usage_ledger records
    const remove = this.db
      .prepare(
        `UPDATE f07_transactional_batches
         SET deleted_at = ?1,
             updated_at = ?1,
             status = ?2,
             version = ?3,
             audit_checksum = ?4,
             webhook_hmac = ?5
         WHERE tenant_id = ?6 AND id = ?7 AND version = ?8 AND deleted_at IS NULL`,
      )
      .bind(
        nowIso,
        nextStatus,
        nextVersion,
        auditChecksum,
        webhookHmac,
        tenantId,
        id,
        existing.version,
      );

    const latencyMs = Number((performance.now() - started).toFixed(3));
    const deleted = await this.runMutation(
      remove,
      this.usageLedgerStatement(tenantId, id, 'batch.deleted', 0, latencyMs, nowIso),
    );
    if (!deleted) {
      throw new TransactionalConflictError(
        `Concurrent modification detected for batch ${id} at version ${String(existing.version)}.`,
      );
    }

    return {
      ...existing,
      status: nextStatus,
      version: nextVersion,
      auditChecksum,
      webhookHmac,
      updatedAt: nowIso,
      deletedAt: nowIso,
    };
  }

  async listUsageLedger(
    tenantId: string,
    batchId?: string,
  ): Promise<TransactionalUsageLedgerEntry[]> {
    if (batchId) {
      const result = await this.db
        .prepare(
          `SELECT id, tenant_id, batch_id, action, recipient_count, latency_ms, created_at
           FROM f07_transactional_usage_ledger
           WHERE tenant_id = ?1 AND batch_id = ?2
           ORDER BY created_at ASC`,
        )
        .bind(tenantId, batchId)
        .all<UsageLedgerRow>();
      return (result.results ?? []).map(mapLedgerRow);
    }

    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, batch_id, action, recipient_count, latency_ms, created_at
         FROM f07_transactional_usage_ledger
         WHERE tenant_id = ?1
         ORDER BY created_at ASC`,
      )
      .bind(tenantId)
      .all<UsageLedgerRow>();
    return (result.results ?? []).map(mapLedgerRow);
  }
}
