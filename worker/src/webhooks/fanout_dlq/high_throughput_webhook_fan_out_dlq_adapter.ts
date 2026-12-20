import {
  type CreateWebhookDeliveryInput,
  type UpdateWebhookDeliveryInput,
  type WebhookDeliveryRecord,
  type WebhookDeliveryStatus,
  type WebhookDeliveryUsageSummary,
} from './high_throughput_webhook_fan_out_dlq_schema.ts';

export class WebhookDeliveryNotFoundError extends Error {
  constructor(id: string) {
    super(`Webhook delivery record not found: ${id}`);
    this.name = 'WebhookDeliveryNotFoundError';
  }
}

export class WebhookDeliveryConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebhookDeliveryConflictError';
  }
}

interface WebhookDeliveryRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  target_url: string;
  event_type: string;
  payload_sha256: string;
  hmac_signature: string;
  attempt_count: number;
  timeout_ms: number;
  dlq_expires_at: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: WebhookDeliveryRow): WebhookDeliveryRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    targetUrl: row.target_url,
    eventType: row.event_type,
    payloadSha256: row.payload_sha256,
    hmacSignature: row.hmac_signature,
    attemptCount: Number(row.attempt_count),
    timeoutMs: Number(row.timeout_ms),
    dlqExpiresAt: row.dlq_expires_at,
    status: row.status as WebhookDeliveryStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class WebhookFanoutRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  async create(tenantId: string, input: CreateWebhookDeliveryInput): Promise<{ record: WebhookDeliveryRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f73_webhook_deliveries WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<WebhookDeliveryRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const nowDate = new Date();
    const now = nowDate.toISOString();
    const dlqExpiresAt = new Date(nowDate.getTime() + 14 * 24 * 60 * 60 * 1000).toISOString();
    const id = `whk_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const payloadSha256 = await sha256Hex(input.payloadJson);
    const hmacSignature = await hmacSha256Hex(this.signingSecret, `${tenantId}.${payloadSha256}`);
    const status: WebhookDeliveryStatus = input.simulateDownstreamFailure ? 'dlq' : 'delivered';
    const attemptCount = input.simulateDownstreamFailure ? 3 : 1;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${hmacSignature}|${status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f73_webhook_deliveries (
          id, tenant_id, idempotency_key, target_url, event_type, payload_sha256,
          hmac_signature, attempt_count, timeout_ms, dlq_expires_at, status,
          version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(
        id, tenantId, input.idempotencyKey, input.targetUrl, input.eventType ?? 'com.aether.r25.mail.v1',
        payloadSha256, hmacSignature, attemptCount, input.timeoutMs ?? 5000, dlqExpiresAt, status, auditChecksum, now, now
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f73_usage (tenant_id, total_webhooks_dispatched, total_dlq_replays, updated_at)
         VALUES (?, 1, 0, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_webhooks_dispatched = total_webhooks_dispatched + 1,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new WebhookDeliveryNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<WebhookDeliveryRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f73_webhook_deliveries WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<WebhookDeliveryRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<WebhookDeliveryRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f73_webhook_deliveries WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<WebhookDeliveryRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateWebhookDeliveryInput): Promise<WebhookDeliveryRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new WebhookDeliveryNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new WebhookDeliveryConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    if (input.action === 'replay' && Date.now() > Date.parse(current.dlqExpiresAt)) {
      throw new WebhookDeliveryConflictError('14-day DLQ replay window has expired');
    }
    const nextStatus: WebhookDeliveryStatus = input.action === 'replay' ? 'replayed' : 'expired';
    const nextAttempts = input.action === 'replay' ? current.attemptCount + 1 : current.attemptCount;
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${nextStatus}|${nextAttempts}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f73_webhook_deliveries
         SET status = ?, attempt_count = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(nextStatus, nextAttempts, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new WebhookDeliveryConflictError('Concurrent modification detected');

    if (input.action === 'replay') {
      await this.db
        .prepare('UPDATE prod_r25_f73_usage SET total_dlq_replays = total_dlq_replays + 1, updated_at = ? WHERE tenant_id = ?')
        .bind(now, tenantId)
        .run();
    }

    const updated = await this.getById(tenantId, id);
    if (!updated) throw new WebhookDeliveryNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f73_webhook_deliveries WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<WebhookDeliveryUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f73_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_webhooks_dispatched: number; total_dlq_replays: number; updated_at: string }>();
    if (!row) return { tenantId, totalWebhooksDispatched: 0, totalDlqReplays: 0, updatedAt: new Date(0).toISOString() };
    return {
      tenantId: row.tenant_id,
      totalWebhooksDispatched: Number(row.total_webhooks_dispatched),
      totalDlqReplays: Number(row.total_dlq_replays),
      updatedAt: row.updated_at,
    };
  }
}
