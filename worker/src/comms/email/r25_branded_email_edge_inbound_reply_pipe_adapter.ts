import {
  type BrandedEmailRecord,
  type CreateBrandedEmailInput,
  type DeliveryStatus,
  type MtaStsMode,
  type UpdateBrandedEmailInput,
} from './r25_branded_email_edge_inbound_reply_pipe_schema.ts';

export class BrandedEmailConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BrandedEmailConflictError';
  }
}

export class BrandedEmailNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BrandedEmailNotFoundError';
  }
}

interface BrandedEmailRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  branded_domain: string;
  from_address: string;
  to_address: string;
  subject: string;
  dkim_selector: string;
  mta_sts_mode: string;
  reply_pipe_token: string;
  enqueue_latency_ms: number;
  status: string;
  audit_checksum: string;
  delivery_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function signReplyPipeToken(
  tenantId: string,
  deliveryId: string,
  signingSecret: string,
): Promise<string> {
  const sig = await hmacSha256Hex(signingSecret, `reply-pipe:${tenantId}:${deliveryId}`);
  return `rp1.${sig}`;
}

export async function verifyReplyPipeToken(
  token: string,
  tenantId: string,
  deliveryId: string,
  signingSecret: string,
): Promise<boolean> {
  if (typeof token !== 'string' || !token.startsWith('rp1.')) {
    return false;
  }
  const expected = await signReplyPipeToken(tenantId, deliveryId, signingSecret);
  return constantTimeEqual(token, expected);
}

function mapRow(row: BrandedEmailRow): BrandedEmailRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    brandedDomain: row.branded_domain,
    fromAddress: row.from_address,
    toAddress: row.to_address,
    subject: row.subject,
    dkimSelector: row.dkim_selector,
    mtaStsMode: row.mta_sts_mode as MtaStsMode,
    replyPipeToken: row.reply_pipe_token,
    enqueueLatencyMs: row.enqueue_latency_ms,
    status: row.status as DeliveryStatus,
    auditChecksum: row.audit_checksum,
    deliveryHmac: row.delivery_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'branded_domain',
  'from_address',
  'to_address',
  'subject',
  'dkim_selector',
  'mta_sts_mode',
  'reply_pipe_token',
  'enqueue_latency_ms',
  'status',
  'audit_checksum',
  'delivery_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class BrandedEmailRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('BrandedEmailRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    deliveryId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f26_comms_usage_ledger (id, tenant_id, delivery_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        deliveryId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateBrandedEmailInput,
    idempotencyKey?: string,
  ): Promise<{ record: BrandedEmailRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;
    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f26_comms_delivery_log
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<BrandedEmailRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const status: DeliveryStatus = 'queued';
    const replyPipeToken = await signReplyPipeToken(tenantId, id, this.signingSecret);
    const enqueueLatencyMs = Math.max(0, Date.now() - startedAt);

    const payload = `${tenantId}:${id}:${input.brandedDomain}:${input.fromAddress}:${input.toAddress}:${input.subject}:${input.dkimSelector}:${input.mtaStsMode}:${replyPipeToken}:${status}:1`;
    const auditChecksum = await sha256Hex(payload);
    const deliveryHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f26_comms_delivery_log (${SELECT_COLS})
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.brandedDomain,
        input.fromAddress,
        input.toAddress,
        input.subject,
        input.dkimSelector,
        input.mtaStsMode,
        replyPipeToken,
        enqueueLatencyMs,
        status,
        auditChecksum,
        deliveryHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs);
    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created branded email delivery record.');
    }
    return { record: created, replayed: false, latencyMs };
  }

  async list(tenantId: string, limit = 50): Promise<BrandedEmailRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f26_comms_delivery_log
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<BrandedEmailRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<BrandedEmailRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f26_comms_delivery_log
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<BrandedEmailRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateBrandedEmailInput,
  ): Promise<BrandedEmailRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new BrandedEmailNotFoundError(`Delivery record ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new BrandedEmailConflictError(
        `Version conflict on delivery record ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextMtaStsMode = input.mtaStsMode ?? existing.mtaStsMode;
    const nextSubject = input.subject ?? existing.subject;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const payload = `${tenantId}:${id}:${existing.brandedDomain}:${existing.fromAddress}:${existing.toAddress}:${nextSubject}:${existing.dkimSelector}:${nextMtaStsMode}:${existing.replyPipeToken}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const deliveryHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f26_comms_delivery_log
         SET subject = ?, mta_sts_mode = ?, status = ?,
             audit_checksum = ?, delivery_hmac = ?, version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextSubject,
        nextMtaStsMode,
        nextStatus,
        auditChecksum,
        deliveryHmac,
        nextVersion,
        nowIso,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new BrandedEmailConflictError(`Concurrent modification detected on delivery record ${id}.`);
    }

    await this.appendLedger(tenantId, id, 'update', Date.now() - startedAt);
    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new BrandedEmailNotFoundError(`Delivery record ${id} disappeared after update.`);
    }
    return updated;
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f26_comms_delivery_log
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new BrandedEmailNotFoundError(`Delivery record ${id} not found for tenant ${tenantId}.`);
    }
    await this.appendLedger(tenantId, id, 'delete', Date.now() - startedAt);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f26_comms_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
