import type {
  CreateS3StreamInput,
  S3StreamRecord,
  S3StreamStatus,
  S3StreamUsageSummary,
  UpdateS3StreamInput,
} from './zero_copy_email_attachment_to_s3_streamer_schema.ts';

export class S3StreamNotFoundError extends Error {
  constructor(id: string) {
    super(`S3 stream record not found: ${id}`);
    this.name = 'S3StreamNotFoundError';
  }
}

export class S3StreamConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'S3StreamConflictError';
  }
}

interface S3StreamRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  file_name: string;
  mime_type: string;
  size_bytes: number;
  peak_ram_mb: number;
  s3_bucket: string;
  s3_object_key: string;
  kms_key_id: string;
  sse_encrypted: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: S3StreamRow): S3StreamRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    fileName: row.file_name,
    mimeType: row.mime_type,
    sizeBytes: Number(row.size_bytes),
    peakRamMb: Number(row.peak_ram_mb),
    s3Bucket: row.s3_bucket,
    s3ObjectKey: row.s3_object_key,
    kmsKeyId: row.kms_key_id,
    sseEncrypted: Boolean(row.sse_encrypted),
    status: row.status as S3StreamStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class S3AttachmentStreamerRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateS3StreamInput,
  ): Promise<{ record: S3StreamRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f67_s3_streams
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<S3StreamRow>();

    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `s3s_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const peakRamMb = Math.min(15, Math.max(1, Math.ceil(input.sizeBytes / (10 * 1024 * 1024))));
    const status: S3StreamStatus = input.s3Healthy ? 'streamed' : 'spooled_encrypted';
    const spooledIncrement = status === 'spooled_encrypted' ? 1 : 0;

    const objectKeyHash = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.s3Bucket}|${input.fileName}|${input.sizeBytes}`,
    );
    const safeFileName = input.fileName.replace(/[^a-zA-Z0-9._-]/g, '_');
    const s3ObjectKey = `attachments/${tenantId}/${objectKeyHash.slice(0, 24)}/${safeFileName}`;

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.fileName}|${input.sizeBytes}|${peakRamMb}|${input.s3Bucket}|${s3ObjectKey}|${input.kmsKeyId}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f67_s3_streams
           (id, tenant_id, idempotency_key, file_name, mime_type, size_bytes,
            peak_ram_mb, s3_bucket, s3_object_key, kms_key_id, sse_encrypted,
            status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, 1, ?12, ?13, ?13)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.fileName,
        input.mimeType,
        input.sizeBytes,
        peakRamMb,
        input.s3Bucket,
        s3ObjectKey,
        input.kmsKeyId,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f67_usage
           (tenant_id, total_attachments_streamed, total_bytes_streamed, total_spooled_fallbacks, updated_at)
         VALUES (?1, 1, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_attachments_streamed = total_attachments_streamed + 1,
           total_bytes_streamed = total_bytes_streamed + excluded.total_bytes_streamed,
           total_spooled_fallbacks = total_spooled_fallbacks + excluded.total_spooled_fallbacks,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, input.sizeBytes, spooledIncrement, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<S3StreamRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f67_s3_streams
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<S3StreamRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<S3StreamRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f67_s3_streams
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<S3StreamRow>();
    if (!row) throw new S3StreamNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateS3StreamInput,
  ): Promise<S3StreamRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new S3StreamConflictError(
        `Version conflict for S3 stream ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    let nextStatus: S3StreamStatus = input.status ?? existing.status;
    if (input.retryS3Healthy === true && existing.status === 'spooled_encrypted') {
      nextStatus = 'streamed';
    }

    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.s3ObjectKey}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f67_s3_streams
            SET status = ?1,
                version = ?2,
                audit_checksum = ?3,
                updated_at = ?4
          WHERE tenant_id = ?5 AND id = ?6 AND version = ?7`,
      )
      .bind(nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new S3StreamConflictError(`Concurrent modification detected for S3 stream ${id}.`);
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f67_s3_streams WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new S3StreamNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<S3StreamUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_attachments_streamed, total_bytes_streamed, total_spooled_fallbacks, updated_at
           FROM prod_r25_f67_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_attachments_streamed: number;
        total_bytes_streamed: number;
        total_spooled_fallbacks: number;
        updated_at: string;
      }>();

    return {
      tenantId,
      totalAttachmentsStreamed: Number(row?.total_attachments_streamed ?? 0),
      totalBytesStreamed: Number(row?.total_bytes_streamed ?? 0),
      totalSpooledFallbacks: Number(row?.total_spooled_fallbacks ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
