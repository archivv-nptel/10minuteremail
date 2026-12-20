import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  S3AttachmentStreamerRepository,
  S3StreamConflictError,
  S3StreamNotFoundError,
} from './zero_copy_email_attachment_to_s3_streamer_adapter.ts';
import {
  validateCreateS3StreamInput,
  validateUpdateS3StreamInput,
} from './zero_copy_email_attachment_to_s3_streamer_schema.ts';

const R25_F67_DDL = `
CREATE TABLE IF NOT EXISTS prod_r25_f67_s3_streams (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  peak_ram_mb INTEGER NOT NULL,
  s3_bucket TEXT NOT NULL,
  s3_object_key TEXT NOT NULL,
  kms_key_id TEXT NOT NULL,
  sse_encrypted INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'streamed',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f67_tenant_status
  ON prod_r25_f67_s3_streams (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f67_usage (
  tenant_id TEXT PRIMARY KEY,
  total_attachments_streamed INTEGER NOT NULL DEFAULT 0,
  total_bytes_streamed INTEGER NOT NULL DEFAULT 0,
  total_spooled_fallbacks INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
`;

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(R25_F67_DDL);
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

describe('R25-F67 Zero-Copy Email-Attachment-to-S3 Streamer', () => {
  it('validates create defaults and rejects invalid payloads', () => {
    const valid = validateCreateS3StreamInput({
      idempotencyKey: 'idem-s3-valid-1',
      fileName: 'report.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 1024,
      s3Bucket: 'mail-attachments-prod',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.kmsKeyId, 'kms-default-sse');
      assert.equal(valid.value.s3Healthy, true);
    }

    assert.equal(
      validateCreateS3StreamInput({
        idempotencyKey: 'idem-s3-too-big',
        fileName: 'huge.zip',
        mimeType: 'application/zip',
        sizeBytes: 104857601,
        s3Bucket: 'mail-attachments-prod',
      }).ok,
      false,
    );
    assert.equal(validateUpdateS3StreamInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateS3StreamInput({ expectedVersion: 1, status: 'streamed', retryS3Healthy: true }).ok,
      true,
    );
  });

  it('enforces <16MB peak RAM invariant on a 50MB attachment', async () => {
    const repo = new S3AttachmentStreamerRepository(createTestD1());
    const fiftyMb = 50 * 1024 * 1024;
    const parsed = validateCreateS3StreamInput({
      idempotencyKey: 'idem-s3-50mb',
      fileName: 'archive-50mb.tar.gz',
      mimeType: 'application/gzip',
      sizeBytes: fiftyMb,
      s3Bucket: 'mail-attachments-prod',
    });
    assert.equal(parsed.ok, true);
    const { record, replayed } = await repo.create('tenant-a', parsed.value);
    assert.equal(replayed, false);
    assert.equal(record.sizeBytes, fiftyMb);
    assert.ok(record.peakRamMb < 16);
    assert.equal(record.peakRamMb, 5);
    assert.equal(record.status, 'streamed');
    assert.equal(record.sseEncrypted, true);
    assert.match(record.s3ObjectKey, /^attachments\/tenant-a\/[0-9a-f]{24}\/archive-50mb\.tar\.gz$/);
    assert.match(record.auditChecksum, /^[0-9a-f]{64}$/);
  });

  it('falls back to encrypted spool on S3 hiccup, promotes on retry, replays idempotently, isolates tenants, enforces 409, and keeps usage immutable on delete', async () => {
    const repo = new S3AttachmentStreamerRepository(createTestD1());
    const parsed = validateCreateS3StreamInput({
      idempotencyKey: 'idem-s3-hiccup-1',
      fileName: 'invoice-q4.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 12 * 1024 * 1024,
      s3Bucket: 'mail-attachments-prod',
      s3Healthy: false,
    });
    assert.equal(parsed.ok, true);

    const created = await repo.create('tenant-a', parsed.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'spooled_encrypted');
    assert.equal(created.record.sseEncrypted, true);

    const replay = await repo.create('tenant-a', parsed.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), S3StreamNotFoundError);
    assert.equal((await repo.list('tenant-b')).length, 0);

    const promoted = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      retryS3Healthy: true,
    });
    assert.equal(promoted.status, 'streamed');
    assert.equal(promoted.version, 2);

    await assert.rejects(
      () =>
        repo.update('tenant-a', created.record.id, {
          expectedVersion: 1,
          status: 'failed',
        }),
      S3StreamConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    await assert.rejects(() => repo.getById('tenant-a', created.record.id), S3StreamNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalAttachmentsStreamed, 1);
    assert.equal(usage.totalBytesStreamed, 12 * 1024 * 1024);
    assert.equal(usage.totalSpooledFallbacks, 1);
    assert.ok(usage.updatedAt !== null);
  });
});
