export type S3StreamStatus = 'streamed' | 'spooled_encrypted' | 'failed';

export interface S3StreamRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  peakRamMb: number;
  s3Bucket: string;
  s3ObjectKey: string;
  kmsKeyId: string;
  sseEncrypted: boolean;
  status: S3StreamStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateS3StreamInput {
  idempotencyKey: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  s3Bucket: string;
  kmsKeyId: string;
  s3Healthy: boolean;
}

export interface UpdateS3StreamInput {
  status?: S3StreamStatus;
  retryS3Healthy?: boolean;
  expectedVersion: number;
}

export interface S3StreamUsageSummary {
  tenantId: string;
  totalAttachmentsStreamed: number;
  totalBytesStreamed: number;
  totalSpooledFallbacks: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const MAX_ATTACHMENT_BYTES = 104857600; // 100 MiB
const DEFAULT_KMS_KEY_ID = 'kms-default-sse';
const VALID_STATUSES = new Set<S3StreamStatus>(['streamed', 'spooled_encrypted', 'failed']);

export function validateCreateS3StreamInput(
  input: unknown,
): ValidationOutcome<CreateS3StreamInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const fileName = typeof obj.fileName === 'string' ? obj.fileName.trim() : '';
  if (fileName.length < 1 || fileName.length > 255) {
    return { ok: false, code: 'INVALID_FILE_NAME', message: 'fileName must be 1-255 characters.' };
  }

  const mimeType = typeof obj.mimeType === 'string' ? obj.mimeType.trim() : '';
  if (mimeType.length < 3 || mimeType.length > 128) {
    return { ok: false, code: 'INVALID_MIME_TYPE', message: 'mimeType must be 3-128 characters.' };
  }

  const sizeBytes = obj.sizeBytes;
  if (
    typeof sizeBytes !== 'number' ||
    !Number.isInteger(sizeBytes) ||
    sizeBytes < 1 ||
    sizeBytes > MAX_ATTACHMENT_BYTES
  ) {
    return {
      ok: false,
      code: 'INVALID_SIZE_BYTES',
      message: `sizeBytes must be an integer between 1 and ${MAX_ATTACHMENT_BYTES}.`,
    };
  }

  const s3Bucket = typeof obj.s3Bucket === 'string' ? obj.s3Bucket.trim() : '';
  if (s3Bucket.length < 3 || s3Bucket.length > 63) {
    return { ok: false, code: 'INVALID_S3_BUCKET', message: 's3Bucket must be 3-63 characters.' };
  }

  let kmsKeyId = DEFAULT_KMS_KEY_ID;
  if (obj.kmsKeyId !== undefined) {
    if (typeof obj.kmsKeyId !== 'string' || obj.kmsKeyId.trim().length < 1) {
      return {
        ok: false,
        code: 'INVALID_KMS_KEY_ID',
        message: 'kmsKeyId must be a non-empty string when provided.',
      };
    }
    kmsKeyId = obj.kmsKeyId.trim();
  }

  let s3Healthy = true;
  if (obj.s3Healthy !== undefined) {
    if (typeof obj.s3Healthy !== 'boolean') {
      return { ok: false, code: 'INVALID_S3_HEALTHY', message: 's3Healthy must be a boolean.' };
    }
    s3Healthy = obj.s3Healthy;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      fileName,
      mimeType,
      sizeBytes,
      s3Bucket,
      kmsKeyId,
      s3Healthy,
    },
  };
}

export function validateUpdateS3StreamInput(
  input: unknown,
): ValidationOutcome<UpdateS3StreamInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateS3StreamInput = { expectedVersion };

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as S3StreamStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be streamed, spooled_encrypted, or failed.',
      };
    }
    out.status = obj.status as S3StreamStatus;
  }

  if (obj.retryS3Healthy !== undefined) {
    if (typeof obj.retryS3Healthy !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_RETRY_FLAG',
        message: 'retryS3Healthy must be a boolean.',
      };
    }
    out.retryS3Healthy = obj.retryS3Healthy;
  }

  return { ok: true, value: out };
}
