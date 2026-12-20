/**
 * Feature R25-F02: Rust WASM MIME & S/MIME Parser v2 — Schema & Validators
 * Part of #1 (R25-F02)
 */

export const R25_F02_FEATURE_ID = 'R25-F02' as const;
export const R25_F02_ROUTE_BASE =
  '/api/v2/10minuteremail/rust-wasm-mime-s-mime-parser-v2' as const;
export const R25_F02_CLOUDEVENT_TYPE =
  'com.aether.r25.rust_wasm_mime_s_mime_parser_v2.v1' as const;

export const R25_F02_MAX_RAW_MIME_BYTES = 1_048_576; // 1 MiB bounded streaming ceiling

export interface ParsedMimePart {
  partIndex: number;
  contentType: string;
  transferEncoding: string;
  filename: string | null;
  byteSize: number;
  sha256Hex: string;
  textPreview: string;
}

export interface SmimeVerificationSummary {
  signed: boolean;
  verified: boolean;
  algorithm: string | null;
  signerHint: string | null;
  reason: string;
}

export interface MimeParseJobRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  subject: string;
  sender: string;
  partCount: number;
  attachmentCount: number;
  parts: ParsedMimePart[];
  smime: SmimeVerificationSummary;
  contentSha256: string;
  status: 'completed' | 'quarantined' | 'archived';
  version: number;
  auditChecksum: string;
  cacheHit: boolean;
  serverLatencyMs: number;
  createdAt: string;
  updatedAt: string;
}

export interface MimeUsageRecord {
  tenantId: string;
  totalParsedMessages: number;
  totalBytesProcessed: number;
  updatedAt: string;
}

export interface ParseMimeInput {
  idempotencyKey: string;
  rawMime: string;
  smimeDetachedHmacHex?: string;
}

export interface UpdateMimeJobInput {
  expectedVersion: number;
  status: 'completed' | 'quarantined' | 'archived';
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<string>(['completed', 'quarantined', 'archived']);

export function validateParseMimeInput(input: unknown): ValidationOutcome<ParseMimeInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_INPUT',
      message: 'Request body must be a JSON object.',
    };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey =
    typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'OWN18_INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be a string between 4 and 128 characters.',
    };
  }
  const rawMime = typeof obj.rawMime === 'string' ? obj.rawMime : '';
  if (rawMime.trim().length === 0) {
    return {
      ok: false,
      code: 'OWN18_EMPTY_MIME',
      message: 'rawMime must be a non-empty RFC 5322 / MIME string.',
    };
  }
  const byteLen = new TextEncoder().encode(rawMime).byteLength;
  if (byteLen > R25_F02_MAX_RAW_MIME_BYTES) {
    return {
      ok: false,
      code: 'OWN18_MIME_TOO_LARGE',
      message: `rawMime exceeds max ceiling of ${String(R25_F02_MAX_RAW_MIME_BYTES)} bytes.`,
    };
  }
  const smimeDetachedHmacHex =
    typeof obj.smimeDetachedHmacHex === 'string' &&
    obj.smimeDetachedHmacHex.trim().length > 0
      ? obj.smimeDetachedHmacHex.trim().toLowerCase()
      : undefined;

  return {
    ok: true,
    value: {
      idempotencyKey,
      rawMime,
      smimeDetachedHmacHex,
    },
  };
}

export function validateUpdateMimeJobInput(
  input: unknown,
): ValidationOutcome<UpdateMimeJobInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_INPUT',
      message: 'Update body must be a JSON object.',
    };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (
    typeof expectedVersion !== 'number' ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'OWN18_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }
  const status = typeof obj.status === 'string' ? obj.status : '';
  if (!VALID_STATUSES.has(status)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_STATUS',
      message: 'status must be one of completed, quarantined, or archived.',
    };
  }
  return {
    ok: true,
    value: {
      expectedVersion,
      status: status as 'completed' | 'quarantined' | 'archived',
    },
  };
}
