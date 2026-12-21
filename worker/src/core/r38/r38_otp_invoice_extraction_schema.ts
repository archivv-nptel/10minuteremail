/**
 * Feature R25-F03: R38 Structured OTP/Invoice Extraction
 * Layer 1 & 2: Domain constants, typed models, and strict input validators.
 */

export const R25_F03_FEATURE_ID = 'R25-F03' as const;
export const R25_F03_ROUTE_BASE =
  '/api/v2/10minuteremail/r38-structured-otp-invoice-extraction' as const;
export const R25_F03_CLOUDEVENT_TYPE =
  'com.aether.r25.r38_structured_otp_invoice_extraction.v1' as const;

export type ExtractionStorageMode = 'd1' | 'local_fallback';

export interface ExtractionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  mailboxId: string;
  otpCode: string | null;
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  lamportClock: number;
  confidence: number;
  version: number;
  auditChecksum: string;
  payloadDigest: string;
  createdAt: string;
  updatedAt: string;
}

export interface ExtractionUsageSnapshot {
  tenantId: string;
  totalExtractions: number;
  updatedAt: string;
}

export interface CreateExtractionRequest {
  mailboxId: string;
  subject: string;
  bodyText: string;
  idempotencyKey: string;
  lamportClock?: number;
  tenantId?: string;
}

export interface UpdateExtractionRequest {
  expectedVersion: number;
  otpCode?: string | null;
  invoiceNumber?: string | null;
  invoiceTotalCents?: number | null;
  currency?: string | null;
  lamportClock?: number;
  tenantId?: string;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | {
      ok: false;
      code: 'VALIDATION_ERROR';
      message: string;
      details: string[];
    };

const MAX_MAILBOX_ID_LEN = 128;
const MAX_IDEMPOTENCY_KEY_LEN = 128;
const MAX_SUBJECT_LEN = 512;
const MAX_BODY_TEXT_LEN = 100_000;
const MAX_INVOICE_NUMBER_LEN = 64;
const ISO_CURRENCY_RE = /^[A-Z]{3}$/;
const OTP_VALUE_RE = /^[A-Za-z0-9]{4,16}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonNegativeSafeInt(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

export function validateCreateExtractionRequest(
  input: unknown,
  headerIdempotencyKey?: string | null,
): ValidationResult<CreateExtractionRequest> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Request body must be a JSON object.',
      details: ['body: expected JSON object'],
    };
  }

  const details: string[] = [];

  const rawMailboxId =
    typeof input.mailboxId === 'string' ? input.mailboxId.trim() : '';
  if (rawMailboxId.length === 0 || rawMailboxId.length > MAX_MAILBOX_ID_LEN) {
    details.push(`mailboxId: required non-empty string (max ${MAX_MAILBOX_ID_LEN} chars)`);
  }

  const rawSubject =
    input.subject === undefined
      ? ''
      : typeof input.subject === 'string'
        ? input.subject.trim()
        : null;
  if (rawSubject === null || rawSubject.length > MAX_SUBJECT_LEN) {
    details.push(`subject: must be a string (max ${MAX_SUBJECT_LEN} chars)`);
  }

  const rawBodyText =
    typeof input.bodyText === 'string' ? input.bodyText.trim() : '';
  if (rawBodyText.length === 0) {
    details.push('bodyText: required non-empty string');
  } else if (rawBodyText.length > MAX_BODY_TEXT_LEN) {
    details.push(`bodyText: exceeds max length of ${MAX_BODY_TEXT_LEN} chars`);
  }

  const headerKey =
    typeof headerIdempotencyKey === 'string' ? headerIdempotencyKey.trim() : '';
  const bodyKey =
    typeof input.idempotencyKey === 'string' ? input.idempotencyKey.trim() : '';
  if (headerKey && bodyKey && headerKey !== bodyKey) {
    details.push('Idempotency-Key header and body idempotencyKey must match when both are provided');
  }
  const resolvedIdempotencyKey = headerKey.length > 0 ? headerKey : bodyKey;
  if (
    resolvedIdempotencyKey.length === 0 ||
    resolvedIdempotencyKey.length > MAX_IDEMPOTENCY_KEY_LEN
  ) {
    details.push(
      `idempotencyKey: required via Idempotency-Key header or body (max ${MAX_IDEMPOTENCY_KEY_LEN} chars)`,
    );
  }

  let lamportClock: number | undefined;
  if (input.lamportClock !== undefined) {
    if (!isNonNegativeSafeInt(input.lamportClock)) {
      details.push('lamportClock: must be a non-negative safe integer');
    } else {
      lamportClock = input.lamportClock;
    }
  }

  let tenantId: string | undefined;
  if (input.tenantId !== undefined) {
    if (typeof input.tenantId !== 'string' || input.tenantId.trim().length === 0) {
      details.push('tenantId: must be a non-empty string when provided');
    } else {
      tenantId = input.tenantId.trim();
    }
  }

  if (details.length > 0) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Invalid extraction creation payload.',
      details,
    };
  }

  return {
    ok: true,
    value: {
      mailboxId: rawMailboxId,
      subject: rawSubject ?? '',
      bodyText: rawBodyText,
      idempotencyKey: resolvedIdempotencyKey,
      lamportClock,
      tenantId,
    },
  };
}

export function validateUpdateExtractionRequest(
  input: unknown,
): ValidationResult<UpdateExtractionRequest> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Request body must be a JSON object.',
      details: ['body: expected JSON object'],
    };
  }

  const details: string[] = [];

  if (
    typeof input.expectedVersion !== 'number' ||
    !Number.isInteger(input.expectedVersion) ||
    input.expectedVersion < 1
  ) {
    details.push('expectedVersion: required integer >= 1');
  }

  let otpCode: string | null | undefined;
  if (input.otpCode !== undefined) {
    if (input.otpCode === null) {
      otpCode = null;
    } else if (typeof input.otpCode === 'string') {
      const trimmed = input.otpCode.trim();
      if (!OTP_VALUE_RE.test(trimmed)) {
        details.push('otpCode: must be 4-16 alphanumeric characters or null');
      } else {
        otpCode = trimmed;
      }
    } else {
      details.push('otpCode: must be a string or null');
    }
  }

  let invoiceNumber: string | null | undefined;
  if (input.invoiceNumber !== undefined) {
    if (input.invoiceNumber === null) {
      invoiceNumber = null;
    } else if (typeof input.invoiceNumber === 'string') {
      const trimmed = input.invoiceNumber.trim();
      if (trimmed.length === 0 || trimmed.length > MAX_INVOICE_NUMBER_LEN) {
        details.push(
          `invoiceNumber: must be 1-${MAX_INVOICE_NUMBER_LEN} characters or null`,
        );
      } else {
        invoiceNumber = trimmed;
      }
    } else {
      details.push('invoiceNumber: must be a string or null');
    }
  }

  let invoiceTotalCents: number | null | undefined;
  if (input.invoiceTotalCents !== undefined) {
    if (input.invoiceTotalCents === null) {
      invoiceTotalCents = null;
    } else if (isNonNegativeSafeInt(input.invoiceTotalCents)) {
      invoiceTotalCents = input.invoiceTotalCents;
    } else {
      details.push('invoiceTotalCents: must be a non-negative integer or null');
    }
  }

  let currency: string | null | undefined;
  if (input.currency !== undefined) {
    if (input.currency === null) {
      currency = null;
    } else if (typeof input.currency === 'string') {
      const normalized = input.currency.trim().toUpperCase();
      if (!ISO_CURRENCY_RE.test(normalized)) {
        details.push('currency: must be a 3-letter ISO currency code or null');
      } else {
        currency = normalized;
      }
    } else {
      details.push('currency: must be a 3-letter ISO string or null');
    }
  }

  let lamportClock: number | undefined;
  if (input.lamportClock !== undefined) {
    if (!isNonNegativeSafeInt(input.lamportClock)) {
      details.push('lamportClock: must be a non-negative safe integer');
    } else {
      lamportClock = input.lamportClock;
    }
  }

  let tenantId: string | undefined;
  if (input.tenantId !== undefined) {
    if (typeof input.tenantId !== 'string' || input.tenantId.trim().length === 0) {
      details.push('tenantId: must be a non-empty string when provided');
    } else {
      tenantId = input.tenantId.trim();
    }
  }

  if (details.length > 0) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Invalid extraction update payload.',
      details,
    };
  }

  return {
    ok: true,
    value: {
      expectedVersion: input.expectedVersion as number,
      otpCode,
      invoiceNumber,
      invoiceTotalCents,
      currency,
      lamportClock,
      tenantId,
    },
  };
}
