export type OtpExtractionStatus = 'extracted' | 'expired' | 'purged';
export type ExtractorMode = 'deterministic' | 'regex_fallback' | 'ai_hint';

export interface CreateOtpExtractionInput {
  idempotencyKey: string;
  mailboxAddress: string;
  rawText: string;
  ttlSeconds: number;
  extractorMode: ExtractorMode;
}

export interface UpdateOtpExtractionInput {
  expectedVersion: number;
  otpCode?: string | null;
  magicLinkUrl?: string | null;
  status?: OtpExtractionStatus;
}

export interface OtpExtractionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  mailboxAddress: string;
  otpCode: string | null;
  magicLinkUrl: string | null;
  confidenceBps: number;
  extractorMode: ExtractorMode;
  ttlSeconds: number;
  expiresAt: string;
  status: OtpExtractionStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface OtpExtractorUsageSummary {
  tenantId: string;
  totalExtractions: number;
  totalOtpsFound: number;
  updatedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly OtpExtractionStatus[] = ['extracted', 'expired', 'purged'];
const VALID_EXTRACTOR_MODES: readonly ExtractorMode[] = [
  'deterministic',
  'regex_fallback',
  'ai_hint',
];

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_CODE_RE = /^\d{4,8}$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function validateCreateOtpExtractionInput(
  input: unknown,
): ValidationResult<CreateOtpExtractionInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  const idempotencyKey =
    typeof input.idempotencyKey === 'string' ? input.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    errors.push('idempotencyKey must be a string between 4 and 128 characters.');
  }

  const mailboxAddress =
    typeof input.mailboxAddress === 'string' ? input.mailboxAddress.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(mailboxAddress)) {
    errors.push('mailboxAddress must be a valid email address.');
  }

  const rawText = typeof input.rawText === 'string' ? input.rawText : '';
  if (rawText.trim().length === 0) {
    errors.push('rawText must be a non-empty string.');
  }

  let ttlSeconds = 300;
  if (input.ttlSeconds !== undefined) {
    if (
      typeof input.ttlSeconds !== 'number' ||
      !Number.isInteger(input.ttlSeconds) ||
      input.ttlSeconds < 30 ||
      input.ttlSeconds > 3600
    ) {
      errors.push('ttlSeconds must be an integer between 30 and 3600.');
    } else {
      ttlSeconds = input.ttlSeconds;
    }
  }

  let extractorMode: ExtractorMode = 'deterministic';
  if (input.extractorMode !== undefined) {
    if (
      typeof input.extractorMode !== 'string' ||
      !VALID_EXTRACTOR_MODES.includes(input.extractorMode as ExtractorMode)
    ) {
      errors.push(`extractorMode must be one of: ${VALID_EXTRACTOR_MODES.join(', ')}.`);
    } else {
      extractorMode = input.extractorMode as ExtractorMode;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      mailboxAddress,
      rawText,
      ttlSeconds,
      extractorMode,
    },
  };
}

export function validateUpdateOtpExtractionInput(
  input: unknown,
): ValidationResult<UpdateOtpExtractionInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  if (
    typeof input.expectedVersion !== 'number' ||
    !Number.isInteger(input.expectedVersion) ||
    input.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let otpCode: string | null | undefined;
  if (input.otpCode !== undefined) {
    if (input.otpCode === null) {
      otpCode = null;
    } else if (typeof input.otpCode !== 'string' || !OTP_CODE_RE.test(input.otpCode.trim())) {
      errors.push('otpCode must be a 4 to 8 digit numeric string or null.');
    } else {
      otpCode = input.otpCode.trim();
    }
  }

  let magicLinkUrl: string | null | undefined;
  if (input.magicLinkUrl !== undefined) {
    if (input.magicLinkUrl === null) {
      magicLinkUrl = null;
    } else if (
      typeof input.magicLinkUrl !== 'string' ||
      !isValidHttpsUrl(input.magicLinkUrl.trim())
    ) {
      errors.push('magicLinkUrl must be a valid HTTPS URL or null.');
    } else {
      magicLinkUrl = input.magicLinkUrl.trim();
    }
  }

  let status: OtpExtractionStatus | undefined;
  if (input.status !== undefined) {
    if (
      typeof input.status !== 'string' ||
      !VALID_STATUSES.includes(input.status as OtpExtractionStatus)
    ) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = input.status as OtpExtractionStatus;
    }
  }

  if (otpCode === undefined && magicLinkUrl === undefined && status === undefined) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: input.expectedVersion as number,
      ...(otpCode !== undefined ? { otpCode } : {}),
      ...(magicLinkUrl !== undefined ? { magicLinkUrl } : {}),
      ...(status !== undefined ? { status } : {}),
    },
  };
}
