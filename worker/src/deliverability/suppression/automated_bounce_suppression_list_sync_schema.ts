export type BounceClass = 'hard' | 'soft' | 'complaint';
export type SuppressionStatus = 'suppressed' | 'watching' | 'released';

export interface SuppressionEntryRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  recipientEmail: string;
  recipientSha256: string;
  bounceClass: BounceClass;
  dsnCode: string;
  reason: string;
  softStrikeCount: number;
  status: SuppressionStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSuppressionEntryInput {
  idempotencyKey: string;
  recipientEmail: string;
  bounceClass: BounceClass;
  dsnCode: string;
  reason: string;
}

export interface UpdateSuppressionEntryInput {
  status?: SuppressionStatus;
  softStrikeCount?: number;
  expectedVersion: number;
}

export interface SuppressionUsageSummary {
  tenantId: string;
  totalBouncesIngested: number;
  totalSuppressed: number;
  totalReleased: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_BOUNCE_CLASSES = new Set<BounceClass>(['hard', 'soft', 'complaint']);
const VALID_STATUSES = new Set<SuppressionStatus>(['suppressed', 'watching', 'released']);

export function validateCreateSuppressionEntryInput(
  input: unknown,
): ValidationOutcome<CreateSuppressionEntryInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const recipientEmail = typeof obj.recipientEmail === 'string' ? obj.recipientEmail.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(recipientEmail)) {
    return { ok: false, code: 'INVALID_RECIPIENT_EMAIL', message: 'A valid recipientEmail address is required.' };
  }

  const rawBounceClass = typeof obj.bounceClass === 'string' ? obj.bounceClass.trim().toLowerCase() : '';
  if (!VALID_BOUNCE_CLASSES.has(rawBounceClass as BounceClass)) {
    return { ok: false, code: 'INVALID_BOUNCE_CLASS', message: 'bounceClass must be hard, soft, or complaint.' };
  }
  const bounceClass = rawBounceClass as BounceClass;

  let dsnCode = '5.1.1';
  if (obj.dsnCode !== undefined) {
    if (typeof obj.dsnCode !== 'string' || obj.dsnCode.trim().length === 0 || obj.dsnCode.trim().length > 32) {
      return { ok: false, code: 'INVALID_DSN_CODE', message: 'dsnCode must be a non-empty string up to 32 characters.' };
    }
    dsnCode = obj.dsnCode.trim();
  }

  let reason = 'Mailbox rejected';
  if (obj.reason !== undefined) {
    if (typeof obj.reason !== 'string' || obj.reason.trim().length === 0 || obj.reason.trim().length > 500) {
      return { ok: false, code: 'INVALID_REASON', message: 'reason must be a non-empty string up to 500 characters.' };
    }
    reason = obj.reason.trim();
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      recipientEmail,
      bounceClass,
      dsnCode,
      reason,
    },
  };
}

export function validateUpdateSuppressionEntryInput(
  input: unknown,
): ValidationOutcome<UpdateSuppressionEntryInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateSuppressionEntryInput = { expectedVersion };

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as SuppressionStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be suppressed, watching, or released.' };
    }
    out.status = obj.status as SuppressionStatus;
  }

  if (obj.softStrikeCount !== undefined) {
    if (
      typeof obj.softStrikeCount !== 'number' ||
      !Number.isInteger(obj.softStrikeCount) ||
      obj.softStrikeCount < 0
    ) {
      return { ok: false, code: 'INVALID_SOFT_STRIKE_COUNT', message: 'softStrikeCount must be an integer >= 0.' };
    }
    out.softStrikeCount = obj.softStrikeCount;
  }

  return { ok: true, value: out };
}
