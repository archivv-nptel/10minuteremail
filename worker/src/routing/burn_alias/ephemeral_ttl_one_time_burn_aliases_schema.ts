export type BurnAliasStatus = 'active' | 'burned' | 'expired';

export interface BurnAliasRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  aliasAddress: string;
  ttlSeconds: number;
  maxMessages: number;
  receivedCount: number;
  expiresAtMs: number;
  graceExtendedCount: number;
  status: BurnAliasStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateBurnAliasInput {
  idempotencyKey: string;
  aliasPrefix: string;
  ttlSeconds?: number;
  maxMessages?: number;
}

export interface UpdateBurnAliasInput {
  extendGraceMinutes?: number;
  status?: BurnAliasStatus;
  expectedVersion: number;
}

export interface ConsumeBurnAliasResult {
  accepted: boolean;
  reason: string;
  record: BurnAliasRecord;
}

export interface BurnAliasUsageSummary {
  tenantId: string;
  totalAliasesMinted: number;
  totalAliasesBurned: number;
  totalHardRejects: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const ALIAS_PREFIX_RE = /^[a-z0-9-]+$/i;
const VALID_STATUSES = new Set<BurnAliasStatus>(['active', 'burned', 'expired']);

export function validateCreateBurnAliasInput(input: unknown): ValidationOutcome<CreateBurnAliasInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }
  const aliasPrefix = typeof obj.aliasPrefix === 'string' ? obj.aliasPrefix.trim().toLowerCase() : '';
  if (aliasPrefix.length < 2 || aliasPrefix.length > 48 || !ALIAS_PREFIX_RE.test(aliasPrefix)) {
    return {
      ok: false,
      code: 'INVALID_ALIAS_PREFIX',
      message: 'aliasPrefix must be 2-48 alphanumeric or dash characters.',
    };
  }
  let ttlSeconds = 600;
  if (obj.ttlSeconds !== undefined) {
    if (
      typeof obj.ttlSeconds !== 'number' ||
      !Number.isInteger(obj.ttlSeconds) ||
      obj.ttlSeconds < 60 ||
      obj.ttlSeconds > 86400
    ) {
      return { ok: false, code: 'INVALID_TTL', message: 'ttlSeconds must be an integer between 60 and 86400.' };
    }
    ttlSeconds = obj.ttlSeconds;
  }
  let maxMessages = 1;
  if (obj.maxMessages !== undefined) {
    if (
      typeof obj.maxMessages !== 'number' ||
      !Number.isInteger(obj.maxMessages) ||
      obj.maxMessages < 1 ||
      obj.maxMessages > 50
    ) {
      return { ok: false, code: 'INVALID_MAX_MESSAGES', message: 'maxMessages must be an integer between 1 and 50.' };
    }
    maxMessages = obj.maxMessages;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      aliasPrefix,
      ttlSeconds,
      maxMessages,
    },
  };
}

export function validateUpdateBurnAliasInput(input: unknown): ValidationOutcome<UpdateBurnAliasInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateBurnAliasInput = { expectedVersion };
  if (obj.extendGraceMinutes !== undefined) {
    if (
      typeof obj.extendGraceMinutes !== 'number' ||
      !Number.isInteger(obj.extendGraceMinutes) ||
      obj.extendGraceMinutes < 1 ||
      obj.extendGraceMinutes > 15
    ) {
      return {
        ok: false,
        code: 'INVALID_GRACE_EXTENSION',
        message: 'extendGraceMinutes must be an integer between 1 and 15.',
      };
    }
    out.extendGraceMinutes = obj.extendGraceMinutes;
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as BurnAliasStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be active, burned, or expired.' };
    }
    out.status = obj.status as BurnAliasStatus;
  }
  return { ok: true, value: out };
}
