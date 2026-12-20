export type CiFramework = 'playwright' | 'cypress' | 'vitest' | 'jest' | 'custom';
export type CiInboxStatus = 'ready' | 'matched' | 'purged' | 'expired';

export interface CiInboxRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  runId: string;
  framework: CiFramework;
  inboxAddress: string;
  filterSubject: string | null;
  waitTimeoutMs: number;
  autoPurge: boolean;
  matchedCount: number;
  status: CiInboxStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateCiInboxInput {
  idempotencyKey: string;
  runId: string;
  framework?: CiFramework;
  inboxAddress?: string;
  filterSubject?: string | null;
  waitTimeoutMs?: number;
  autoPurge?: boolean;
}

export interface UpdateCiInboxInput {
  filterSubject?: string | null;
  waitTimeoutMs?: number;
  autoPurge?: boolean;
  status?: CiInboxStatus;
  expectedVersion: number;
}

export interface CiInboxUsageSummary {
  tenantId: string;
  totalInboxesCreated: number;
  totalMessagesMatched: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_FRAMEWORKS = new Set<CiFramework>(['playwright', 'cypress', 'vitest', 'jest', 'custom']);
const VALID_STATUSES = new Set<CiInboxStatus>(['ready', 'matched', 'purged', 'expired']);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateCreateCiInboxInput(input: unknown): ValidationOutcome<CreateCiInboxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }
  const runId = typeof obj.runId === 'string' ? obj.runId.trim() : '';
  if (runId.length < 2 || runId.length > 128) {
    return { ok: false, code: 'INVALID_RUN_ID', message: 'runId must be 2-128 characters.' };
  }
  const rawFramework = typeof obj.framework === 'string' ? obj.framework.trim() : 'playwright';
  if (!VALID_FRAMEWORKS.has(rawFramework as CiFramework)) {
    return { ok: false, code: 'INVALID_FRAMEWORK', message: 'framework must be playwright, cypress, vitest, jest, or custom.' };
  }
  let inboxAddress: string | undefined;
  if (obj.inboxAddress !== undefined && obj.inboxAddress !== null && obj.inboxAddress !== '') {
    if (typeof obj.inboxAddress !== 'string' || !EMAIL_RE.test(obj.inboxAddress.trim())) {
      return { ok: false, code: 'INVALID_INBOX_ADDRESS', message: 'inboxAddress must be a valid email address.' };
    }
    inboxAddress = obj.inboxAddress.trim().toLowerCase();
  }
  const filterSubject =
    typeof obj.filterSubject === 'string' && obj.filterSubject.trim().length > 0
      ? obj.filterSubject.trim().slice(0, 200)
      : null;
  const waitTimeoutMs =
    typeof obj.waitTimeoutMs === 'number' && Number.isFinite(obj.waitTimeoutMs)
      ? Math.trunc(obj.waitTimeoutMs)
      : 15000;
  if (waitTimeoutMs < 500 || waitTimeoutMs > 120000) {
    return { ok: false, code: 'INVALID_TIMEOUT', message: 'waitTimeoutMs must be between 500 and 120000.' };
  }
  const autoPurge = obj.autoPurge === undefined ? true : Boolean(obj.autoPurge);

  return {
    ok: true,
    value: {
      idempotencyKey,
      runId,
      framework: rawFramework as CiFramework,
      inboxAddress,
      filterSubject,
      waitTimeoutMs,
      autoPurge,
    },
  };
}

export function validateUpdateCiInboxInput(input: unknown): ValidationOutcome<UpdateCiInboxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateCiInboxInput = { expectedVersion };
  if (obj.filterSubject !== undefined) {
    if (obj.filterSubject === null || obj.filterSubject === '') {
      out.filterSubject = null;
    } else if (typeof obj.filterSubject === 'string') {
      out.filterSubject = obj.filterSubject.trim().slice(0, 200);
    } else {
      return { ok: false, code: 'INVALID_FILTER_SUBJECT', message: 'filterSubject must be a string or null.' };
    }
  }
  if (obj.waitTimeoutMs !== undefined) {
    if (typeof obj.waitTimeoutMs !== 'number' || !Number.isFinite(obj.waitTimeoutMs) || obj.waitTimeoutMs < 500 || obj.waitTimeoutMs > 120000) {
      return { ok: false, code: 'INVALID_TIMEOUT', message: 'waitTimeoutMs must be between 500 and 120000.' };
    }
    out.waitTimeoutMs = Math.trunc(obj.waitTimeoutMs);
  }
  if (obj.autoPurge !== undefined) {
    out.autoPurge = Boolean(obj.autoPurge);
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as CiInboxStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be ready, matched, purged, or expired.' };
    }
    out.status = obj.status as CiInboxStatus;
  }
  return { ok: true, value: out };
}
