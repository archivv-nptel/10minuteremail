export type ReportScheduleStatus = 'active' | 'paused' | 'archived';

export interface CreateReportScheduleInput {
  dashboardSlug: string;
  scheduleCron: string;
  embedTtlSeconds: number;
  allowedFilters: string[];
  renderP95Ms?: number;
}

export interface UpdateReportScheduleInput {
  expectedVersion: number;
  scheduleCron?: string;
  embedTtlSeconds?: number;
  allowedFilters?: string[];
  renderP95Ms?: number;
  status?: ReportScheduleStatus;
}

export interface MintEmbedTokenInput {
  ttlSeconds: number;
}

export interface ReportScheduleRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  dashboardSlug: string;
  scheduleCron: string;
  embedTtlSeconds: number;
  allowedFilters: string[];
  lastEmbedTokenJti: string;
  lastEmbedTokenSha256: string;
  renderP95Ms: number;
  status: ReportScheduleStatus;
  auditChecksum: string;
  scheduleHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const REPORT_SCHEDULE_STATUSES: readonly ReportScheduleStatus[] = ['active', 'paused', 'archived'];
const SLUG_REGEX = /^[a-z0-9][a-z0-9-_]{1,63}$/;
const CRON_FIELD_REGEX = /^[\d*/,\-LW#?]+$/i;
const FILTER_KEY_REGEX = /^[a-zA-Z0-9_.:-]{1,64}$/;

const MIN_EMBED_TTL_SECONDS = 30;
const MAX_EMBED_TTL_SECONDS = 3600;
const DEFAULT_EMBED_TTL_SECONDS = 300;
const MAX_ALLOWED_FILTERS = 32;
const MAX_RENDER_P95_MS = 60_000;
const DEFAULT_RENDER_P95_MS = 110.0;

function isValidCron(expr: string): boolean {
  if (expr.length === 0 || expr.length > 64) {
    return false;
  }
  const fields = expr.split(/\s+/);
  if (fields.length !== 5) {
    return false;
  }
  return fields.every((field) => CRON_FIELD_REGEX.test(field));
}

function validateAllowedFilters(raw: unknown): ValidationResult<string[]> {
  if (!Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'allowedFilters must be an array of strings.' };
  }
  if (raw.length > MAX_ALLOWED_FILTERS) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `allowedFilters must contain at most ${MAX_ALLOWED_FILTERS} entries.`,
    };
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Each allowedFilters entry must be a string.' };
    }
    const trimmed = item.trim();
    if (!FILTER_KEY_REGEX.test(trimmed)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Each allowedFilters entry must be 1-64 chars matching [a-zA-Z0-9_.:-].',
      };
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }
  return { ok: true, value: normalized };
}

function validateTtlSeconds(raw: unknown): ValidationResult<number> {
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'embedTtlSeconds must be an integer.' };
  }
  if (raw < MIN_EMBED_TTL_SECONDS || raw > MAX_EMBED_TTL_SECONDS) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `embedTtlSeconds must be between ${MIN_EMBED_TTL_SECONDS} and ${MAX_EMBED_TTL_SECONDS}.`,
    };
  }
  return { ok: true, value: raw };
}

export function validateCreateReportScheduleInput(
  raw: unknown,
): ValidationResult<CreateReportScheduleInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const dashboardSlug = typeof obj.dashboardSlug === 'string' ? obj.dashboardSlug.trim() : '';
  if (!SLUG_REGEX.test(dashboardSlug)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'dashboardSlug must be 2-64 chars lowercase alphanumeric, hyphen, or underscore.',
    };
  }

  const scheduleCron = typeof obj.scheduleCron === 'string' ? obj.scheduleCron.trim() : '';
  if (!isValidCron(scheduleCron)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'scheduleCron must be a valid 5-field cron expression.',
    };
  }

  const ttlRaw = obj.embedTtlSeconds === undefined ? DEFAULT_EMBED_TTL_SECONDS : obj.embedTtlSeconds;
  const ttlResult = validateTtlSeconds(ttlRaw);
  if (!ttlResult.ok) {
    return ttlResult;
  }

  const filtersRaw = obj.allowedFilters === undefined ? [] : obj.allowedFilters;
  const filtersResult = validateAllowedFilters(filtersRaw);
  if (!filtersResult.ok) {
    return filtersResult;
  }

  let renderP95Ms = DEFAULT_RENDER_P95_MS;
  if (obj.renderP95Ms !== undefined) {
    if (
      typeof obj.renderP95Ms !== 'number' ||
      !Number.isFinite(obj.renderP95Ms) ||
      obj.renderP95Ms < 0 ||
      obj.renderP95Ms > MAX_RENDER_P95_MS
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `renderP95Ms must be a finite number between 0 and ${MAX_RENDER_P95_MS}.`,
      };
    }
    renderP95Ms = obj.renderP95Ms;
  }

  return {
    ok: true,
    value: {
      dashboardSlug,
      scheduleCron,
      embedTtlSeconds: ttlResult.value,
      allowedFilters: filtersResult.value,
      renderP95Ms,
    },
  };
}

export function validateUpdateReportScheduleInput(
  raw: unknown,
): ValidationResult<UpdateReportScheduleInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Update body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be an integer >= 1.' };
  }

  const result: UpdateReportScheduleInput = { expectedVersion: obj.expectedVersion };
  let hasField = false;

  if (obj.scheduleCron !== undefined) {
    const scheduleCron = typeof obj.scheduleCron === 'string' ? obj.scheduleCron.trim() : '';
    if (!isValidCron(scheduleCron)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'scheduleCron must be a valid 5-field cron expression.',
      };
    }
    result.scheduleCron = scheduleCron;
    hasField = true;
  }

  if (obj.embedTtlSeconds !== undefined) {
    const ttlResult = validateTtlSeconds(obj.embedTtlSeconds);
    if (!ttlResult.ok) {
      return ttlResult;
    }
    result.embedTtlSeconds = ttlResult.value;
    hasField = true;
  }

  if (obj.allowedFilters !== undefined) {
    const filtersResult = validateAllowedFilters(obj.allowedFilters);
    if (!filtersResult.ok) {
      return filtersResult;
    }
    result.allowedFilters = filtersResult.value;
    hasField = true;
  }

  if (obj.renderP95Ms !== undefined) {
    if (
      typeof obj.renderP95Ms !== 'number' ||
      !Number.isFinite(obj.renderP95Ms) ||
      obj.renderP95Ms < 0 ||
      obj.renderP95Ms > MAX_RENDER_P95_MS
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `renderP95Ms must be a finite number between 0 and ${MAX_RENDER_P95_MS}.`,
      };
    }
    result.renderP95Ms = obj.renderP95Ms;
    hasField = true;
  }

  if (obj.status !== undefined) {
    if (
      typeof obj.status !== 'string' ||
      !REPORT_SCHEDULE_STATUSES.includes(obj.status as ReportScheduleStatus)
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'status must be active, paused, or archived.',
      };
    }
    result.status = obj.status as ReportScheduleStatus;
    hasField = true;
  }

  if (!hasField) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one of scheduleCron, embedTtlSeconds, allowedFilters, renderP95Ms, or status is required.',
    };
  }

  return { ok: true, value: result };
}

export function validateMintEmbedTokenInput(
  raw: unknown,
): ValidationResult<MintEmbedTokenInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const ttlRaw = obj.ttlSeconds === undefined ? DEFAULT_EMBED_TTL_SECONDS : obj.ttlSeconds;
  const ttlResult = validateTtlSeconds(ttlRaw);
  if (!ttlResult.ok) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `ttlSeconds must be an integer between ${MIN_EMBED_TTL_SECONDS} and ${MAX_EMBED_TTL_SECONDS}.`,
    };
  }
  return { ok: true, value: { ttlSeconds: ttlResult.value } };
}
