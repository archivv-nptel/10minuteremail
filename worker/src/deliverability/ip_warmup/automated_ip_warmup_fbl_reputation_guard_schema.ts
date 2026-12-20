export type WarmupStatus = 'warming' | 'throttled' | 'completed' | 'paused';

export interface IpWarmupPlanRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  dedicatedIp: string;
  rampDay: number;
  dailyCap: number;
  targetDailyVolume: number;
  maxFblComplaintBps: number;
  maxBounceSpikeBps: number;
  observedFblBps: number;
  observedBounceBps: number;
  status: WarmupStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateIpWarmupPlanInput {
  idempotencyKey: string;
  dedicatedIp: string;
  targetDailyVolume?: number;
  initialDailyCap?: number;
  maxFblComplaintBps?: number;
  maxBounceSpikeBps?: number;
}

export interface UpdateIpWarmupPlanInput {
  dailyCap?: number;
  status?: WarmupStatus;
  expectedVersion: number;
}

export interface IpWarmupUsageSummary {
  tenantId: string;
  totalIpsManaged: number;
  totalAutoThrottles: number;
  totalRampAdvances: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const VALID_STATUSES = new Set<WarmupStatus>(['warming', 'throttled', 'completed', 'paused']);

function parseBoundedInt(
  raw: unknown,
  defaultValue: number,
  min: number,
  max: number,
  code: string,
  field: string,
): ValidationOutcome<number> {
  if (raw === undefined) {
    return { ok: true, value: defaultValue };
  }
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max) {
    return { ok: false, code, message: `${field} must be an integer between ${min} and ${max}.` };
  }
  return { ok: true, value: raw };
}

export function validateCreateIpWarmupPlanInput(input: unknown): ValidationOutcome<CreateIpWarmupPlanInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const dedicatedIp = typeof obj.dedicatedIp === 'string' ? obj.dedicatedIp.trim() : '';
  if (!IPV4_RE.test(dedicatedIp)) {
    return { ok: false, code: 'INVALID_DEDICATED_IP', message: 'dedicatedIp must be a valid IPv4 address.' };
  }

  const targetRes = parseBoundedInt(
    obj.targetDailyVolume,
    100000,
    1000,
    5000000,
    'INVALID_TARGET_DAILY_VOLUME',
    'targetDailyVolume',
  );
  if (!targetRes.ok) return targetRes;

  const initialCapRes = parseBoundedInt(
    obj.initialDailyCap,
    500,
    50,
    10000,
    'INVALID_INITIAL_DAILY_CAP',
    'initialDailyCap',
  );
  if (!initialCapRes.ok) return initialCapRes;

  const maxFblRes = parseBoundedInt(
    obj.maxFblComplaintBps,
    10,
    1,
    100,
    'INVALID_MAX_FBL_COMPLAINT_BPS',
    'maxFblComplaintBps',
  );
  if (!maxFblRes.ok) return maxFblRes;

  const maxBounceRes = parseBoundedInt(
    obj.maxBounceSpikeBps,
    300,
    50,
    1000,
    'INVALID_MAX_BOUNCE_SPIKE_BPS',
    'maxBounceSpikeBps',
  );
  if (!maxBounceRes.ok) return maxBounceRes;

  return {
    ok: true,
    value: {
      idempotencyKey,
      dedicatedIp,
      targetDailyVolume: targetRes.value,
      initialDailyCap: initialCapRes.value,
      maxFblComplaintBps: maxFblRes.value,
      maxBounceSpikeBps: maxBounceRes.value,
    },
  };
}

export function validateUpdateIpWarmupPlanInput(input: unknown): ValidationOutcome<UpdateIpWarmupPlanInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateIpWarmupPlanInput = { expectedVersion };

  if (obj.dailyCap !== undefined) {
    if (
      typeof obj.dailyCap !== 'number' ||
      !Number.isInteger(obj.dailyCap) ||
      obj.dailyCap < 1 ||
      obj.dailyCap > 5000000
    ) {
      return { ok: false, code: 'INVALID_DAILY_CAP', message: 'dailyCap must be an integer between 1 and 5000000.' };
    }
    out.dailyCap = obj.dailyCap;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as WarmupStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be warming, throttled, completed, or paused.',
      };
    }
    out.status = obj.status as WarmupStatus;
  }

  return { ok: true, value: out };
}
