export type StreamPoolClass = 'otp_priority' | 'transactional_std' | 'broadcast_isolated';
export type EdgeStreamStatus = 'active' | 'warming' | 'quarantined' | 'paused';

export interface EdgeStreamRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  streamName: string;
  poolClass: StreamPoolClass;
  dedicatedIpPool: string;
  dkimStrictAlign: boolean;
  maxBounceRateBps: number;
  observedBounceRateBps: number;
  targetP95LatencyMs: number;
  status: EdgeStreamStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateEdgeStreamInput {
  idempotencyKey: string;
  streamName: string;
  poolClass?: StreamPoolClass;
  dedicatedIpPool?: string;
  dkimStrictAlign?: boolean;
  maxBounceRateBps?: number;
  targetP95LatencyMs?: number;
}

export interface UpdateEdgeStreamInput {
  poolClass?: StreamPoolClass;
  maxBounceRateBps?: number;
  targetP95LatencyMs?: number;
  status?: EdgeStreamStatus;
  expectedVersion: number;
}

export interface EdgeStreamUsageSummary {
  tenantId: string;
  totalStreamsCreated: number;
  totalMessagesDispatched: number;
  totalPoolQuarantines: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_POOL_CLASSES = new Set<StreamPoolClass>([
  'otp_priority',
  'transactional_std',
  'broadcast_isolated',
]);
const VALID_STATUSES = new Set<EdgeStreamStatus>([
  'active',
  'warming',
  'quarantined',
  'paused',
]);

export function validateCreateEdgeStreamInput(input: unknown): ValidationOutcome<CreateEdgeStreamInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const streamName = typeof obj.streamName === 'string' ? obj.streamName.trim() : '';
  if (streamName.length < 2 || streamName.length > 128) {
    return { ok: false, code: 'INVALID_STREAM_NAME', message: 'streamName must be 2-128 characters.' };
  }

  const rawPoolClass = typeof obj.poolClass === 'string' ? obj.poolClass.trim() : 'otp_priority';
  if (!VALID_POOL_CLASSES.has(rawPoolClass as StreamPoolClass)) {
    return {
      ok: false,
      code: 'INVALID_POOL_CLASS',
      message: 'poolClass must be otp_priority, transactional_std, or broadcast_isolated.',
    };
  }

  let dedicatedIpPool = 'pool-tx-01';
  if (obj.dedicatedIpPool !== undefined) {
    if (typeof obj.dedicatedIpPool !== 'string') {
      return { ok: false, code: 'INVALID_IP_POOL', message: 'dedicatedIpPool must be a string of 2-64 characters.' };
    }
    dedicatedIpPool = obj.dedicatedIpPool.trim();
    if (dedicatedIpPool.length < 2 || dedicatedIpPool.length > 64) {
      return { ok: false, code: 'INVALID_IP_POOL', message: 'dedicatedIpPool must be 2-64 characters.' };
    }
  }

  const dkimStrictAlign = obj.dkimStrictAlign === undefined ? true : Boolean(obj.dkimStrictAlign);

  let maxBounceRateBps = 200;
  if (obj.maxBounceRateBps !== undefined) {
    if (
      typeof obj.maxBounceRateBps !== 'number' ||
      !Number.isFinite(obj.maxBounceRateBps) ||
      obj.maxBounceRateBps < 10 ||
      obj.maxBounceRateBps > 1000
    ) {
      return {
        ok: false,
        code: 'INVALID_BOUNCE_RATE',
        message: 'maxBounceRateBps must be a number between 10 and 1000.',
      };
    }
    maxBounceRateBps = Math.trunc(obj.maxBounceRateBps);
  }

  let targetP95LatencyMs = 1500;
  if (obj.targetP95LatencyMs !== undefined) {
    if (
      typeof obj.targetP95LatencyMs !== 'number' ||
      !Number.isFinite(obj.targetP95LatencyMs) ||
      obj.targetP95LatencyMs < 100 ||
      obj.targetP95LatencyMs > 10000
    ) {
      return {
        ok: false,
        code: 'INVALID_LATENCY_TARGET',
        message: 'targetP95LatencyMs must be a number between 100 and 10000.',
      };
    }
    targetP95LatencyMs = Math.trunc(obj.targetP95LatencyMs);
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      streamName,
      poolClass: rawPoolClass as StreamPoolClass,
      dedicatedIpPool,
      dkimStrictAlign,
      maxBounceRateBps,
      targetP95LatencyMs,
    },
  };
}

export function validateUpdateEdgeStreamInput(input: unknown): ValidationOutcome<UpdateEdgeStreamInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateEdgeStreamInput = { expectedVersion };

  if (obj.poolClass !== undefined) {
    if (typeof obj.poolClass !== 'string' || !VALID_POOL_CLASSES.has(obj.poolClass as StreamPoolClass)) {
      return {
        ok: false,
        code: 'INVALID_POOL_CLASS',
        message: 'poolClass must be otp_priority, transactional_std, or broadcast_isolated.',
      };
    }
    out.poolClass = obj.poolClass as StreamPoolClass;
  }

  if (obj.maxBounceRateBps !== undefined) {
    if (
      typeof obj.maxBounceRateBps !== 'number' ||
      !Number.isFinite(obj.maxBounceRateBps) ||
      obj.maxBounceRateBps < 10 ||
      obj.maxBounceRateBps > 1000
    ) {
      return {
        ok: false,
        code: 'INVALID_BOUNCE_RATE',
        message: 'maxBounceRateBps must be a number between 10 and 1000.',
      };
    }
    out.maxBounceRateBps = Math.trunc(obj.maxBounceRateBps);
  }

  if (obj.targetP95LatencyMs !== undefined) {
    if (
      typeof obj.targetP95LatencyMs !== 'number' ||
      !Number.isFinite(obj.targetP95LatencyMs) ||
      obj.targetP95LatencyMs < 100 ||
      obj.targetP95LatencyMs > 10000
    ) {
      return {
        ok: false,
        code: 'INVALID_LATENCY_TARGET',
        message: 'targetP95LatencyMs must be a number between 100 and 10000.',
      };
    }
    out.targetP95LatencyMs = Math.trunc(obj.targetP95LatencyMs);
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as EdgeStreamStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active, warming, quarantined, or paused.',
      };
    }
    out.status = obj.status as EdgeStreamStatus;
  }

  return { ok: true, value: out };
}
