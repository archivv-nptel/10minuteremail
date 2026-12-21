export type CacheStrategy = 'adaptive_lru' | 'redis_tier' | 'stale_while_revalidate';
export type PerfStatus = 'active' | 'degraded' | 'archived';

export interface CreatePerfBenchmarkInput {
  routePattern: string;
  cacheStrategy: CacheStrategy;
  ttlSeconds: number;
  singleflightEnabled: boolean;
  baselineP95Ms: number;
  optimizedP95Ms: number;
}

export interface UpdatePerfBenchmarkInput {
  expectedVersion: number;
  cacheStrategy?: CacheStrategy;
  ttlSeconds?: number;
  singleflightEnabled?: boolean;
  optimizedP95Ms?: number;
  status?: PerfStatus;
}

export interface PerfBenchmarkRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  routePattern: string;
  cacheStrategy: CacheStrategy;
  ttlSeconds: number;
  singleflightEnabled: boolean;
  baselineP95Ms: number;
  optimizedP95Ms: number;
  reductionPct: number;
  meetsSla40Pct: boolean;
  coalesceKeySha256: string;
  status: PerfStatus;
  auditChecksum: string;
  benchmarkHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const CACHE_STRATEGIES: readonly CacheStrategy[] = [
  'adaptive_lru',
  'redis_tier',
  'stale_while_revalidate',
];

const PERF_STATUSES: readonly PerfStatus[] = ['active', 'degraded', 'archived'];

export function computeLatencyReduction(
  baselineP95Ms: number,
  optimizedP95Ms: number,
): { reductionPct: number; meetsSla40Pct: boolean } {
  if (!Number.isFinite(baselineP95Ms) || baselineP95Ms <= 0 || !Number.isFinite(optimizedP95Ms) || optimizedP95Ms < 0) {
    return { reductionPct: 0, meetsSla40Pct: false };
  }
  const rawPct = ((baselineP95Ms - optimizedP95Ms) / baselineP95Ms) * 100;
  if (!Number.isFinite(rawPct * 100)) return { reductionPct: 0, meetsSla40Pct: false };
  const reductionPct = Math.round(rawPct * 100) / 100;
  return {
    reductionPct,
    meetsSla40Pct: optimizedP95Ms <= baselineP95Ms * 0.6,
  };
}

export function validateCreatePerfBenchmarkInput(
  raw: unknown,
): ValidationResult<CreatePerfBenchmarkInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const routePattern = typeof obj.routePattern === 'string' ? obj.routePattern.trim() : '';
  if (routePattern.length === 0 || routePattern.length > 256 || !routePattern.startsWith('/')) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'routePattern must be a non-empty path starting with "/" and <= 256 chars.',
    };
  }

  const rawStrategy = obj.cacheStrategy === undefined ? 'adaptive_lru' : obj.cacheStrategy;
  if (typeof rawStrategy !== 'string' || !CACHE_STRATEGIES.includes(rawStrategy as CacheStrategy)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'cacheStrategy must be adaptive_lru, redis_tier, or stale_while_revalidate.',
    };
  }

  const ttlSeconds = obj.ttlSeconds === undefined ? 60 : obj.ttlSeconds;
  if (typeof ttlSeconds !== 'number' || !Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 86_400) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'ttlSeconds must be an integer between 1 and 86400.',
    };
  }

  const singleflightEnabled = obj.singleflightEnabled === undefined ? true : obj.singleflightEnabled;
  if (typeof singleflightEnabled !== 'boolean') {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'singleflightEnabled must be a boolean.',
    };
  }

  if (typeof obj.baselineP95Ms !== 'number' || !Number.isFinite(obj.baselineP95Ms) || obj.baselineP95Ms <= 0) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'baselineP95Ms must be a finite number > 0.',
    };
  }

  if (typeof obj.optimizedP95Ms !== 'number' || !Number.isFinite(obj.optimizedP95Ms) || obj.optimizedP95Ms < 0) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'optimizedP95Ms must be a finite number >= 0.',
    };
  }

  return {
    ok: true,
    value: {
      routePattern,
      cacheStrategy: rawStrategy as CacheStrategy,
      ttlSeconds,
      singleflightEnabled,
      baselineP95Ms: obj.baselineP95Ms,
      optimizedP95Ms: obj.optimizedP95Ms,
    },
  };
}

export function validateUpdatePerfBenchmarkInput(
  raw: unknown,
): ValidationResult<UpdatePerfBenchmarkInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Update body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be an integer >= 1.' };
  }

  const result: UpdatePerfBenchmarkInput = { expectedVersion: obj.expectedVersion };
  let hasField = false;

  if (obj.cacheStrategy !== undefined) {
    if (typeof obj.cacheStrategy !== 'string' || !CACHE_STRATEGIES.includes(obj.cacheStrategy as CacheStrategy)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Invalid cacheStrategy.' };
    }
    result.cacheStrategy = obj.cacheStrategy as CacheStrategy;
    hasField = true;
  }

  if (obj.ttlSeconds !== undefined) {
    if (
      typeof obj.ttlSeconds !== 'number' ||
      !Number.isInteger(obj.ttlSeconds) ||
      obj.ttlSeconds < 1 ||
      obj.ttlSeconds > 86_400
    ) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'ttlSeconds must be an integer between 1 and 86400.' };
    }
    result.ttlSeconds = obj.ttlSeconds;
    hasField = true;
  }

  if (obj.singleflightEnabled !== undefined) {
    if (typeof obj.singleflightEnabled !== 'boolean') {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'singleflightEnabled must be a boolean.' };
    }
    result.singleflightEnabled = obj.singleflightEnabled;
    hasField = true;
  }

  if (obj.optimizedP95Ms !== undefined) {
    if (typeof obj.optimizedP95Ms !== 'number' || !Number.isFinite(obj.optimizedP95Ms) || obj.optimizedP95Ms < 0) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'optimizedP95Ms must be a finite number >= 0.' };
    }
    result.optimizedP95Ms = obj.optimizedP95Ms;
    hasField = true;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !PERF_STATUSES.includes(obj.status as PerfStatus)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Invalid status.' };
    }
    result.status = obj.status as PerfStatus;
    hasField = true;
  }

  if (!hasField) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one of cacheStrategy, ttlSeconds, singleflightEnabled, optimizedP95Ms, or status is required.',
    };
  }

  return { ok: true, value: result };
}
