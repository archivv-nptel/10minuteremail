export const TELEMETRY_CONTRACT_VERSION = 'contracts.telemetry.otel.v1';
export const TELEMETRY_OWNER_ID = 'OWN-14';

export const TELEMETRY_WINDOW_STATUSES = [
  'active',
  'acknowledged',
  'resolved',
] as const;

export type TelemetryWindowStatus = (typeof TELEMETRY_WINDOW_STATUSES)[number];

export type SamplingReason =
  | 'tail_error'
  | 'tail_high_latency'
  | 'tail_cost_anomaly'
  | 'head_sampled'
  | 'dropped_head';

export interface IngestTelemetryInput {
  serviceName: string;
  traceId: string;
  spanName: string;
  latencyMs: number;
  errorCount: number;
  costUsd: number;
  headSampleRate: number;
  latencyThresholdMs: number;
  costAnomalyThresholdUsd: number;
}

export interface UpdateTelemetryInput {
  expectedVersion: number;
  status: TelemetryWindowStatus;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

export interface AdaptiveSamplingDecision {
  sampled: boolean;
  reason: SamplingReason;
  sloBurnRate: number;
  traceHashHex: string;
}

export interface TelemetrySloWindowRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  serviceName: string;
  traceId: string;
  spanName: string;
  latencyMs: number;
  errorCount: number;
  costUsd: number;
  sampled: boolean;
  samplingReason: SamplingReason;
  sloBurnRate: number;
  status: TelemetryWindowStatus;
  auditChecksum: string;
  traceHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface TelemetryUsageLedgerRecord {
  id: string;
  tenantId: string;
  windowId: string;
  action: 'ingest' | 'update' | 'delete';
  latencyMs: number;
  createdAt: string;
}

export interface IngestTelemetryResult {
  record: TelemetrySloWindowRecord;
  replayed: boolean;
  latencyMs: number;
}

const DEFAULT_ERROR_COUNT = 0;
const DEFAULT_COST_USD = 0;
const DEFAULT_HEAD_SAMPLE_RATE = 0.1;
const DEFAULT_LATENCY_THRESHOLD_MS = 500;
const DEFAULT_COST_ANOMALY_THRESHOLD_USD = 1.0;
const MAX_IDENTIFIER_LENGTH = 128;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateNonEmptyString(
  value: unknown,
  field: string,
): ValidationResult<string> {
  if (typeof value !== 'string') {
    return {
      ok: false,
      code: 'INVALID_FIELD_TYPE',
      message: `${field} must be a non-empty string`,
    };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_IDENTIFIER_LENGTH) {
    return {
      ok: false,
      code: 'INVALID_FIELD_LENGTH',
      message: `${field} must be between 1 and ${MAX_IDENTIFIER_LENGTH} characters`,
    };
  }
  return { ok: true, value: trimmed };
}

function validateNonNegativeNumber(
  value: unknown,
  field: string,
  defaultValue?: number,
): ValidationResult<number> {
  if (value === undefined && defaultValue !== undefined) {
    return { ok: true, value: defaultValue };
  }
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return {
      ok: false,
      code: 'INVALID_NUMBER',
      message: `${field} must be a finite number >= 0`,
    };
  }
  return { ok: true, value };
}

function validateNonNegativeInt(
  value: unknown,
  field: string,
  defaultValue?: number,
): ValidationResult<number> {
  if (value === undefined && defaultValue !== undefined) {
    return { ok: true, value: defaultValue };
  }
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 0
  ) {
    return {
      ok: false,
      code: 'INVALID_INTEGER',
      message: `${field} must be an integer >= 0`,
    };
  }
  return { ok: true, value };
}

export function validateIngestTelemetryInput(
  raw: unknown,
): ValidationResult<IngestTelemetryInput> {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      code: 'INVALID_PAYLOAD',
      message: 'Telemetry ingest payload must be a JSON object',
    };
  }

  const serviceName = validateNonEmptyString(raw.serviceName, 'serviceName');
  if (!serviceName.ok) return serviceName;

  const traceId = validateNonEmptyString(raw.traceId, 'traceId');
  if (!traceId.ok) return traceId;

  const spanName = validateNonEmptyString(raw.spanName, 'spanName');
  if (!spanName.ok) return spanName;

  const latencyMs = validateNonNegativeNumber(raw.latencyMs, 'latencyMs');
  if (!latencyMs.ok) return latencyMs;

  const errorCount = validateNonNegativeInt(
    raw.errorCount,
    'errorCount',
    DEFAULT_ERROR_COUNT,
  );
  if (!errorCount.ok) return errorCount;

  const costUsd = validateNonNegativeNumber(
    raw.costUsd,
    'costUsd',
    DEFAULT_COST_USD,
  );
  if (!costUsd.ok) return costUsd;

  const headSampleRate = validateNonNegativeNumber(
    raw.headSampleRate,
    'headSampleRate',
    DEFAULT_HEAD_SAMPLE_RATE,
  );
  if (!headSampleRate.ok) return headSampleRate;
  if (headSampleRate.value > 1) {
    return {
      ok: false,
      code: 'OUT_OF_RANGE',
      message: 'headSampleRate must be between 0 and 1 inclusive',
    };
  }

  const latencyThresholdMs = validateNonNegativeNumber(
    raw.latencyThresholdMs,
    'latencyThresholdMs',
    DEFAULT_LATENCY_THRESHOLD_MS,
  );
  if (!latencyThresholdMs.ok) return latencyThresholdMs;

  const costAnomalyThresholdUsd = validateNonNegativeNumber(
    raw.costAnomalyThresholdUsd,
    'costAnomalyThresholdUsd',
    DEFAULT_COST_ANOMALY_THRESHOLD_USD,
  );
  if (!costAnomalyThresholdUsd.ok) return costAnomalyThresholdUsd;

  return {
    ok: true,
    value: {
      serviceName: serviceName.value,
      traceId: traceId.value,
      spanName: spanName.value,
      latencyMs: latencyMs.value,
      errorCount: errorCount.value,
      costUsd: costUsd.value,
      headSampleRate: headSampleRate.value,
      latencyThresholdMs: latencyThresholdMs.value,
      costAnomalyThresholdUsd: costAnomalyThresholdUsd.value,
    },
  };
}

function isTelemetryWindowStatus(
  value: unknown,
): value is TelemetryWindowStatus {
  return (
    typeof value === 'string' &&
    (TELEMETRY_WINDOW_STATUSES as readonly string[]).includes(value)
  );
}

export function validateUpdateTelemetryInput(
  raw: unknown,
): ValidationResult<UpdateTelemetryInput> {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      code: 'INVALID_PAYLOAD',
      message: 'Telemetry update payload must be a JSON object',
    };
  }

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'INVALID_EXPECTED_VERSION',
      message: 'expectedVersion must be an integer >= 1',
    };
  }

  if (!isTelemetryWindowStatus(raw.status)) {
    return {
      ok: false,
      code: 'INVALID_STATUS',
      message: `status must be one of: ${TELEMETRY_WINDOW_STATUSES.join(', ')}`,
    };
  }

  return {
    ok: true,
    value: {
      expectedVersion: raw.expectedVersion,
      status: raw.status,
    },
  };
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export async function evaluateAdaptiveSampling(
  input: IngestTelemetryInput,
): Promise<AdaptiveSamplingDecision> {
  const encoder = new TextEncoder();
  const digestBuffer = await crypto.subtle.digest(
    'SHA-256',
    encoder.encode(input.traceId),
  );
  const digestBytes = new Uint8Array(digestBuffer);
  const traceHashHex = bytesToHex(digestBytes);

  const sloBurnRate =
    input.errorCount > 0
      ? Math.min(10, input.errorCount * 1.5)
      : input.latencyMs / Math.max(1, input.latencyThresholdMs);

  if (input.errorCount > 0) {
    return {
      sampled: true,
      reason: 'tail_error',
      sloBurnRate,
      traceHashHex,
    };
  }

  if (input.latencyMs >= input.latencyThresholdMs) {
    return {
      sampled: true,
      reason: 'tail_high_latency',
      sloBurnRate,
      traceHashHex,
    };
  }

  if (input.costUsd >= input.costAnomalyThresholdUsd) {
    return {
      sampled: true,
      reason: 'tail_cost_anomaly',
      sloBurnRate,
      traceHashHex,
    };
  }

  if (input.headSampleRate >= 1) {
    return {
      sampled: true,
      reason: 'head_sampled',
      sloBurnRate,
      traceHashHex,
    };
  }

  if (input.headSampleRate <= 0) {
    return {
      sampled: false,
      reason: 'dropped_head',
      sloBurnRate,
      traceHashHex,
    };
  }

  const view = new DataView(
    digestBytes.buffer,
    digestBytes.byteOffset,
    digestBytes.byteLength,
  );
  const bucket = view.getUint32(0, false) / 0x100000000;
  const sampled = bucket < input.headSampleRate;

  return {
    sampled,
    reason: sampled ? 'head_sampled' : 'dropped_head',
    sloBurnRate,
    traceHashHex,
  };
}
