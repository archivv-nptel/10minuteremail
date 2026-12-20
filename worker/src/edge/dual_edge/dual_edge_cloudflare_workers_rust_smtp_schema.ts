export type DualEdgeRouteStatus = 'active' | 'degraded' | 'failover' | 'paused';
export type TlsMode = 'tls_1_3_strict' | 'tls_1_2_min';
export type PrimaryEdge = 'cf_worker' | 'rust_smtp';

export interface CreateDualEdgeRouteInput {
  idempotencyKey: string;
  routeName: string;
  primaryEdge: PrimaryEdge;
  fallbackSmtpHost: string;
  tlsMode: TlsMode;
  mtastsEnforced: boolean;
  maxLatencyMs: number;
  targetRps: number;
}

export interface UpdateDualEdgeRouteInput {
  expectedVersion: number;
  routeName?: string;
  primaryEdge?: PrimaryEdge;
  fallbackSmtpHost?: string;
  tlsMode?: TlsMode;
  mtastsEnforced?: boolean;
  maxLatencyMs?: number;
  targetRps?: number;
  status?: DualEdgeRouteStatus;
}

export interface DualEdgeRouteRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  routeName: string;
  primaryEdge: PrimaryEdge;
  fallbackSmtpHost: string;
  tlsMode: TlsMode;
  mtastsEnforced: boolean;
  maxLatencyMs: number;
  targetRps: number;
  status: DualEdgeRouteStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface DualEdgeUsageSummary {
  tenantId: string;
  totalRequests: number;
  totalFailovers: number;
  updatedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly DualEdgeRouteStatus[] = ['active', 'degraded', 'failover', 'paused'];
const VALID_TLS_MODES: readonly TlsMode[] = ['tls_1_3_strict', 'tls_1_2_min'];
const VALID_PRIMARY_EDGES: readonly PrimaryEdge[] = ['cf_worker', 'rust_smtp'];

const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidHostname(host: string): boolean {
  return HOSTNAME_RE.test(host);
}

export function validateCreateDualEdgeRouteInput(
  input: unknown,
): ValidationResult<CreateDualEdgeRouteInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  const idempotencyKey = typeof input.idempotencyKey === 'string' ? input.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    errors.push('idempotencyKey must be a string between 4 and 128 characters.');
  }

  const routeName = typeof input.routeName === 'string' ? input.routeName.trim() : '';
  if (routeName.length < 1 || routeName.length > 128) {
    errors.push('routeName must be a non-empty string up to 128 characters.');
  }

  const primaryEdgeRaw = input.primaryEdge;
  const primaryEdgeValid =
    typeof primaryEdgeRaw === 'string' &&
    VALID_PRIMARY_EDGES.includes(primaryEdgeRaw as PrimaryEdge);
  if (!primaryEdgeValid) {
    errors.push(`primaryEdge must be one of: ${VALID_PRIMARY_EDGES.join(', ')}.`);
  }

  const fallbackSmtpHost =
    typeof input.fallbackSmtpHost === 'string' ? input.fallbackSmtpHost.trim().toLowerCase() : '';
  if (!fallbackSmtpHost || !isValidHostname(fallbackSmtpHost)) {
    errors.push('fallbackSmtpHost must be a valid hostname.');
  }

  let tlsMode: TlsMode = 'tls_1_3_strict';
  if (input.tlsMode !== undefined) {
    if (typeof input.tlsMode !== 'string' || !VALID_TLS_MODES.includes(input.tlsMode as TlsMode)) {
      errors.push(`tlsMode must be one of: ${VALID_TLS_MODES.join(', ')}.`);
    } else {
      tlsMode = input.tlsMode as TlsMode;
    }
  }

  let mtastsEnforced = true;
  if (input.mtastsEnforced !== undefined) {
    if (typeof input.mtastsEnforced !== 'boolean') {
      errors.push('mtastsEnforced must be a boolean.');
    } else {
      mtastsEnforced = input.mtastsEnforced;
    }
  }

  let maxLatencyMs = 40;
  if (input.maxLatencyMs !== undefined) {
    if (
      typeof input.maxLatencyMs !== 'number' ||
      !Number.isInteger(input.maxLatencyMs) ||
      input.maxLatencyMs < 1 ||
      input.maxLatencyMs > 5000
    ) {
      errors.push('maxLatencyMs must be an integer between 1 and 5000.');
    } else {
      maxLatencyMs = input.maxLatencyMs;
    }
  }

  let targetRps = 10000;
  if (input.targetRps !== undefined) {
    if (
      typeof input.targetRps !== 'number' ||
      !Number.isInteger(input.targetRps) ||
      input.targetRps < 1 ||
      input.targetRps > 100000
    ) {
      errors.push('targetRps must be an integer between 1 and 100000.');
    } else {
      targetRps = input.targetRps;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      routeName,
      primaryEdge: primaryEdgeRaw as PrimaryEdge,
      fallbackSmtpHost,
      tlsMode,
      mtastsEnforced,
      maxLatencyMs,
      targetRps,
    },
  };
}

export function validateUpdateDualEdgeRouteInput(
  input: unknown,
): ValidationResult<UpdateDualEdgeRouteInput> {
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

  let routeName: string | undefined;
  if (input.routeName !== undefined) {
    const trimmed = typeof input.routeName === 'string' ? input.routeName.trim() : '';
    if (trimmed.length < 1 || trimmed.length > 128) {
      errors.push('routeName must be a non-empty string up to 128 characters.');
    } else {
      routeName = trimmed;
    }
  }

  let primaryEdge: PrimaryEdge | undefined;
  if (input.primaryEdge !== undefined) {
    if (
      typeof input.primaryEdge !== 'string' ||
      !VALID_PRIMARY_EDGES.includes(input.primaryEdge as PrimaryEdge)
    ) {
      errors.push(`primaryEdge must be one of: ${VALID_PRIMARY_EDGES.join(', ')}.`);
    } else {
      primaryEdge = input.primaryEdge as PrimaryEdge;
    }
  }

  let fallbackSmtpHost: string | undefined;
  if (input.fallbackSmtpHost !== undefined) {
    const normalized =
      typeof input.fallbackSmtpHost === 'string' ? input.fallbackSmtpHost.trim().toLowerCase() : '';
    if (!normalized || !isValidHostname(normalized)) {
      errors.push('fallbackSmtpHost must be a valid hostname.');
    } else {
      fallbackSmtpHost = normalized;
    }
  }

  let tlsMode: TlsMode | undefined;
  if (input.tlsMode !== undefined) {
    if (typeof input.tlsMode !== 'string' || !VALID_TLS_MODES.includes(input.tlsMode as TlsMode)) {
      errors.push(`tlsMode must be one of: ${VALID_TLS_MODES.join(', ')}.`);
    } else {
      tlsMode = input.tlsMode as TlsMode;
    }
  }

  let mtastsEnforced: boolean | undefined;
  if (input.mtastsEnforced !== undefined) {
    if (typeof input.mtastsEnforced !== 'boolean') {
      errors.push('mtastsEnforced must be a boolean.');
    } else {
      mtastsEnforced = input.mtastsEnforced;
    }
  }

  let maxLatencyMs: number | undefined;
  if (input.maxLatencyMs !== undefined) {
    if (
      typeof input.maxLatencyMs !== 'number' ||
      !Number.isInteger(input.maxLatencyMs) ||
      input.maxLatencyMs < 1 ||
      input.maxLatencyMs > 5000
    ) {
      errors.push('maxLatencyMs must be an integer between 1 and 5000.');
    } else {
      maxLatencyMs = input.maxLatencyMs;
    }
  }

  let targetRps: number | undefined;
  if (input.targetRps !== undefined) {
    if (
      typeof input.targetRps !== 'number' ||
      !Number.isInteger(input.targetRps) ||
      input.targetRps < 1 ||
      input.targetRps > 100000
    ) {
      errors.push('targetRps must be an integer between 1 and 100000.');
    } else {
      targetRps = input.targetRps;
    }
  }

  let status: DualEdgeRouteStatus | undefined;
  if (input.status !== undefined) {
    if (
      typeof input.status !== 'string' ||
      !VALID_STATUSES.includes(input.status as DualEdgeRouteStatus)
    ) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = input.status as DualEdgeRouteStatus;
    }
  }

  if (
    routeName === undefined &&
    primaryEdge === undefined &&
    fallbackSmtpHost === undefined &&
    tlsMode === undefined &&
    mtastsEnforced === undefined &&
    maxLatencyMs === undefined &&
    targetRps === undefined &&
    status === undefined
  ) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: input.expectedVersion as number,
      ...(routeName !== undefined ? { routeName } : {}),
      ...(primaryEdge !== undefined ? { primaryEdge } : {}),
      ...(fallbackSmtpHost !== undefined ? { fallbackSmtpHost } : {}),
      ...(tlsMode !== undefined ? { tlsMode } : {}),
      ...(mtastsEnforced !== undefined ? { mtastsEnforced } : {}),
      ...(maxLatencyMs !== undefined ? { maxLatencyMs } : {}),
      ...(targetRps !== undefined ? { targetRps } : {}),
      ...(status !== undefined ? { status } : {}),
    },
  };
}
