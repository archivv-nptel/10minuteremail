export type BreachAlertStatus = 'monitoring' | 'flagged' | 'killed' | 'dismissed';
export type BreachSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface CreateBreachAlertInput {
  idempotencyKey: string;
  aliasAddress: string;
  boundDomain: string;
  observedSenderDomain: string;
  dkimOrgDomain?: string | null;
}

export interface UpdateBreachAlertInput {
  expectedVersion: number;
  observedSenderDomain?: string;
  dkimOrgDomain?: string | null;
  severity?: BreachSeverity;
  status?: BreachAlertStatus;
}

export interface BreachAlertRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  aliasAddress: string;
  boundDomain: string;
  observedSenderDomain: string;
  dkimOrgDomain: string | null;
  mismatchDetected: boolean;
  severity: BreachSeverity;
  killedAt: string | null;
  status: BreachAlertStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface BreachRadarUsageSummary {
  tenantId: string;
  totalScans: number;
  totalLeaksFlagged: number;
  updatedAt: string;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly BreachAlertStatus[] = [
  'monitoring',
  'flagged',
  'killed',
  'dismissed',
];

const VALID_SEVERITIES: readonly BreachSeverity[] = [
  'low',
  'medium',
  'high',
  'critical',
];

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

export function domainsMatchOrSubdomain(boundDomain: string, candidateDomain: string): boolean {
  const bound = normalizeDomain(boundDomain);
  const candidate = normalizeDomain(candidateDomain);
  if (!bound || !candidate) {
    return false;
  }
  return candidate === bound || candidate.endsWith(`.${bound}`);
}

export function evaluateBreachMismatch(
  boundDomain: string,
  observedSenderDomain: string,
  dkimOrgDomain: string | null,
): {
  mismatchDetected: boolean;
  severity: BreachSeverity;
  status: BreachAlertStatus;
} {
  const senderMatches = domainsMatchOrSubdomain(boundDomain, observedSenderDomain);
  const dkimMatches =
    dkimOrgDomain !== null &&
    dkimOrgDomain.trim().length > 0 &&
    domainsMatchOrSubdomain(boundDomain, dkimOrgDomain);

  if (senderMatches || dkimMatches) {
    return {
      mismatchDetected: false,
      severity: 'low',
      status: 'monitoring',
    };
  }

  return {
    mismatchDetected: true,
    severity: 'high',
    status: 'flagged',
  };
}

export function validateCreateBreachAlertInput(
  input: unknown,
): ValidationResult<CreateBreachAlertInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }

  const errors: string[] = [];

  const idempotencyKey =
    typeof input.idempotencyKey === 'string' ? input.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    errors.push('idempotencyKey must be a string between 4 and 128 characters.');
  }

  const aliasAddress =
    typeof input.aliasAddress === 'string' ? input.aliasAddress.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(aliasAddress)) {
    errors.push('aliasAddress must be a valid email address.');
  }

  const boundDomain =
    typeof input.boundDomain === 'string' ? normalizeDomain(input.boundDomain) : '';
  if (!DOMAIN_RE.test(boundDomain)) {
    errors.push('boundDomain must be a valid domain name.');
  }

  const observedSenderDomain =
    typeof input.observedSenderDomain === 'string'
      ? normalizeDomain(input.observedSenderDomain)
      : '';
  if (!DOMAIN_RE.test(observedSenderDomain)) {
    errors.push('observedSenderDomain must be a valid domain name.');
  }

  let dkimOrgDomain: string | null | undefined;
  if (input.dkimOrgDomain !== undefined) {
    if (input.dkimOrgDomain === null) {
      dkimOrgDomain = null;
    } else if (typeof input.dkimOrgDomain === 'string') {
      const normalized = normalizeDomain(input.dkimOrgDomain);
      if (normalized.length === 0) {
        dkimOrgDomain = null;
      } else if (!DOMAIN_RE.test(normalized)) {
        errors.push('dkimOrgDomain must be a valid domain name or null.');
      } else {
        dkimOrgDomain = normalized;
      }
    } else {
      errors.push('dkimOrgDomain must be a string or null.');
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      aliasAddress,
      boundDomain,
      observedSenderDomain,
      ...(dkimOrgDomain !== undefined ? { dkimOrgDomain } : {}),
    },
  };
}

export function validateUpdateBreachAlertInput(
  input: unknown,
): ValidationResult<UpdateBreachAlertInput> {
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

  let observedSenderDomain: string | undefined;
  if (input.observedSenderDomain !== undefined) {
    if (typeof input.observedSenderDomain !== 'string') {
      errors.push('observedSenderDomain must be a valid domain name.');
    } else {
      const normalized = normalizeDomain(input.observedSenderDomain);
      if (!DOMAIN_RE.test(normalized)) {
        errors.push('observedSenderDomain must be a valid domain name.');
      } else {
        observedSenderDomain = normalized;
      }
    }
  }

  let dkimOrgDomain: string | null | undefined;
  if (input.dkimOrgDomain !== undefined) {
    if (input.dkimOrgDomain === null) {
      dkimOrgDomain = null;
    } else if (typeof input.dkimOrgDomain === 'string') {
      const normalized = normalizeDomain(input.dkimOrgDomain);
      if (normalized.length === 0) {
        dkimOrgDomain = null;
      } else if (!DOMAIN_RE.test(normalized)) {
        errors.push('dkimOrgDomain must be a valid domain name or null.');
      } else {
        dkimOrgDomain = normalized;
      }
    } else {
      errors.push('dkimOrgDomain must be a string or null.');
    }
  }

  let severity: BreachSeverity | undefined;
  if (input.severity !== undefined) {
    if (
      typeof input.severity !== 'string' ||
      !VALID_SEVERITIES.includes(input.severity as BreachSeverity)
    ) {
      errors.push(`severity must be one of: ${VALID_SEVERITIES.join(', ')}.`);
    } else {
      severity = input.severity as BreachSeverity;
    }
  }

  let status: BreachAlertStatus | undefined;
  if (input.status !== undefined) {
    if (
      typeof input.status !== 'string' ||
      !VALID_STATUSES.includes(input.status as BreachAlertStatus)
    ) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = input.status as BreachAlertStatus;
    }
  }

  if (
    observedSenderDomain === undefined &&
    dkimOrgDomain === undefined &&
    severity === undefined &&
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
      ...(observedSenderDomain !== undefined ? { observedSenderDomain } : {}),
      ...(dkimOrgDomain !== undefined ? { dkimOrgDomain } : {}),
      ...(severity !== undefined ? { severity } : {}),
      ...(status !== undefined ? { status } : {}),
    },
  };
}
