export type DkimAlgorithm = 'ed25519' | 'rsa_2048';
export type DkimRotationStatus = 'active' | 'dual_signing' | 'rotated' | 'revoked';

export interface DkimRotationRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  activeSelector: string;
  nextSelector: string | null;
  algorithm: DkimAlgorithm;
  publicKeyFingerprint: string;
  dnsTxtRecord: string;
  rotationIntervalDays: number;
  overlapHours: number;
  dualSignUntil: string | null;
  status: DkimRotationStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateDkimRotationInput {
  idempotencyKey: string;
  domain: string;
  activeSelector: string;
  algorithm?: DkimAlgorithm;
  rotationIntervalDays?: number;
  overlapHours?: number;
}

export interface UpdateDkimRotationInput {
  rotationIntervalDays?: number;
  overlapHours?: number;
  status?: DkimRotationStatus;
  expectedVersion: number;
}

export interface DkimRotationUsageSummary {
  tenantId: string;
  totalKeysManaged: number;
  totalRotationsCompleted: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_ALGORITHMS = new Set<DkimAlgorithm>(['ed25519', 'rsa_2048']);
const VALID_STATUSES = new Set<DkimRotationStatus>(['active', 'dual_signing', 'rotated', 'revoked']);
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$/i;

export function isValidDkimSelector(selector: string): boolean {
  return SELECTOR_RE.test(selector);
}

export function validateCreateDkimRotationInput(
  input: unknown,
): ValidationOutcome<CreateDkimRotationInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const domain = typeof obj.domain === 'string' ? obj.domain.trim().toLowerCase() : '';
  if (!domain || domain.length > 253 || !DOMAIN_RE.test(domain)) {
    return { ok: false, code: 'INVALID_DOMAIN', message: 'domain must be a valid domain name.' };
  }

  const activeSelector = typeof obj.activeSelector === 'string' ? obj.activeSelector.trim().toLowerCase() : '';
  if (!SELECTOR_RE.test(activeSelector)) {
    return {
      ok: false,
      code: 'INVALID_SELECTOR',
      message: 'activeSelector must be 2-63 alphanumeric or dash characters.',
    };
  }

  const rawAlgorithm = obj.algorithm === undefined ? 'ed25519' : typeof obj.algorithm === 'string' ? obj.algorithm.trim() : '';
  if (!VALID_ALGORITHMS.has(rawAlgorithm as DkimAlgorithm)) {
    return { ok: false, code: 'INVALID_ALGORITHM', message: 'algorithm must be ed25519 or rsa_2048.' };
  }

  const rotationIntervalDays =
    obj.rotationIntervalDays === undefined
      ? 90
      : typeof obj.rotationIntervalDays === 'number' && Number.isFinite(obj.rotationIntervalDays)
        ? Math.trunc(obj.rotationIntervalDays)
        : NaN;
  if (!Number.isInteger(rotationIntervalDays) || rotationIntervalDays < 7 || rotationIntervalDays > 365) {
    return {
      ok: false,
      code: 'INVALID_ROTATION_INTERVAL',
      message: 'rotationIntervalDays must be an integer between 7 and 365.',
    };
  }

  const overlapHours =
    obj.overlapHours === undefined
      ? 72
      : typeof obj.overlapHours === 'number' && Number.isFinite(obj.overlapHours)
        ? Math.trunc(obj.overlapHours)
        : NaN;
  if (!Number.isInteger(overlapHours) || overlapHours < 24 || overlapHours > 168) {
    return {
      ok: false,
      code: 'INVALID_OVERLAP_HOURS',
      message: 'overlapHours must be an integer between 24 and 168.',
    };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      domain,
      activeSelector,
      algorithm: rawAlgorithm as DkimAlgorithm,
      rotationIntervalDays,
      overlapHours,
    },
  };
}

export function validateUpdateDkimRotationInput(
  input: unknown,
): ValidationOutcome<UpdateDkimRotationInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateDkimRotationInput = { expectedVersion };

  if (obj.rotationIntervalDays !== undefined) {
    if (
      typeof obj.rotationIntervalDays !== 'number' ||
      !Number.isFinite(obj.rotationIntervalDays) ||
      obj.rotationIntervalDays < 7 ||
      obj.rotationIntervalDays > 365
    ) {
      return {
        ok: false,
        code: 'INVALID_ROTATION_INTERVAL',
        message: 'rotationIntervalDays must be an integer between 7 and 365.',
      };
    }
    out.rotationIntervalDays = Math.trunc(obj.rotationIntervalDays);
  }

  if (obj.overlapHours !== undefined) {
    if (
      typeof obj.overlapHours !== 'number' ||
      !Number.isFinite(obj.overlapHours) ||
      obj.overlapHours < 24 ||
      obj.overlapHours > 168
    ) {
      return {
        ok: false,
        code: 'INVALID_OVERLAP_HOURS',
        message: 'overlapHours must be an integer between 24 and 168.',
      };
    }
    out.overlapHours = Math.trunc(obj.overlapHours);
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as DkimRotationStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active, dual_signing, rotated, or revoked.',
      };
    }
    out.status = obj.status as DkimRotationStatus;
  }

  return { ok: true, value: out };
}
