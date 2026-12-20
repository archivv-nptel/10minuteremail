export type MtaStsMode = 'enforce' | 'testing' | 'none';
export type TlsBimiStatus = 'verified' | 'expiring_soon' | 'invalid';

export interface TlsBimiCheckRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  mtaStsMode: MtaStsMode;
  mtaStsValid: boolean;
  daneTlsaValid: boolean;
  bimiSvgTinyPsValid: boolean;
  vmcDaysUntilExpiry: number;
  renewalAlert: boolean;
  status: TlsBimiStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateTlsBimiCheckInput {
  idempotencyKey: string;
  domain: string;
  mtaStsPolicyText: string;
  daneTlsaRecord?: string | null;
  bimiSvgText?: string | null;
  vmcDaysUntilExpiry?: number;
}

export interface UpdateTlsBimiCheckInput {
  vmcDaysUntilExpiry?: number;
  status?: TlsBimiStatus;
  expectedVersion: number;
}

export interface TlsBimiUsageSummary {
  tenantId: string;
  totalVerifications: number;
  totalRenewalAlerts: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<TlsBimiStatus>(['verified', 'expiring_soon', 'invalid']);
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function validateCreateTlsBimiCheckInput(input: unknown): ValidationOutcome<CreateTlsBimiCheckInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }
  const domain = typeof obj.domain === 'string' ? obj.domain.trim().toLowerCase() : '';
  if (!DOMAIN_RE.test(domain)) {
    return { ok: false, code: 'INVALID_DOMAIN', message: 'domain must be a valid DNS domain name.' };
  }
  if (typeof obj.mtaStsPolicyText !== 'string') {
    return { ok: false, code: 'INVALID_MTA_STS_POLICY', message: 'mtaStsPolicyText must be a string.' };
  }
  const mtaStsPolicyText = obj.mtaStsPolicyText.slice(0, 16384);

  let daneTlsaRecord: string | null = null;
  if (obj.daneTlsaRecord !== undefined && obj.daneTlsaRecord !== null && obj.daneTlsaRecord !== '') {
    if (typeof obj.daneTlsaRecord !== 'string') {
      return { ok: false, code: 'INVALID_DANE_TLSA_RECORD', message: 'daneTlsaRecord must be a string or null.' };
    }
    daneTlsaRecord = obj.daneTlsaRecord.trim().slice(0, 4096);
  }

  let bimiSvgText: string | null = null;
  if (obj.bimiSvgText !== undefined && obj.bimiSvgText !== null && obj.bimiSvgText !== '') {
    if (typeof obj.bimiSvgText !== 'string') {
      return { ok: false, code: 'INVALID_BIMI_SVG', message: 'bimiSvgText must be a string or null.' };
    }
    bimiSvgText = obj.bimiSvgText.trim().slice(0, 65536);
  }

  let vmcDaysUntilExpiry = 90;
  if (obj.vmcDaysUntilExpiry !== undefined) {
    if (
      typeof obj.vmcDaysUntilExpiry !== 'number' ||
      !Number.isFinite(obj.vmcDaysUntilExpiry) ||
      obj.vmcDaysUntilExpiry < 0
    ) {
      return { ok: false, code: 'INVALID_VMC_EXPIRY', message: 'vmcDaysUntilExpiry must be a number >= 0.' };
    }
    vmcDaysUntilExpiry = obj.vmcDaysUntilExpiry;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      domain,
      mtaStsPolicyText,
      daneTlsaRecord,
      bimiSvgText,
      vmcDaysUntilExpiry,
    },
  };
}

export function validateUpdateTlsBimiCheckInput(input: unknown): ValidationOutcome<UpdateTlsBimiCheckInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateTlsBimiCheckInput = { expectedVersion };
  if (obj.vmcDaysUntilExpiry !== undefined) {
    if (
      typeof obj.vmcDaysUntilExpiry !== 'number' ||
      !Number.isFinite(obj.vmcDaysUntilExpiry) ||
      obj.vmcDaysUntilExpiry < 0
    ) {
      return { ok: false, code: 'INVALID_VMC_EXPIRY', message: 'vmcDaysUntilExpiry must be a number >= 0.' };
    }
    out.vmcDaysUntilExpiry = obj.vmcDaysUntilExpiry;
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as TlsBimiStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be verified, expiring_soon, or invalid.' };
    }
    out.status = obj.status as TlsBimiStatus;
  }
  return { ok: true, value: out };
}
