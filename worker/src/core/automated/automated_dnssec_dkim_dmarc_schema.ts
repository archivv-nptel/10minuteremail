/**
 * Feature R25-F05: Automated DNSSEC/DKIM/DMARC Setup
 * Layer 1 & Layer 2 domain types and strict fail-closed validators.
 */

export const R25_F05_FEATURE_ID = 'R25-F05';
export const R25_F05_ROUTE_BASE =
  '/api/v2/10minuteremail/automated-dnssec-dkim-dmarc-setup';
export const R25_F05_CLOUDEVENT_TYPE =
  'com.aether.r25.automated_dnssec_dkim_dmarc_setup.v1';

export type DmarcPolicyLevel = 'none' | 'quarantine' | 'reject';
export type VerificationStatus = 'pending' | 'verified' | 'failed';
export type StorageMode = 'd1' | 'local_fallback';

export interface DnsTxtRecord {
  name: string;
  type: 'TXT';
  value: string;
  ttl: number;
}

export interface DnsDsRecord {
  name: string;
  type: 'DS';
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: string;
  value: string;
  ttl: number;
}

export interface SynthesizedDnsRecords {
  spfTxt: DnsTxtRecord;
  dkimTxt: DnsTxtRecord;
  dmarcTxt: DnsTxtRecord;
  dnssecDs: DnsDsRecord;
}

export interface DnsAuthPolicyRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  dkimSelector: string;
  dkimPublicKeyPem: string;
  dmarcPolicy: DmarcPolicyLevel;
  dmarcRua?: string;
  spfInclude?: string;
  enforceStrict: boolean;
  dnssecDsDigest: string;
  verificationStatus: VerificationStatus;
  records: SynthesizedDnsRecords;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface DnsAuthUsageSummary {
  tenantId: string;
  totalVerifications: number;
  updatedAt: string;
}

export interface ValidatedCreateDnsPolicyInput {
  tenantId?: string;
  domain: string;
  dkimSelector: string;
  dkimPublicKeyPem: string;
  dmarcPolicy: DmarcPolicyLevel;
  dmarcRua?: string;
  spfInclude?: string;
  enforceStrict: boolean;
  idempotencyKey?: string;
}

export interface ValidatedUpdateDnsPolicyInput {
  tenantId?: string;
  expectedVersion: number;
  dkimSelector?: string;
  dkimPublicKeyPem?: string;
  dmarcPolicy?: DmarcPolicyLevel;
  dmarcRua?: string;
  spfInclude?: string;
  enforceStrict?: boolean;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SPF_INCLUDE_LABEL_REGEX = /^_?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DOMAIN_TLD_REGEX = /^[a-z]{2,63}$/;
const DKIM_SELECTOR_REGEX = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i;
const PEM_OR_BASE64_KEY_REGEX = /^[A-Za-z0-9+/=\s-]+$/;
const MAILTO_URI_REGEX = /^mailto:[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/;

export function normalizeDomain(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  return trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
}

export function isValidDomain(raw: unknown): raw is string {
  if (typeof raw !== 'string') {
    return false;
  }
  const normalized = normalizeDomain(raw);
  if (normalized.length < 3 || normalized.length > 253) {
    return false;
  }
  if (normalized.includes('..') || normalized.includes(' ')) {
    return false;
  }
  const labels = normalized.split('.');
  if (labels.length < 2) {
    return false;
  }
  for (let i = 0; i < labels.length; i += 1) {
    if (!DOMAIN_LABEL_REGEX.test(labels[i])) {
      return false;
    }
  }
  const tld = labels[labels.length - 1];
  return DOMAIN_TLD_REGEX.test(tld);
}

export function isValidSpfIncludeDomain(raw: unknown): raw is string {
  if (typeof raw !== 'string') {
    return false;
  }
  const normalized = normalizeDomain(raw);
  if (normalized.length < 3 || normalized.length > 253) {
    return false;
  }
  if (normalized.includes('..') || normalized.includes(' ')) {
    return false;
  }
  const labels = normalized.split('.');
  if (labels.length < 2) {
    return false;
  }
  for (let i = 0; i < labels.length - 1; i += 1) {
    if (!SPF_INCLUDE_LABEL_REGEX.test(labels[i])) {
      return false;
    }
  }
  return DOMAIN_TLD_REGEX.test(labels[labels.length - 1]);
}

export function isValidDkimSelector(raw: unknown): raw is string {
  if (typeof raw !== 'string') {
    return false;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 63 || trimmed.includes('..')) {
    return false;
  }
  return DKIM_SELECTOR_REGEX.test(trimmed);
}

export function isValidDmarcPolicy(raw: unknown): raw is DmarcPolicyLevel {
  return raw === 'none' || raw === 'quarantine' || raw === 'reject';
}

export function isValidDkimPublicKeyPem(raw: unknown): raw is string {
  if (typeof raw !== 'string') {
    return false;
  }
  const trimmed = raw.trim();
  if (trimmed.length < 32 || trimmed.length > 4096) {
    return false;
  }
  if (!PEM_OR_BASE64_KEY_REGEX.test(trimmed)) {
    return false;
  }
  const stripped = stripPemEnvelope(trimmed);
  return stripped.length >= 24;
}

export function stripPemEnvelope(pem: string): string {
  return pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
}

function isPlainObject(raw: unknown): raw is Record<string, unknown> {
  return typeof raw === 'object' && raw !== null && !Array.isArray(raw);
}

export function validateCreateDnsPolicyInput(
  raw: unknown,
): ValidationResult<ValidatedCreateDnsPolicyInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'INVALID_PAYLOAD',
      message: 'Request body must be a JSON object.',
    };
  }

  if (!isValidDomain(raw.domain)) {
    return {
      ok: false,
      code: 'INVALID_DOMAIN',
      message: 'A valid fully-qualified domain name is required.',
    };
  }

  if (!isValidDkimSelector(raw.dkimSelector)) {
    return {
      ok: false,
      code: 'INVALID_DKIM_SELECTOR',
      message: 'dkimSelector must be 1-63 valid DNS label characters.',
    };
  }

  if (!isValidDkimPublicKeyPem(raw.dkimPublicKeyPem)) {
    return {
      ok: false,
      code: 'INVALID_DKIM_PUBLIC_KEY',
      message: 'dkimPublicKeyPem must contain valid PEM or base64 key material.',
    };
  }

  if (!isValidDmarcPolicy(raw.dmarcPolicy)) {
    return {
      ok: false,
      code: 'INVALID_DMARC_POLICY',
      message: 'dmarcPolicy must be one of "none", "quarantine", or "reject".',
    };
  }

  const enforceStrict =
    raw.enforceStrict === undefined ? true : Boolean(raw.enforceStrict);
  if (raw.enforceStrict !== undefined && typeof raw.enforceStrict !== 'boolean') {
    return {
      ok: false,
      code: 'INVALID_ENFORCE_STRICT',
      message: 'enforceStrict must be a boolean when provided.',
    };
  }

  if (enforceStrict && raw.dmarcPolicy === 'none') {
    return {
      ok: false,
      code: 'WEAK_DMARC_POLICY',
      message:
        'DMARC policy "none" is rejected when enforceStrict is true; use "quarantine" or "reject".',
    };
  }

  let dmarcRua: string | undefined;
  if (raw.dmarcRua !== undefined) {
    if (typeof raw.dmarcRua !== 'string' || !MAILTO_URI_REGEX.test(raw.dmarcRua.trim())) {
      return {
        ok: false,
        code: 'INVALID_DMARC_RUA',
        message: 'dmarcRua must be a valid mailto: reporting URI.',
      };
    }
    dmarcRua = raw.dmarcRua.trim();
  }

  let spfInclude: string | undefined;
  if (raw.spfInclude !== undefined) {
    if (!isValidSpfIncludeDomain(raw.spfInclude)) {
      return {
        ok: false,
        code: 'INVALID_SPF_INCLUDE',
        message: 'spfInclude must be a valid domain name.',
      };
    }
    spfInclude = normalizeDomain(raw.spfInclude);
  }

  const tenantId =
    typeof raw.tenantId === 'string' && raw.tenantId.trim().length > 0
      ? raw.tenantId.trim()
      : undefined;

  const idempotencyKey =
    typeof raw.idempotencyKey === 'string' && raw.idempotencyKey.trim().length > 0
      ? raw.idempotencyKey.trim()
      : undefined;

  return {
    ok: true,
    value: {
      tenantId,
      domain: normalizeDomain(raw.domain),
      dkimSelector: raw.dkimSelector.trim().toLowerCase(),
      dkimPublicKeyPem: raw.dkimPublicKeyPem.trim(),
      dmarcPolicy: raw.dmarcPolicy,
      dmarcRua,
      spfInclude,
      enforceStrict,
      idempotencyKey,
    },
  };
}

export function validateUpdateDnsPolicyInput(
  raw: unknown,
): ValidationResult<ValidatedUpdateDnsPolicyInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'INVALID_PAYLOAD',
      message: 'Request body must be a JSON object.',
    };
  }

  const expectedVersion = raw.expectedVersion;
  if (
    typeof expectedVersion !== 'number' ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'INVALID_EXPECTED_VERSION',
      message: 'expectedVersion must be a positive integer for optimistic locking.',
    };
  }

  const output: ValidatedUpdateDnsPolicyInput = {
    expectedVersion,
  };

  if (typeof raw.tenantId === 'string' && raw.tenantId.trim().length > 0) {
    output.tenantId = raw.tenantId.trim();
  }

  let hasMutatingField = false;

  if (raw.dkimSelector !== undefined) {
    if (!isValidDkimSelector(raw.dkimSelector)) {
      return {
        ok: false,
        code: 'INVALID_DKIM_SELECTOR',
        message: 'dkimSelector must be 1-63 valid DNS label characters.',
      };
    }
    output.dkimSelector = raw.dkimSelector.trim().toLowerCase();
    hasMutatingField = true;
  }

  if (raw.dkimPublicKeyPem !== undefined) {
    if (!isValidDkimPublicKeyPem(raw.dkimPublicKeyPem)) {
      return {
        ok: false,
        code: 'INVALID_DKIM_PUBLIC_KEY',
        message: 'dkimPublicKeyPem must contain valid PEM or base64 key material.',
      };
    }
    output.dkimPublicKeyPem = raw.dkimPublicKeyPem.trim();
    hasMutatingField = true;
  }

  if (raw.dmarcPolicy !== undefined) {
    if (!isValidDmarcPolicy(raw.dmarcPolicy)) {
      return {
        ok: false,
        code: 'INVALID_DMARC_POLICY',
        message: 'dmarcPolicy must be one of "none", "quarantine", or "reject".',
      };
    }
    output.dmarcPolicy = raw.dmarcPolicy;
    hasMutatingField = true;
  }

  if (raw.dmarcRua !== undefined) {
    if (typeof raw.dmarcRua !== 'string' || !MAILTO_URI_REGEX.test(raw.dmarcRua.trim())) {
      return {
        ok: false,
        code: 'INVALID_DMARC_RUA',
        message: 'dmarcRua must be a valid mailto: reporting URI.',
      };
    }
    output.dmarcRua = raw.dmarcRua.trim();
    hasMutatingField = true;
  }

  if (raw.spfInclude !== undefined) {
    if (!isValidSpfIncludeDomain(raw.spfInclude)) {
      return {
        ok: false,
        code: 'INVALID_SPF_INCLUDE',
        message: 'spfInclude must be a valid domain name.',
      };
    }
    output.spfInclude = normalizeDomain(raw.spfInclude);
    hasMutatingField = true;
  }

  if (raw.enforceStrict !== undefined) {
    if (typeof raw.enforceStrict !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_ENFORCE_STRICT',
        message: 'enforceStrict must be a boolean when provided.',
      };
    }
    output.enforceStrict = raw.enforceStrict;
    hasMutatingField = true;
  }

  if (!hasMutatingField) {
    return {
      ok: false,
      code: 'EMPTY_UPDATE',
      message: 'At least one policy field must be provided for update.',
    };
  }

  if (output.enforceStrict === true && output.dmarcPolicy === 'none') {
    return {
      ok: false,
      code: 'WEAK_DMARC_POLICY',
      message:
        'DMARC policy "none" is rejected when enforceStrict is true; use "quarantine" or "reject".',
    };
  }

  return { ok: true, value: output };
}
