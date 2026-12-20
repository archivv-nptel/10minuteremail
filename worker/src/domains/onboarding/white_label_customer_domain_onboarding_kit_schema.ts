export type DomainOnboardingStatus = 'pending_dns' | 'propagating' | 'verified' | 'failed';

export interface DomainOnboardingRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  customerDomain: string;
  dkimSelector: string;
  dkimPublicKeyHint: string;
  domainConnectProvider: string;
  propagationWebhookUrl: string | null;
  spfVerified: boolean;
  dkimVerified: boolean;
  dmarcVerified: boolean;
  status: DomainOnboardingStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateDomainOnboardingInput {
  idempotencyKey: string;
  customerDomain: string;
  dkimSelector: string;
  domainConnectProvider: string;
  propagationWebhookUrl?: string;
}

export interface UpdateDomainOnboardingInput {
  spfVerified?: boolean;
  dkimVerified?: boolean;
  dmarcVerified?: boolean;
  status?: DomainOnboardingStatus;
  expectedVersion: number;
}

export interface DomainOnboardingUsageSummary {
  tenantId: string;
  totalDomainsStarted: number;
  totalDomainsVerified: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const DKIM_SELECTOR_RE = /^[a-zA-Z0-9]{2,32}$/;
const VALID_STATUSES = new Set<DomainOnboardingStatus>([
  'pending_dns',
  'propagating',
  'verified',
  'failed',
]);

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

export function validateCreateDomainOnboardingInput(
  input: unknown,
): ValidationOutcome<CreateDomainOnboardingInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const customerDomain =
    typeof obj.customerDomain === 'string' ? obj.customerDomain.trim().toLowerCase() : '';
  if (customerDomain.length > 253 || !DOMAIN_RE.test(customerDomain)) {
    return {
      ok: false,
      code: 'INVALID_CUSTOMER_DOMAIN',
      message: 'customerDomain must be a valid domain name.',
    };
  }

  let dkimSelector = 'remail1';
  if (obj.dkimSelector !== undefined) {
    if (typeof obj.dkimSelector !== 'string') {
      return {
        ok: false,
        code: 'INVALID_DKIM_SELECTOR',
        message: 'dkimSelector must be an alphanumeric string of 2-32 characters.',
      };
    }
    const trimmed = obj.dkimSelector.trim();
    if (!DKIM_SELECTOR_RE.test(trimmed)) {
      return {
        ok: false,
        code: 'INVALID_DKIM_SELECTOR',
        message: 'dkimSelector must be an alphanumeric string of 2-32 characters.',
      };
    }
    dkimSelector = trimmed;
  }

  let domainConnectProvider = 'auto';
  if (obj.domainConnectProvider !== undefined) {
    if (typeof obj.domainConnectProvider !== 'string') {
      return {
        ok: false,
        code: 'INVALID_DOMAIN_CONNECT_PROVIDER',
        message: 'domainConnectProvider must be a non-empty string.',
      };
    }
    const trimmed = obj.domainConnectProvider.trim();
    if (trimmed.length < 1 || trimmed.length > 64) {
      return {
        ok: false,
        code: 'INVALID_DOMAIN_CONNECT_PROVIDER',
        message: 'domainConnectProvider must be 1-64 characters.',
      };
    }
    domainConnectProvider = trimmed;
  }

  const out: CreateDomainOnboardingInput = {
    idempotencyKey,
    customerDomain,
    dkimSelector,
    domainConnectProvider,
  };

  if (obj.propagationWebhookUrl !== undefined) {
    if (typeof obj.propagationWebhookUrl !== 'string') {
      return {
        ok: false,
        code: 'INVALID_WEBHOOK_URL',
        message: 'propagationWebhookUrl must be a valid https URL.',
      };
    }
    const trimmed = obj.propagationWebhookUrl.trim();
    if (trimmed.length === 0 || !isValidHttpsUrl(trimmed)) {
      return {
        ok: false,
        code: 'INVALID_WEBHOOK_URL',
        message: 'propagationWebhookUrl must be a valid https URL.',
      };
    }
    out.propagationWebhookUrl = trimmed;
  }

  return { ok: true, value: out };
}

export function validateUpdateDomainOnboardingInput(
  input: unknown,
): ValidationOutcome<UpdateDomainOnboardingInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateDomainOnboardingInput = { expectedVersion };

  if (obj.spfVerified !== undefined) {
    if (typeof obj.spfVerified !== 'boolean') {
      return { ok: false, code: 'INVALID_SPF_VERIFIED', message: 'spfVerified must be a boolean.' };
    }
    out.spfVerified = obj.spfVerified;
  }

  if (obj.dkimVerified !== undefined) {
    if (typeof obj.dkimVerified !== 'boolean') {
      return { ok: false, code: 'INVALID_DKIM_VERIFIED', message: 'dkimVerified must be a boolean.' };
    }
    out.dkimVerified = obj.dkimVerified;
  }

  if (obj.dmarcVerified !== undefined) {
    if (typeof obj.dmarcVerified !== 'boolean') {
      return { ok: false, code: 'INVALID_DMARC_VERIFIED', message: 'dmarcVerified must be a boolean.' };
    }
    out.dmarcVerified = obj.dmarcVerified;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as DomainOnboardingStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be pending_dns, propagating, verified, or failed.',
      };
    }
    out.status = obj.status as DomainOnboardingStatus;
  }

  return { ok: true, value: out };
}
