export type SovereignRegion = 'EU' | 'IN' | 'US';

export type SovereignPinStatus = 'pinned' | 'external_redirect' | 'paused';

export interface SovereignPinRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domainName: string;
  region: SovereignRegion;
  pinnedMxHost: string;
  complianceRegime: string;
  webhookUrl: string;
  crossBorderHops: number;
  status: SovereignPinStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSovereignPinInput {
  idempotencyKey: string;
  domainName: string;
  region: SovereignRegion;
  webhookUrl: string;
  externalSenderFallback: boolean;
}

export interface UpdateSovereignPinInput {
  region?: SovereignRegion;
  webhookUrl?: string;
  status?: SovereignPinStatus;
  expectedVersion: number;
}

export interface SovereignPinUsageSummary {
  tenantId: string;
  totalPinsConfigured: number;
  totalCrossBorderBlocked: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_REGIONS = new Set<SovereignRegion>(['EU', 'IN', 'US']);
const VALID_STATUSES = new Set<SovereignPinStatus>(['pinned', 'external_redirect', 'paused']);
const DOMAIN_REGEX = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

export function validateCreateSovereignPinInput(
  input: unknown,
): ValidationOutcome<CreateSovereignPinInput> {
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

  const domainName = typeof obj.domainName === 'string' ? obj.domainName.trim().toLowerCase() : '';
  if (!DOMAIN_REGEX.test(domainName)) {
    return { ok: false, code: 'INVALID_DOMAIN_NAME', message: 'domainName must be a valid domain.' };
  }

  const region = typeof obj.region === 'string' ? obj.region.trim().toUpperCase() : '';
  if (!VALID_REGIONS.has(region as SovereignRegion)) {
    return { ok: false, code: 'INVALID_REGION', message: 'region must be EU, IN, or US.' };
  }

  const webhookUrl = typeof obj.webhookUrl === 'string' ? obj.webhookUrl.trim() : '';
  if (!isValidHttpsUrl(webhookUrl)) {
    return { ok: false, code: 'INVALID_WEBHOOK_URL', message: 'webhookUrl must be a valid https URL.' };
  }

  if (obj.externalSenderFallback !== undefined && typeof obj.externalSenderFallback !== 'boolean') {
    return {
      ok: false,
      code: 'INVALID_EXTERNAL_SENDER_FALLBACK',
      message: 'externalSenderFallback must be a boolean.',
    };
  }
  const externalSenderFallback = obj.externalSenderFallback ?? false;

  return {
    ok: true,
    value: {
      idempotencyKey,
      domainName,
      region: region as SovereignRegion,
      webhookUrl,
      externalSenderFallback,
    },
  };
}

export function validateUpdateSovereignPinInput(
  input: unknown,
): ValidationOutcome<UpdateSovereignPinInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateSovereignPinInput = { expectedVersion };

  if (obj.region !== undefined) {
    const region = typeof obj.region === 'string' ? obj.region.trim().toUpperCase() : '';
    if (!VALID_REGIONS.has(region as SovereignRegion)) {
      return { ok: false, code: 'INVALID_REGION', message: 'region must be EU, IN, or US.' };
    }
    out.region = region as SovereignRegion;
  }

  if (obj.webhookUrl !== undefined) {
    const webhookUrl = typeof obj.webhookUrl === 'string' ? obj.webhookUrl.trim() : '';
    if (!isValidHttpsUrl(webhookUrl)) {
      return { ok: false, code: 'INVALID_WEBHOOK_URL', message: 'webhookUrl must be a valid https URL.' };
    }
    out.webhookUrl = webhookUrl;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as SovereignPinStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be pinned, external_redirect, or paused.',
      };
    }
    out.status = obj.status as SovereignPinStatus;
  }

  return { ok: true, value: out };
}
