export type TrackerProxyStatus = 'active' | 'paused';

export const DEFAULT_PROXY_BASE_URL = 'https://img-proxy.10minuteremail.local/p';

export interface TrackerSanitizePolicyRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  policyName: string;
  stripUtmParams: boolean;
  blockOneByOnePixels: boolean;
  proxyRemoteImages: boolean;
  proxyBaseUrl: string;
  status: TrackerProxyStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateTrackerPolicyInput {
  idempotencyKey: string;
  policyName: string;
  stripUtmParams?: boolean;
  blockOneByOnePixels?: boolean;
  proxyRemoteImages?: boolean;
  proxyBaseUrl?: string;
}

export interface UpdateTrackerPolicyInput {
  policyName?: string;
  stripUtmParams?: boolean;
  blockOneByOnePixels?: boolean;
  proxyRemoteImages?: boolean;
  status?: TrackerProxyStatus;
  expectedVersion: number;
}

export interface SanitizeHtmlResult {
  policyId: string;
  sanitizedHtml: string;
  pixelsBlocked: number;
  utmParamsStripped: number;
  imagesProxied: number;
  sanitizedAt: string;
}

export interface TrackerProxyUsageSummary {
  tenantId: string;
  totalEmailsSanitized: number;
  totalPixelsBlocked: number;
  totalUtmStripped: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<TrackerProxyStatus>(['active', 'paused']);

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function validateCreateTrackerPolicyInput(
  input: unknown,
): ValidationOutcome<CreateTrackerPolicyInput> {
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

  const policyName = typeof obj.policyName === 'string' ? obj.policyName.trim() : '';
  if (policyName.length < 2 || policyName.length > 128) {
    return {
      ok: false,
      code: 'INVALID_POLICY_NAME',
      message: 'policyName must be 2-128 characters.',
    };
  }

  const stripUtmParams = obj.stripUtmParams === undefined ? true : Boolean(obj.stripUtmParams);
  const blockOneByOnePixels =
    obj.blockOneByOnePixels === undefined ? true : Boolean(obj.blockOneByOnePixels);
  const proxyRemoteImages =
    obj.proxyRemoteImages === undefined ? true : Boolean(obj.proxyRemoteImages);

  let proxyBaseUrl = DEFAULT_PROXY_BASE_URL;
  if (obj.proxyBaseUrl !== undefined && obj.proxyBaseUrl !== null && obj.proxyBaseUrl !== '') {
    if (typeof obj.proxyBaseUrl !== 'string' || !isValidHttpsUrl(obj.proxyBaseUrl.trim())) {
      return {
        ok: false,
        code: 'INVALID_PROXY_BASE_URL',
        message: 'proxyBaseUrl must be a valid https URL.',
      };
    }
    proxyBaseUrl = obj.proxyBaseUrl.trim();
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      policyName,
      stripUtmParams,
      blockOneByOnePixels,
      proxyRemoteImages,
      proxyBaseUrl,
    },
  };
}

export function validateUpdateTrackerPolicyInput(
  input: unknown,
): ValidationOutcome<UpdateTrackerPolicyInput> {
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

  const out: UpdateTrackerPolicyInput = { expectedVersion };

  if (obj.policyName !== undefined) {
    const policyName = typeof obj.policyName === 'string' ? obj.policyName.trim() : '';
    if (policyName.length < 2 || policyName.length > 128) {
      return {
        ok: false,
        code: 'INVALID_POLICY_NAME',
        message: 'policyName must be 2-128 characters.',
      };
    }
    out.policyName = policyName;
  }

  if (obj.stripUtmParams !== undefined) {
    out.stripUtmParams = Boolean(obj.stripUtmParams);
  }

  if (obj.blockOneByOnePixels !== undefined) {
    out.blockOneByOnePixels = Boolean(obj.blockOneByOnePixels);
  }

  if (obj.proxyRemoteImages !== undefined) {
    out.proxyRemoteImages = Boolean(obj.proxyRemoteImages);
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as TrackerProxyStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active or paused.',
      };
    }
    out.status = obj.status as TrackerProxyStatus;
  }

  return { ok: true, value: out };
}
