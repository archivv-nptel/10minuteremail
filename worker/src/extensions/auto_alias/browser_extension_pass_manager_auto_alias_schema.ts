export type PassManagerClient =
  | 'chrome_ext'
  | 'firefox_ext'
  | 'safari_ext'
  | '1password'
  | 'bitwarden';

export type AutoAliasStatus = 'active' | 'blocked_fallback' | 'revoked';

export interface AutoAliasRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  siteDomain: string;
  client: PassManagerClient;
  generatedAlias: string;
  poolDomain: string;
  fallbackApplied: boolean;
  status: AutoAliasStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAutoAliasInput {
  idempotencyKey: string;
  siteDomain: string;
  client: PassManagerClient;
  blocklistedDomain: boolean;
  customDomainPool: string;
}

export interface UpdateAutoAliasInput {
  status?: AutoAliasStatus;
  customDomainPool?: string;
  expectedVersion: number;
}

export interface AutoAliasUsageSummary {
  tenantId: string;
  totalAliasesGenerated: number;
  totalFallbackPoolUsed: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

export const DEFAULT_ALIAS_POOL_DOMAIN = 'alias.10minuteremail.local';
export const DEFAULT_FALLBACK_POOL_DOMAIN = 'custom-pool.10minuteremail.local';

const VALID_CLIENTS = new Set<PassManagerClient>([
  'chrome_ext',
  'firefox_ext',
  'safari_ext',
  '1password',
  'bitwarden',
]);

const VALID_STATUSES = new Set<AutoAliasStatus>(['active', 'blocked_fallback', 'revoked']);

const DOMAIN_REGEX =
  /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isValidDomain(domain: string): boolean {
  return domain.length >= 3 && domain.length <= 253 && DOMAIN_REGEX.test(domain);
}

export function validateCreateAutoAliasInput(
  input: unknown,
): ValidationOutcome<CreateAutoAliasInput> {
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

  const siteDomain = typeof obj.siteDomain === 'string' ? obj.siteDomain.trim().toLowerCase() : '';
  if (!isValidDomain(siteDomain)) {
    return {
      ok: false,
      code: 'INVALID_SITE_DOMAIN',
      message: 'siteDomain must be a valid domain name (3-253 characters).',
    };
  }

  const rawClient = obj.client === undefined ? 'chrome_ext' : obj.client;
  if (typeof rawClient !== 'string' || !VALID_CLIENTS.has(rawClient as PassManagerClient)) {
    return {
      ok: false,
      code: 'INVALID_CLIENT',
      message: 'client must be chrome_ext, firefox_ext, safari_ext, 1password, or bitwarden.',
    };
  }
  const client = rawClient as PassManagerClient;

  if (obj.blocklistedDomain !== undefined && typeof obj.blocklistedDomain !== 'boolean') {
    return {
      ok: false,
      code: 'INVALID_BLOCKLISTED_DOMAIN',
      message: 'blocklistedDomain must be a boolean.',
    };
  }
  const blocklistedDomain = obj.blocklistedDomain === true;

  let customDomainPool = DEFAULT_ALIAS_POOL_DOMAIN;
  if (obj.customDomainPool !== undefined) {
    if (typeof obj.customDomainPool !== 'string') {
      return {
        ok: false,
        code: 'INVALID_CUSTOM_DOMAIN_POOL',
        message: 'customDomainPool must be a valid domain name (3-253 characters).',
      };
    }
    const candidate = obj.customDomainPool.trim().toLowerCase();
    if (!isValidDomain(candidate)) {
      return {
        ok: false,
        code: 'INVALID_CUSTOM_DOMAIN_POOL',
        message: 'customDomainPool must be a valid domain name (3-253 characters).',
      };
    }
    customDomainPool = candidate;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      siteDomain,
      client,
      blocklistedDomain,
      customDomainPool,
    },
  };
}

export function validateUpdateAutoAliasInput(
  input: unknown,
): ValidationOutcome<UpdateAutoAliasInput> {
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

  const out: UpdateAutoAliasInput = { expectedVersion };

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as AutoAliasStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active, blocked_fallback, or revoked.',
      };
    }
    out.status = obj.status as AutoAliasStatus;
  }

  if (obj.customDomainPool !== undefined) {
    if (typeof obj.customDomainPool !== 'string') {
      return {
        ok: false,
        code: 'INVALID_CUSTOM_DOMAIN_POOL',
        message: 'customDomainPool must be a valid domain name (3-253 characters).',
      };
    }
    const candidate = obj.customDomainPool.trim().toLowerCase();
    if (!isValidDomain(candidate)) {
      return {
        ok: false,
        code: 'INVALID_CUSTOM_DOMAIN_POOL',
        message: 'customDomainPool must be a valid domain name (3-253 characters).',
      };
    }
    out.customDomainPool = candidate;
  }

  return { ok: true, value: out };
}
