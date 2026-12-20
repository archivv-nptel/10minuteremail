export type PlatformCode = 'P8_AETHER' | 'P1_MERIDIAN' | 'P3_KESTREL';
export type IntegrationStatus = 'integrated' | 'degraded' | 'standalone_only' | 'archived';

export interface CreatePlatformIntegrationInput {
  platformCode: PlatformCode;
  sdkVersion: string;
  participatingRepos: string[];
  wiredCapabilities: string[];
  standaloneIndependent?: boolean;
}

export interface UpdatePlatformIntegrationInput {
  expectedVersion: number;
  status?: IntegrationStatus;
  wiredCapabilities?: string[];
  standaloneIndependent?: boolean;
}

export interface PlatformIntegrationRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  platformCode: PlatformCode;
  sdkVersion: string;
  participatingRepos: string[];
  wiredCapabilities: string[];
  standaloneIndependent: boolean;
  status: IntegrationStatus;
  auditChecksum: string;
  integrationHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_PLATFORMS: readonly PlatformCode[] = ['P8_AETHER', 'P1_MERIDIAN', 'P3_KESTREL'];
const VALID_STATUSES: readonly IntegrationStatus[] = ['integrated', 'degraded', 'standalone_only', 'archived'];
const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;
const REPO_CODE_REGEX = /^R\d{2}$/;
const CAPABILITY_REGEX = /^[A-Z0-9][A-Z0-9_.-]{1,64}$/i;

export function verifyStandaloneIndependence(
  participatingRepos: readonly string[],
  standaloneIndependent: boolean,
): { valid: boolean; normalizedRepos: string[] } {
  const normalizedRepos = Array.from(new Set(participatingRepos.map((r) => r.trim().toUpperCase()))).sort();
  return {
    valid: standaloneIndependent && normalizedRepos.includes('R25'),
    normalizedRepos,
  };
}

export function validateCreatePlatformIntegrationInput(
  raw: unknown,
): ValidationResult<CreatePlatformIntegrationInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.platformCode !== 'string' || !VALID_PLATFORMS.includes(obj.platformCode as PlatformCode)) {
    errors.push(`platformCode must be one of: ${VALID_PLATFORMS.join(', ')}.`);
  }

  const sdkVersion = typeof obj.sdkVersion === 'string' ? obj.sdkVersion.trim() : '';
  if (!SEMVER_REGEX.test(sdkVersion)) {
    errors.push('sdkVersion must be a valid semver string (e.g. 1.0.0).');
  }

  const participatingRepos: string[] = [];
  if (!Array.isArray(obj.participatingRepos) || obj.participatingRepos.length === 0 || obj.participatingRepos.length > 16) {
    errors.push('participatingRepos must be a non-empty array of repository codes (e.g. R25, R28).');
  } else {
    for (const r of obj.participatingRepos) {
      if (typeof r !== 'string' || !REPO_CODE_REGEX.test(r.trim().toUpperCase())) {
        errors.push(`Invalid repository code: ${String(r)}`);
      } else {
        participatingRepos.push(r.trim().toUpperCase());
      }
    }
    if (!participatingRepos.includes('R25')) {
      errors.push('participatingRepos must include canonical owner R25.');
    }
  }

  const wiredCapabilities: string[] = [];
  if (!Array.isArray(obj.wiredCapabilities) || obj.wiredCapabilities.length === 0 || obj.wiredCapabilities.length > 40) {
    errors.push('wiredCapabilities must be a non-empty array of up to 40 capability IDs.');
  } else {
    for (const cap of obj.wiredCapabilities) {
      if (typeof cap !== 'string' || !CAPABILITY_REGEX.test(cap.trim())) {
        errors.push(`Invalid capability identifier: ${String(cap)}`);
      } else {
        wiredCapabilities.push(cap.trim());
      }
    }
  }

  const standaloneIndependent =
    obj.standaloneIndependent === undefined ? true : Boolean(obj.standaloneIndependent);
  if (!standaloneIndependent) {
    errors.push('standaloneIndependent must remain true to guarantee 100% standalone independence.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      platformCode: obj.platformCode as PlatformCode,
      sdkVersion,
      participatingRepos: Array.from(new Set(participatingRepos)).sort(),
      wiredCapabilities: Array.from(new Set(wiredCapabilities)).sort(),
      standaloneIndependent,
    },
  };
}

export function validateUpdatePlatformIntegrationInput(
  raw: unknown,
): ValidationResult<UpdatePlatformIntegrationInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: IntegrationStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as IntegrationStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as IntegrationStatus;
    }
  }

  let wiredCapabilities: string[] | undefined;
  if (obj.wiredCapabilities !== undefined) {
    if (!Array.isArray(obj.wiredCapabilities) || obj.wiredCapabilities.length === 0 || obj.wiredCapabilities.length > 40) {
      errors.push('wiredCapabilities must be a non-empty array of up to 40 capability IDs.');
    } else {
      wiredCapabilities = [];
      for (const cap of obj.wiredCapabilities) {
        if (typeof cap !== 'string' || !CAPABILITY_REGEX.test(cap.trim())) {
          errors.push(`Invalid capability identifier: ${String(cap)}`);
        } else {
          wiredCapabilities.push(cap.trim());
        }
      }
    }
  }

  let standaloneIndependent: boolean | undefined;
  if (obj.standaloneIndependent !== undefined) {
    if (typeof obj.standaloneIndependent !== 'boolean') {
      errors.push('standaloneIndependent must be a boolean.');
    } else if (!obj.standaloneIndependent) {
      errors.push('standaloneIndependent cannot be disabled.');
    } else {
      standaloneIndependent = obj.standaloneIndependent;
    }
  }

  if (status === undefined && wiredCapabilities === undefined && standaloneIndependent === undefined) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(wiredCapabilities !== undefined ? { wiredCapabilities: Array.from(new Set(wiredCapabilities)).sort() } : {}),
      ...(standaloneIndependent !== undefined ? { standaloneIndependent } : {}),
    },
  };
}
