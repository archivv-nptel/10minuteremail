export type ReleaseStatus = 'reconciled' | 'drifted' | 'rolled_back' | 'archived';

export interface GitOpsManifest {
  apiVersion: string;
  releaseName: string;
  chartVersion: string;
  airgapRegistry: string;
  replicas: number;
  offlineOnly: boolean;
}

export interface CreateSovereignReleaseInput {
  releaseName: string;
  chartVersion: string;
  airgapRegistry: string;
  replicas?: number;
}

export interface UpdateSovereignReleaseInput {
  expectedVersion: number;
  status?: ReleaseStatus;
  replicas?: number;
  chartVersion?: string;
}

export interface SovereignReleaseRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  releaseName: string;
  chartVersion: string;
  airgapRegistry: string;
  replicas: number;
  gitopsManifest: GitOpsManifest;
  gitopsDigestSha256: string;
  bootEstimateSeconds: number;
  status: ReleaseStatus;
  auditChecksum: string;
  releaseHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly ReleaseStatus[] = ['reconciled', 'drifted', 'rolled_back', 'archived'];
const RELEASE_NAME_REGEX = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$/;
const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;
const REGISTRY_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9.-]*(?::\d{1,5})?(?:\/[a-zA-Z0-9._-]+)*$/;

const DEFAULT_REPLICAS = 3;
const MIN_REPLICAS = 1;
const MAX_REPLICAS = 20;
const MAX_COLD_BOOT_SECONDS = 89;

export function reconcileGitOpsManifest(input: CreateSovereignReleaseInput): {
  manifest: GitOpsManifest;
  bootEstimateSeconds: number;
} {
  const rawReplicas = input.replicas ?? DEFAULT_REPLICAS;
  const replicas = Math.max(MIN_REPLICAS, Math.min(Math.trunc(rawReplicas), MAX_REPLICAS));
  const manifest: GitOpsManifest = {
    apiVersion: 'sovereign.helm.io/v1',
    releaseName: input.releaseName.trim(),
    chartVersion: input.chartVersion.trim(),
    airgapRegistry: input.airgapRegistry.trim(),
    replicas,
    offlineOnly: true,
  };
  const bootEstimateSeconds = Math.min(MAX_COLD_BOOT_SECONDS, 24 + replicas * 3);
  return { manifest, bootEstimateSeconds };
}

export function validateCreateSovereignReleaseInput(
  raw: unknown,
): ValidationResult<CreateSovereignReleaseInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const releaseName = typeof obj.releaseName === 'string' ? obj.releaseName.trim() : '';
  if (!RELEASE_NAME_REGEX.test(releaseName)) {
    errors.push('releaseName must be 3-63 lowercase alphanumeric characters or hyphens.');
  }

  const chartVersion = typeof obj.chartVersion === 'string' ? obj.chartVersion.trim() : '';
  if (!SEMVER_REGEX.test(chartVersion)) {
    errors.push('chartVersion must be a valid semantic version (e.g., 1.2.3).');
  }

  const airgapRegistry = typeof obj.airgapRegistry === 'string' ? obj.airgapRegistry.trim() : '';
  if (airgapRegistry.length < 3 || airgapRegistry.length > 255 || !REGISTRY_REGEX.test(airgapRegistry)) {
    errors.push('airgapRegistry must be a valid registry hostname with optional port and path.');
  }

  let replicas = DEFAULT_REPLICAS;
  if (obj.replicas !== undefined) {
    if (
      typeof obj.replicas !== 'number' ||
      !Number.isInteger(obj.replicas) ||
      obj.replicas < MIN_REPLICAS ||
      obj.replicas > MAX_REPLICAS
    ) {
      errors.push(`replicas must be an integer between ${MIN_REPLICAS} and ${MAX_REPLICAS}.`);
    } else {
      replicas = obj.replicas;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      releaseName,
      chartVersion,
      airgapRegistry,
      replicas,
    },
  };
}

export function validateUpdateSovereignReleaseInput(
  raw: unknown,
): ValidationResult<UpdateSovereignReleaseInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: ReleaseStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as ReleaseStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as ReleaseStatus;
    }
  }

  let replicas: number | undefined;
  if (obj.replicas !== undefined) {
    if (
      typeof obj.replicas !== 'number' ||
      !Number.isInteger(obj.replicas) ||
      obj.replicas < MIN_REPLICAS ||
      obj.replicas > MAX_REPLICAS
    ) {
      errors.push(`replicas must be an integer between ${MIN_REPLICAS} and ${MAX_REPLICAS}.`);
    } else {
      replicas = obj.replicas;
    }
  }

  let chartVersion: string | undefined;
  if (obj.chartVersion !== undefined) {
    if (typeof obj.chartVersion !== 'string' || !SEMVER_REGEX.test(obj.chartVersion.trim())) {
      errors.push('chartVersion must be a valid semantic version (e.g., 1.2.3).');
    } else {
      chartVersion = obj.chartVersion.trim();
    }
  }

  if (status === undefined && replicas === undefined && chartVersion === undefined) {
    errors.push('At least one of status, replicas, or chartVersion must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(replicas !== undefined ? { replicas } : {}),
      ...(chartVersion !== undefined ? { chartVersion } : {}),
    },
  };
}
