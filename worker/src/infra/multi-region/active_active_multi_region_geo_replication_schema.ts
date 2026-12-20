export type RegionCode = 'us-east' | 'us-west' | 'eu-central' | 'ap-south' | 'ap-northeast';
export type ResidencyPolicy = 'EU_ONLY' | 'IN_ONLY' | 'US_ONLY' | 'GLOBAL';
export type ShardStatus = 'active' | 'failover' | 'degraded' | 'archived';

export interface CreateRegionalShardInput {
  homeRegion: RegionCode;
  replicaRegions: RegionCode[];
  residencyPolicy: ResidencyPolicy;
  vectorClock?: Record<string, number>;
}

export interface UpdateRegionalShardInput {
  expectedVersion: number;
  status?: ShardStatus;
  vectorClock?: Record<string, number>;
  replicaRegions?: RegionCode[];
}

export interface RegionalShardRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  homeRegion: RegionCode;
  replicaRegions: RegionCode[];
  residencyPolicy: ResidencyPolicy;
  vectorClock: Record<string, number>;
  estimatedP95TtfbMs: number;
  meetsTtfbSla: boolean;
  status: ShardStatus;
  auditChecksum: string;
  shardHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_REGIONS: readonly RegionCode[] = [
  'us-east',
  'us-west',
  'eu-central',
  'ap-south',
  'ap-northeast',
];
const VALID_RESIDENCY_POLICIES: readonly ResidencyPolicy[] = [
  'EU_ONLY',
  'IN_ONLY',
  'US_ONLY',
  'GLOBAL',
];
const VALID_STATUSES: readonly ShardStatus[] = ['active', 'failover', 'degraded', 'archived'];

const POLICY_ALLOWED_REGIONS: Record<ResidencyPolicy, readonly RegionCode[]> = {
  EU_ONLY: ['eu-central'],
  IN_ONLY: ['ap-south'],
  US_ONLY: ['us-east', 'us-west'],
  GLOBAL: VALID_REGIONS,
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseVectorClock(
  raw: unknown,
): { ok: true; value: Record<string, number> } | { ok: false; error: string } {
  if (!isPlainRecord(raw)) {
    return { ok: false, error: 'vectorClock must be an object mapping region/node IDs to non-negative integers.' };
  }
  const normalized: Record<string, number> = {};
  for (const [key, val] of Object.entries(raw)) {
    const cleanKey = key.trim();
    if (!cleanKey || cleanKey === '__proto__' || cleanKey === 'constructor' || cleanKey === 'prototype') {
      return { ok: false, error: `Invalid vectorClock key: ${key}` };
    }
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
      return { ok: false, error: `vectorClock["${cleanKey}"] must be a non-negative integer.` };
    }
    normalized[cleanKey] = val;
  }
  const sorted: Record<string, number> = {};
  for (const key of Object.keys(normalized).sort()) {
    sorted[key] = normalized[key];
  }
  return { ok: true, value: sorted };
}

export function mergeVectorClocks(
  local: Record<string, number>,
  remote: Record<string, number>,
): Record<string, number> {
  const keys = Array.from(new Set([...Object.keys(local), ...Object.keys(remote)])).sort();
  const merged: Record<string, number> = {};
  for (const key of keys) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    const localVal = Number.isFinite(local[key]) ? Math.max(0, Math.floor(local[key])) : 0;
    const remoteVal = Number.isFinite(remote[key]) ? Math.max(0, Math.floor(remote[key])) : 0;
    merged[key] = Math.max(localVal, remoteVal);
  }
  return merged;
}

export function estimateGeoTtfbMs(
  homeRegion: RegionCode,
  replicaRegions: readonly RegionCode[],
): number {
  const uniqueRegions = new Set<RegionCode>([homeRegion, ...replicaRegions]);
  if (uniqueRegions.size >= 4) {
    return 32;
  }
  if (uniqueRegions.size === 3) {
    return 44;
  }
  if (uniqueRegions.size === 2) {
    return 58;
  }
  // Single home-pinned region stays under the 80ms SLA threshold.
  return 72;
}

export function validateCreateRegionalShardInput(
  raw: unknown,
): ValidationResult<CreateRegionalShardInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  const homeRegionRaw = raw.homeRegion;
  const homeRegionValid =
    typeof homeRegionRaw === 'string' && VALID_REGIONS.includes(homeRegionRaw as RegionCode);
  if (!homeRegionValid) {
    errors.push(`homeRegion must be one of: ${VALID_REGIONS.join(', ')}.`);
  }

  const policyRaw = raw.residencyPolicy;
  const policyValid =
    typeof policyRaw === 'string' &&
    VALID_RESIDENCY_POLICIES.includes(policyRaw as ResidencyPolicy);
  if (!policyValid) {
    errors.push(`residencyPolicy must be one of: ${VALID_RESIDENCY_POLICIES.join(', ')}.`);
  }

  const replicaRegions: RegionCode[] = [];
  if (!Array.isArray(raw.replicaRegions) || raw.replicaRegions.length > VALID_REGIONS.length) {
    errors.push(
      `replicaRegions must be an array of up to ${VALID_REGIONS.length} valid region codes.`,
    );
  } else {
    for (const region of raw.replicaRegions) {
      if (typeof region !== 'string' || !VALID_REGIONS.includes(region as RegionCode)) {
        errors.push(`Invalid replica region: ${String(region)}`);
      } else {
        replicaRegions.push(region as RegionCode);
      }
    }
  }

  if (homeRegionValid && policyValid) {
    const policy = policyRaw as ResidencyPolicy;
    const allowed = POLICY_ALLOWED_REGIONS[policy];
    const homeRegion = homeRegionRaw as RegionCode;
    if (!allowed.includes(homeRegion)) {
      errors.push(
        `homeRegion "${homeRegion}" violates residencyPolicy "${policy}". Allowed: ${allowed.join(', ')}.`,
      );
    }
    for (const replica of replicaRegions) {
      if (!allowed.includes(replica)) {
        errors.push(
          `replicaRegion "${replica}" violates residencyPolicy "${policy}". Allowed: ${allowed.join(', ')}.`,
        );
      }
    }
  }

  let vectorClock: Record<string, number> | undefined;
  if (raw.vectorClock !== undefined) {
    const parsedClock = parseVectorClock(raw.vectorClock);
    if (!parsedClock.ok) {
      errors.push(parsedClock.error);
    } else {
      vectorClock = parsedClock.value;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      homeRegion: homeRegionRaw as RegionCode,
      replicaRegions: Array.from(new Set(replicaRegions)).sort(),
      residencyPolicy: policyRaw as ResidencyPolicy,
      ...(vectorClock !== undefined ? { vectorClock } : {}),
    },
  };
}

export function validateUpdateRegionalShardInput(
  raw: unknown,
): ValidationResult<UpdateRegionalShardInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: ShardStatus | undefined;
  if (raw.status !== undefined) {
    if (typeof raw.status !== 'string' || !VALID_STATUSES.includes(raw.status as ShardStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = raw.status as ShardStatus;
    }
  }

  let vectorClock: Record<string, number> | undefined;
  if (raw.vectorClock !== undefined) {
    const parsedClock = parseVectorClock(raw.vectorClock);
    if (!parsedClock.ok) {
      errors.push(parsedClock.error);
    } else {
      vectorClock = parsedClock.value;
    }
  }

  let replicaRegions: RegionCode[] | undefined;
  if (raw.replicaRegions !== undefined) {
    if (!Array.isArray(raw.replicaRegions) || raw.replicaRegions.length > VALID_REGIONS.length) {
      errors.push(
        `replicaRegions must be an array of up to ${VALID_REGIONS.length} valid region codes.`,
      );
    } else {
      replicaRegions = [];
      for (const region of raw.replicaRegions) {
        if (typeof region !== 'string' || !VALID_REGIONS.includes(region as RegionCode)) {
          errors.push(`Invalid replica region: ${String(region)}`);
        } else {
          replicaRegions.push(region as RegionCode);
        }
      }
      replicaRegions = Array.from(new Set(replicaRegions)).sort();
    }
  }

  if (status === undefined && vectorClock === undefined && replicaRegions === undefined) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: raw.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(vectorClock !== undefined ? { vectorClock } : {}),
      ...(replicaRegions !== undefined ? { replicaRegions } : {}),
    },
  };
}
