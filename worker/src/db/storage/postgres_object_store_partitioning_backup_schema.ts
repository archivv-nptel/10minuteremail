export type StorageTier = 'hot' | 'warm' | 'cold' | 'glacier';

export type PartitionStatus = 'active' | 'compacting' | 'backed_up' | 'archived';

export interface CreatePartitionInput {
  timeWindowStart: string;
  timeWindowEnd: string;
  storageTier?: StorageTier;
  retentionDays?: number;
  shardCount?: number;
  objectKeys?: string[];
}

export interface UpdatePartitionInput {
  expectedVersion: number;
  storageTier?: StorageTier;
  retentionDays?: number;
  status?: PartitionStatus;
}

export interface BackupManifest {
  schemaVersion: '1.0';
  tenantId: string;
  partitionKey: string;
  shardBucket: number;
  timeWindowStart: string;
  timeWindowEnd: string;
  storageTier: StorageTier;
  retentionDays: number;
  objectKeys: string[];
  objectCount: number;
  generatedAt: string;
}

export interface StoragePartitionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  partitionKey: string;
  shardBucket: number;
  timeWindowStart: string;
  timeWindowEnd: string;
  storageTier: StorageTier;
  retentionDays: number;
  backupManifestJson: string;
  backupChecksumSha256: string;
  status: PartitionStatus;
  auditChecksum: string;
  partitionHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

export const STORAGE_TIERS: readonly StorageTier[] = [
  'hot',
  'warm',
  'cold',
  'glacier',
];

export const PARTITION_STATUSES: readonly PartitionStatus[] = [
  'active',
  'compacting',
  'backed_up',
  'archived',
];

export const DEFAULT_STORAGE_TIER: StorageTier = 'hot';
export const DEFAULT_RETENTION_DAYS = 30;
export const DEFAULT_SHARD_COUNT = 64;
export const MIN_RETENTION_DAYS = 1;
export const MAX_RETENTION_DAYS = 3650;
export const MIN_SHARD_COUNT = 1;
export const MAX_SHARD_COUNT = 4096;
export const MAX_OBJECT_KEYS = 500;
export const MAX_OBJECT_KEY_LENGTH = 512;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStorageTier(value: unknown): value is StorageTier {
  return typeof value === 'string' && STORAGE_TIERS.includes(value as StorageTier);
}

function isPartitionStatus(value: unknown): value is PartitionStatus {
  return (
    typeof value === 'string' &&
    PARTITION_STATUSES.includes(value as PartitionStatus)
  );
}

function parseIsoTimestampMs(value: unknown): number | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    return null;
  }
  return parsed;
}

function isSafeObjectKey(key: string): boolean {
  if (key.length === 0 || key.length > MAX_OBJECT_KEY_LENGTH) {
    return false;
  }
  if (key.startsWith('/') || key.includes('..') || key.includes('\0')) {
    return false;
  }
  return true;
}

export function validateCreatePartitionInput(
  raw: unknown,
): ValidationResult<CreatePartitionInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['input must be a JSON object'] };
  }

  const errors: string[] = [];

  const startMs = parseIsoTimestampMs(raw.timeWindowStart);
  if (startMs === null) {
    errors.push('timeWindowStart must be a valid ISO-8601 timestamp string');
  }

  const endMs = parseIsoTimestampMs(raw.timeWindowEnd);
  if (endMs === null) {
    errors.push('timeWindowEnd must be a valid ISO-8601 timestamp string');
  }

  if (startMs !== null && endMs !== null && endMs <= startMs) {
    errors.push('timeWindowEnd must be strictly after timeWindowStart');
  }

  let storageTier: StorageTier = DEFAULT_STORAGE_TIER;
  if (raw.storageTier !== undefined) {
    if (!isStorageTier(raw.storageTier)) {
      errors.push(
        `storageTier must be one of: ${STORAGE_TIERS.join(', ')}`,
      );
    } else {
      storageTier = raw.storageTier;
    }
  }

  let retentionDays = DEFAULT_RETENTION_DAYS;
  if (raw.retentionDays !== undefined) {
    if (
      typeof raw.retentionDays !== 'number' ||
      !Number.isInteger(raw.retentionDays) ||
      raw.retentionDays < MIN_RETENTION_DAYS ||
      raw.retentionDays > MAX_RETENTION_DAYS
    ) {
      errors.push(
        `retentionDays must be an integer between ${MIN_RETENTION_DAYS} and ${MAX_RETENTION_DAYS}`,
      );
    } else {
      retentionDays = raw.retentionDays;
    }
  }

  let shardCount = DEFAULT_SHARD_COUNT;
  if (raw.shardCount !== undefined) {
    if (
      typeof raw.shardCount !== 'number' ||
      !Number.isInteger(raw.shardCount) ||
      raw.shardCount < MIN_SHARD_COUNT ||
      raw.shardCount > MAX_SHARD_COUNT
    ) {
      errors.push(
        `shardCount must be an integer between ${MIN_SHARD_COUNT} and ${MAX_SHARD_COUNT}`,
      );
    } else {
      shardCount = raw.shardCount;
    }
  }

  const objectKeys: string[] = [];
  if (raw.objectKeys !== undefined) {
    if (!Array.isArray(raw.objectKeys)) {
      errors.push('objectKeys must be an array of strings');
    } else if (raw.objectKeys.length > MAX_OBJECT_KEYS) {
      errors.push(`objectKeys cannot exceed ${MAX_OBJECT_KEYS} entries`);
    } else {
      const seen = new Set<string>();
      for (let i = 0; i < raw.objectKeys.length; i += 1) {
        const entry = raw.objectKeys[i];
        if (typeof entry !== 'string') {
          errors.push(`objectKeys[${i}] must be a string`);
          continue;
        }
        const trimmed = entry.trim();
        if (!isSafeObjectKey(trimmed)) {
          errors.push(
            `objectKeys[${i}] must be a non-empty relative key without path traversal`,
          );
          continue;
        }
        if (!seen.has(trimmed)) {
          seen.add(trimmed);
          objectKeys.push(trimmed);
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      timeWindowStart: new Date(startMs as number).toISOString(),
      timeWindowEnd: new Date(endMs as number).toISOString(),
      storageTier,
      retentionDays,
      shardCount,
      objectKeys,
    },
  };
}

export function validateUpdatePartitionInput(
  raw: unknown,
): ValidationResult<UpdatePartitionInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['input must be a JSON object'] };
  }

  const errors: string[] = [];

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer');
  }

  let storageTier: StorageTier | undefined;
  if (raw.storageTier !== undefined) {
    if (!isStorageTier(raw.storageTier)) {
      errors.push(
        `storageTier must be one of: ${STORAGE_TIERS.join(', ')}`,
      );
    } else {
      storageTier = raw.storageTier;
    }
  }

  let retentionDays: number | undefined;
  if (raw.retentionDays !== undefined) {
    if (
      typeof raw.retentionDays !== 'number' ||
      !Number.isInteger(raw.retentionDays) ||
      raw.retentionDays < MIN_RETENTION_DAYS ||
      raw.retentionDays > MAX_RETENTION_DAYS
    ) {
      errors.push(
        `retentionDays must be an integer between ${MIN_RETENTION_DAYS} and ${MAX_RETENTION_DAYS}`,
      );
    } else {
      retentionDays = raw.retentionDays;
    }
  }

  let status: PartitionStatus | undefined;
  if (raw.status !== undefined) {
    if (!isPartitionStatus(raw.status)) {
      errors.push(
        `status must be one of: ${PARTITION_STATUSES.join(', ')}`,
      );
    } else {
      status = raw.status;
    }
  }

  if (
    raw.storageTier === undefined &&
    raw.retentionDays === undefined &&
    raw.status === undefined
  ) {
    errors.push(
      'at least one updatable field (storageTier, retentionDays, status) is required',
    );
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const value: UpdatePartitionInput = {
    expectedVersion: raw.expectedVersion as number,
  };
  if (storageTier !== undefined) {
    value.storageTier = storageTier;
  }
  if (retentionDays !== undefined) {
    value.retentionDays = retentionDays;
  }
  if (status !== undefined) {
    value.status = status;
  }

  return { ok: true, value };
}

export async function computeTenantShardBucket(
  tenantId: string,
  shardCount: number,
): Promise<number> {
  const normalizedTenant = tenantId.trim();
  if (normalizedTenant.length === 0) {
    throw new Error('tenantId must be a non-empty string');
  }
  if (
    !Number.isInteger(shardCount) ||
    shardCount < MIN_SHARD_COUNT ||
    shardCount > MAX_SHARD_COUNT
  ) {
    throw new Error(
      `shardCount must be an integer between ${MIN_SHARD_COUNT} and ${MAX_SHARD_COUNT}`,
    );
  }

  const encoder = new TextEncoder();
  const digest = await crypto.subtle.digest(
    'SHA-256',
    encoder.encode(normalizedTenant),
  );
  const hashUint32 = new DataView(digest).getUint32(0, false);
  return hashUint32 % shardCount;
}

export function buildPartitionKey(
  shardBucket: number,
  timeWindowStart: string,
): string {
  if (!Number.isInteger(shardBucket) || shardBucket < 0) {
    throw new Error('shardBucket must be a non-negative integer');
  }
  const startMs = parseIsoTimestampMs(timeWindowStart);
  if (startMs === null) {
    throw new Error('timeWindowStart must be a valid ISO-8601 timestamp');
  }

  const date = new Date(startMs);
  const year = String(date.getUTCFullYear()).padStart(4, '0');
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, '0');
  const bucketPadded = String(shardBucket).padStart(4, '0');

  return `shard_${bucketPadded}_${year}_${month}_${day}`;
}
