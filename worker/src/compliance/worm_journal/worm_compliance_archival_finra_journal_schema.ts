export type WormLockMode = 'COMPLIANCE' | 'GOVERNANCE';
export type WormArchiveStatus = 'locked' | 'siem_exported' | 'legal_hold';

export interface CreateWormArchiveInput {
  idempotencyKey: string;
  messageId: string;
  s3Bucket: string;
  objectLockMode?: WormLockMode;
  retentionYears?: number;
  kmsKeyId?: string;
  rawPayloadDigest: string;
}

export interface UpdateWormArchiveInput {
  expectedVersion: number;
  status: WormArchiveStatus;
}

export interface WormArchiveRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  messageId: string;
  s3Bucket: string;
  objectLockMode: WormLockMode;
  retentionYears: number;
  retainUntil: string;
  kmsKeyId: string;
  chainPrevHash: string;
  chainEntryHash: string;
  status: WormArchiveStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface WormArchiveUsageSummary {
  tenantId: string;
  totalWormEntries: number;
  totalSiemExports: number;
  updatedAt: string;
}

export function validateCreateWormArchiveInput(raw: unknown): CreateWormArchiveInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const messageId = typeof obj.messageId === 'string' ? obj.messageId.trim() : '';
  if (messageId.length < 2 || messageId.length > 256) throw new Error('messageId must be 2-256 characters');
  const s3Bucket = typeof obj.s3Bucket === 'string' ? obj.s3Bucket.trim().toLowerCase() : '';
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(s3Bucket)) throw new Error('s3Bucket must be a valid S3 bucket name');
  const objectLockMode = (obj.objectLockMode ?? 'COMPLIANCE') as WormLockMode;
  if (!['COMPLIANCE', 'GOVERNANCE'].includes(objectLockMode)) throw new Error('objectLockMode must be COMPLIANCE or GOVERNANCE');
  const retentionYears = obj.retentionYears === undefined ? 7 : Number(obj.retentionYears);
  if (!Number.isInteger(retentionYears) || retentionYears < 1 || retentionYears > 25) {
    throw new Error('retentionYears must be 1-25 years (SEC 17a-4 default 7)');
  }
  const kmsKeyId = typeof obj.kmsKeyId === 'string' && obj.kmsKeyId.trim() ? obj.kmsKeyId.trim() : 'kms-r08-finra-worm';
  const rawPayloadDigest = typeof obj.rawPayloadDigest === 'string' ? obj.rawPayloadDigest.trim() : '';
  if (rawPayloadDigest.length < 8) throw new Error('rawPayloadDigest must be at least 8 characters');
  return { idempotencyKey, messageId, s3Bucket, objectLockMode, retentionYears, kmsKeyId, rawPayloadDigest };
}

export function validateUpdateWormArchiveInput(raw: unknown): UpdateWormArchiveInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as WormArchiveStatus;
  if (!['locked', 'siem_exported', 'legal_hold'].includes(status)) throw new Error('status must be locked, siem_exported, or legal_hold');
  return { expectedVersion, status };
}
