export type BurstCreditTier = 'standard' | 'burst_credit' | 'enterprise';
export type AbuseBreakerStatus = 'healthy' | 'throttled' | 'suspended';

export interface CreateAbuseBreakerInput {
  idempotencyKey: string;
  apiKeyFingerprint: string;
  messagesPerMin: number;
  bounceRateBps?: number;
  burstCreditTier?: BurstCreditTier;
}

export interface UpdateAbuseBreakerInput {
  expectedVersion: number;
  status: AbuseBreakerStatus;
  burstCreditTier?: BurstCreditTier;
}

export interface AbuseBreakerRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  apiKeyFingerprint: string;
  messagesPerMin: number;
  bounceRateBps: number;
  burstCreditTier: BurstCreditTier;
  autoSuspended: boolean;
  containmentMs: number;
  status: AbuseBreakerStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface AbuseBreakerUsageSummary {
  tenantId: string;
  totalChecks: number;
  totalKeysSuspended: number;
  updatedAt: string;
}

export function validateCreateAbuseBreakerInput(raw: unknown): CreateAbuseBreakerInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const apiKeyFingerprint = typeof obj.apiKeyFingerprint === 'string' ? obj.apiKeyFingerprint.trim() : '';
  if (apiKeyFingerprint.length < 6) throw new Error('apiKeyFingerprint must be at least 6 characters');
  const messagesPerMin = Number(obj.messagesPerMin);
  if (!Number.isFinite(messagesPerMin) || messagesPerMin < 0) throw new Error('messagesPerMin must be a non-negative number');
  const bounceRateBps = obj.bounceRateBps === undefined ? 0 : Number(obj.bounceRateBps);
  if (!Number.isInteger(bounceRateBps) || bounceRateBps < 0 || bounceRateBps > 10000) {
    throw new Error('bounceRateBps must be 0-10000 basis points');
  }
  const burstCreditTier = (obj.burstCreditTier ?? 'standard') as BurstCreditTier;
  if (!['standard', 'burst_credit', 'enterprise'].includes(burstCreditTier)) {
    throw new Error('burstCreditTier must be standard, burst_credit, or enterprise');
  }
  return { idempotencyKey, apiKeyFingerprint, messagesPerMin: Math.floor(messagesPerMin), bounceRateBps, burstCreditTier };
}

export function validateUpdateAbuseBreakerInput(raw: unknown): UpdateAbuseBreakerInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as AbuseBreakerStatus;
  if (!['healthy', 'throttled', 'suspended'].includes(status)) throw new Error('status must be healthy, throttled, or suspended');
  const burstCreditTier = obj.burstCreditTier === undefined ? undefined : (obj.burstCreditTier as BurstCreditTier);
  return { expectedVersion, status, burstCreditTier };
}
