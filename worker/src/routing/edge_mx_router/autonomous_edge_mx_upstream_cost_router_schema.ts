export type UpstreamProvider = 'direct_edge' | 'aws_ses' | 'postmark';
export type MxRouteStatus = 'active' | 'failed_over' | 'drained';

export interface CreateMxRouteInput {
  idempotencyKey: string;
  region: string;
  dkimKeyId: string;
  primaryHealthScore?: number;
  preferLowestCost?: boolean;
}

export interface UpdateMxRouteInput {
  expectedVersion: number;
  status: MxRouteStatus;
  selectedProvider?: UpstreamProvider;
}

export interface MxRouteRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  region: string;
  selectedProvider: UpstreamProvider;
  fallbackProvider: UpstreamProvider;
  dkimKeyId: string;
  healthScore: number;
  estCostPer1kUsd: number;
  failoverMs: number;
  status: MxRouteStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface MxRouteUsageSummary {
  tenantId: string;
  totalRoutesEvaluated: number;
  totalFailovers: number;
  updatedAt: string;
}

export function validateCreateMxRouteInput(raw: unknown): CreateMxRouteInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const region = typeof obj.region === 'string' ? obj.region.trim().toUpperCase() : '';
  if (!/^[A-Z]{2}(?:-[A-Z0-9]+)?$/.test(region)) throw new Error('region must be a valid region code (e.g. US-EAST, EU, IN)');
  const dkimKeyId = typeof obj.dkimKeyId === 'string' ? obj.dkimKeyId.trim() : '';
  if (dkimKeyId.length < 3) throw new Error('dkimKeyId is required for unified tenant DKIM signing');
  const primaryHealthScore = obj.primaryHealthScore === undefined ? 100 : Number(obj.primaryHealthScore);
  if (!Number.isFinite(primaryHealthScore) || primaryHealthScore < 0 || primaryHealthScore > 100) {
    throw new Error('primaryHealthScore must be 0-100');
  }
  return { idempotencyKey, region, dkimKeyId, primaryHealthScore: Math.round(primaryHealthScore), preferLowestCost: obj.preferLowestCost !== false };
}

export function validateUpdateMxRouteInput(raw: unknown): UpdateMxRouteInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as MxRouteStatus;
  if (!['active', 'failed_over', 'drained'].includes(status)) throw new Error('status must be active, failed_over, or drained');
  const selectedProvider = obj.selectedProvider === undefined ? undefined : (obj.selectedProvider as UpstreamProvider);
  return { expectedVersion, status, selectedProvider };
}
