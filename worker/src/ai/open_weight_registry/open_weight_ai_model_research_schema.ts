export type ComboTier = 'budget_edge' | 'balanced_l4' | 'enterprise_a40';
export type ModelAuditStatus = 'approved' | 'quarantined' | 'retired';

export interface CreateModelAuditInput {
  idempotencyKey: string;
  modelId: string;
  weightLicense: string;
  comboTier?: ComboTier;
}

export interface UpdateModelAuditInput {
  expectedVersion: number;
  status: ModelAuditStatus;
}

export interface ModelAuditRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  modelId: string;
  weightLicense: string;
  comboTier: ComboTier;
  costPer1mEmailsUsd: number;
  licenseApproved: boolean;
  status: ModelAuditStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface ModelAuditUsageSummary {
  tenantId: string;
  totalModelsAudited: number;
  totalQuarantined: number;
  updatedAt: string;
}

export function validateCreateModelAuditInput(raw: unknown): CreateModelAuditInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const modelId = typeof obj.modelId === 'string' ? obj.modelId.trim() : '';
  if (modelId.length < 2 || modelId.length > 128) throw new Error('modelId must be 2-128 characters');
  const weightLicense = typeof obj.weightLicense === 'string' ? obj.weightLicense.trim() : '';
  if (weightLicense.length < 2) throw new Error('weightLicense is required');
  const comboTier = (obj.comboTier ?? 'budget_edge') as ComboTier;
  if (!['budget_edge', 'balanced_l4', 'enterprise_a40'].includes(comboTier)) {
    throw new Error('comboTier must be budget_edge, balanced_l4, or enterprise_a40');
  }
  return { idempotencyKey, modelId, weightLicense, comboTier };
}

export function validateUpdateModelAuditInput(raw: unknown): UpdateModelAuditInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as ModelAuditStatus;
  if (!['approved', 'quarantined', 'retired'].includes(status)) throw new Error('status must be approved, quarantined, or retired');
  return { expectedVersion, status };
}
