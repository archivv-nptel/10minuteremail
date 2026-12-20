export type NlExecutionStatus = 'awaiting_hitl' | 'executed' | 'revoked';

export interface CreateNlExecutionInput {
  idempotencyKey: string;
  promptSummary: string;
  maxLlmUsdPerMsg?: number;
  strictTtlPurge?: boolean;
}

export interface UpdateNlExecutionInput {
  expectedVersion: number;
  action: 'approve_hitl' | 'revoke';
}

export interface NlExecutionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  promptSummary: string;
  plannedTools: string[];
  hitlRequired: boolean;
  hitlApproved: boolean;
  maxLlmUsdPerMsg: number;
  strictTtlPurge: boolean;
  status: NlExecutionStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface NlExecutionUsageSummary {
  tenantId: string;
  totalExecutions: number;
  totalHitlGates: number;
  updatedAt: string;
}

export function validateCreateNlExecutionInput(raw: unknown): CreateNlExecutionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const promptSummary = typeof obj.promptSummary === 'string' ? obj.promptSummary.trim() : '';
  if (promptSummary.length < 5 || promptSummary.length > 2000) throw new Error('promptSummary must be 5-2000 characters');
  const maxLlmUsdPerMsg = obj.maxLlmUsdPerMsg === undefined ? 0.01 : Number(obj.maxLlmUsdPerMsg);
  if (!Number.isFinite(maxLlmUsdPerMsg) || maxLlmUsdPerMsg <= 0 || maxLlmUsdPerMsg > 0.01) {
    throw new Error('maxLlmUsdPerMsg must be > 0 and <= 0.01 USD per R38 guardrail');
  }
  if (obj.strictTtlPurge === false) {
    throw new Error('strictTtlPurge cannot be disabled under OWN-18 ephemeral compliance policy');
  }
  return { idempotencyKey, promptSummary, maxLlmUsdPerMsg, strictTtlPurge: true };
}

export function validateUpdateNlExecutionInput(raw: unknown): UpdateNlExecutionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const action = obj.action as 'approve_hitl' | 'revoke';
  if (!['approve_hitl', 'revoke'].includes(action)) throw new Error('action must be approve_hitl or revoke');
  return { expectedVersion, action };
}
