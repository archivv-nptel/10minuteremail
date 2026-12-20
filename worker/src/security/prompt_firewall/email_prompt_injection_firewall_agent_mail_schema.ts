export type PromptInspectionStatus = 'allowed' | 'sanitized' | 'blocked';

export interface CreatePromptInspectionInput {
  idempotencyKey: string;
  messageId: string;
  rawHtmlOrText: string;
  preserveCodeFences?: boolean;
}

export interface UpdatePromptInspectionInput {
  expectedVersion: number;
  status: PromptInspectionStatus;
}

export interface PromptInspectionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  messageId: string;
  riskScore: number;
  blockedPatterns: string[];
  exfilLinksBlocked: number;
  codeSnippetsFenced: number;
  sanitizedPreview: string;
  status: PromptInspectionStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface PromptInspectionUsageSummary {
  tenantId: string;
  totalInspections: number;
  totalInjectionsBlocked: number;
  updatedAt: string;
}

export function validateCreatePromptInspectionInput(raw: unknown): CreatePromptInspectionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const messageId = typeof obj.messageId === 'string' ? obj.messageId.trim() : '';
  if (messageId.length < 2 || messageId.length > 256) throw new Error('messageId must be 2-256 characters');
  const rawHtmlOrText = typeof obj.rawHtmlOrText === 'string' ? obj.rawHtmlOrText : '';
  if (!rawHtmlOrText.trim() || rawHtmlOrText.length > 200000) {
    throw new Error('rawHtmlOrText must be 1-200000 characters');
  }
  return {
    idempotencyKey,
    messageId,
    rawHtmlOrText,
    preserveCodeFences: obj.preserveCodeFences !== false,
  };
}

export function validateUpdatePromptInspectionInput(raw: unknown): UpdatePromptInspectionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as PromptInspectionStatus;
  if (!['allowed', 'sanitized', 'blocked'].includes(status)) throw new Error('status must be allowed, sanitized, or blocked');
  return { expectedVersion, status };
}
