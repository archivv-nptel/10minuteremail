export type WebhookDeliveryStatus = 'delivered' | 'dlq' | 'replayed' | 'expired';

export interface CreateWebhookDeliveryInput {
  idempotencyKey: string;
  targetUrl: string;
  eventType?: string;
  payloadJson: string;
  timeoutMs?: number;
  simulateDownstreamFailure?: boolean;
}

export interface UpdateWebhookDeliveryInput {
  expectedVersion: number;
  action: 'replay' | 'expire';
}

export interface WebhookDeliveryRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  targetUrl: string;
  eventType: string;
  payloadSha256: string;
  hmacSignature: string;
  attemptCount: number;
  timeoutMs: number;
  dlqExpiresAt: string;
  status: WebhookDeliveryStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookDeliveryUsageSummary {
  tenantId: string;
  totalWebhooksDispatched: number;
  totalDlqReplays: number;
  updatedAt: string;
}

export function validateCreateWebhookDeliveryInput(raw: unknown): CreateWebhookDeliveryInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const targetUrl = typeof obj.targetUrl === 'string' ? obj.targetUrl.trim() : '';
  if (!targetUrl.startsWith('https://')) throw new Error('targetUrl must start with https://');
  const eventType = typeof obj.eventType === 'string' && obj.eventType.trim() ? obj.eventType.trim() : 'com.aether.r25.mail.v1';
  const payloadJson = typeof obj.payloadJson === 'string' ? obj.payloadJson : JSON.stringify(obj.payload ?? {});
  if (payloadJson.length > 262144) throw new Error('payloadJson exceeds 256 KiB limit');
  const timeoutMs = obj.timeoutMs === undefined ? 5000 : Number(obj.timeoutMs);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 5000) {
    throw new Error('timeoutMs must be between 500 and 5000 ms (slow receiver guard)');
  }
  return {
    idempotencyKey,
    targetUrl,
    eventType,
    payloadJson,
    timeoutMs,
    simulateDownstreamFailure: Boolean(obj.simulateDownstreamFailure),
  };
}

export function validateUpdateWebhookDeliveryInput(raw: unknown): UpdateWebhookDeliveryInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const action = obj.action as 'replay' | 'expire';
  if (!['replay', 'expire'].includes(action)) throw new Error('action must be replay or expire');
  return { expectedVersion, action };
}
