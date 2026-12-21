/**
 * R25-F10: R38 Unified AI Router & DLP Guardrails — Schema Validation (`OWN-04`).
 */

export type AiTaskType = 'classify' | 'extract' | 'summarize' | 'redact' | 'reply_draft';
export type AiRoutingPolicy = 'pareto_balanced' | 'lowest_cost' | 'lowest_latency' | 'highest_quality';
export type AiTraceStatus = 'completed' | 'degraded_fallback' | 'blocked_dlp' | 'archived';

export interface CreateAiRouteInput {
  taskType: AiTaskType;
  prompt: string;
  routingPolicy: AiRoutingPolicy;
  maxCostUsd: number;
  maxLatencyMs: number;
  blockOnHighRiskDlp: boolean;
  simulatePrimaryOutage: boolean;
}

export interface UpdateAiTraceInput {
  expectedVersion: number;
  status?: AiTraceStatus;
  routingPolicy?: AiRoutingPolicy;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: string };

const ALLOWED_TASK_TYPES = new Set<AiTaskType>([
  'classify',
  'extract',
  'summarize',
  'redact',
  'reply_draft',
]);

const ALLOWED_POLICIES = new Set<AiRoutingPolicy>([
  'pareto_balanced',
  'lowest_cost',
  'lowest_latency',
  'highest_quality',
]);

const ALLOWED_STATUSES = new Set<AiTraceStatus>([
  'completed',
  'degraded_fallback',
  'blocked_dlp',
  'archived',
]);

export function validateCreateAiRouteInput(raw: unknown): ValidationResult<CreateAiRouteInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const taskType = typeof obj.taskType === 'string' ? obj.taskType.trim() : '';
  if (!ALLOWED_TASK_TYPES.has(taskType as AiTaskType)) {
    return {
      ok: false,
      error: 'taskType must be one of classify, extract, summarize, redact, reply_draft.',
    };
  }

  const prompt = typeof obj.prompt === 'string' ? obj.prompt.trim() : '';
  if (prompt.length === 0 || prompt.length > 32_000) {
    return { ok: false, error: 'prompt must be a non-empty string up to 32000 chars.' };
  }

  const routingPolicy =
    typeof obj.routingPolicy === 'string' ? obj.routingPolicy.trim() : 'pareto_balanced';
  if (!ALLOWED_POLICIES.has(routingPolicy as AiRoutingPolicy)) {
    return {
      ok: false,
      error: 'routingPolicy must be pareto_balanced, lowest_cost, lowest_latency, or highest_quality.',
    };
  }

  if (obj.maxCostUsd !== undefined && (typeof obj.maxCostUsd !== 'number' || !Number.isFinite(obj.maxCostUsd))) {
    return { ok: false, error: 'maxCostUsd must be numeric.' };
  }
  if (obj.maxLatencyMs !== undefined && (typeof obj.maxLatencyMs !== 'number' || !Number.isSafeInteger(obj.maxLatencyMs))) {
    return { ok: false, error: 'maxLatencyMs must be a whole number.' };
  }

  const maxCostUsd =
    typeof obj.maxCostUsd === 'number' && Number.isFinite(obj.maxCostUsd) ? obj.maxCostUsd : 0.05;
  if (maxCostUsd <= 0 || maxCostUsd > 10) {
    return { ok: false, error: 'maxCostUsd must be between 0 and 10.' };
  }

  const maxLatencyMs =
    typeof obj.maxLatencyMs === 'number' && Number.isFinite(obj.maxLatencyMs)
      ? Math.round(obj.maxLatencyMs)
      : 2000;
  if (maxLatencyMs < 50 || maxLatencyMs > 60_000) {
    return { ok: false, error: 'maxLatencyMs must be between 50 and 60000.' };
  }

  const blockOnHighRiskDlp = obj.blockOnHighRiskDlp === true;
  const simulatePrimaryOutage = obj.simulatePrimaryOutage === true;

  return {
    ok: true,
    value: {
      taskType: taskType as AiTaskType,
      prompt,
      routingPolicy: routingPolicy as AiRoutingPolicy,
      maxCostUsd,
      maxLatencyMs,
      blockOnHighRiskDlp,
      simulatePrimaryOutage,
    },
  };
}

export function validateUpdateAiTraceInput(raw: unknown): ValidationResult<UpdateAiTraceInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return { ok: false, error: 'expectedVersion must be a positive integer.' };
  }

  let status: AiTraceStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !ALLOWED_STATUSES.has(obj.status as AiTraceStatus)) {
      return {
        ok: false,
        error: 'status must be completed, degraded_fallback, blocked_dlp, or archived.',
      };
    }
    status = obj.status as AiTraceStatus;
  }

  let routingPolicy: AiRoutingPolicy | undefined;
  if (obj.routingPolicy !== undefined) {
    if (
      typeof obj.routingPolicy !== 'string' ||
      !ALLOWED_POLICIES.has(obj.routingPolicy as AiRoutingPolicy)
    ) {
      return {
        ok: false,
        error: 'routingPolicy must be pareto_balanced, lowest_cost, lowest_latency, or highest_quality.',
      };
    }
    routingPolicy = obj.routingPolicy as AiRoutingPolicy;
  }

  if (status === undefined && routingPolicy === undefined) {
    return { ok: false, error: 'At least one mutable field (status or routingPolicy) is required.' };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion,
      status,
      routingPolicy,
    },
  };
}
