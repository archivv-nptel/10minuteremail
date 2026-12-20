export type AgentRunStatus = 'planned' | 'executing' | 'completed' | 'halted' | 'archived';

export interface AgentPlanNode {
  step: number;
  phase: 'plan' | 'act' | 'observe' | 'reflect';
  tool: string;
  guardrailPassed: boolean;
}

export interface CreateAgentRunInput {
  objective: string;
  maxSteps?: number;
  allowedTools: string[];
}

export interface UpdateAgentRunInput {
  expectedVersion: number;
  status?: AgentRunStatus;
  additionalTools?: string[];
}

export interface AgentRunRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  objective: string;
  maxSteps: number;
  allowedTools: string[];
  stateGraph: AgentPlanNode[];
  spinupMs: number;
  status: AgentRunStatus;
  auditChecksum: string;
  runHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly AgentRunStatus[] = ['planned', 'executing', 'completed', 'halted', 'archived'];
const TOOL_NAME_REGEX = /^[a-z][a-z0-9_.-]{1,48}$/;

export function buildBoundedReactGraph(
  objective: string,
  allowedTools: readonly string[],
  maxSteps: number,
): AgentPlanNode[] {
  const boundedSteps = Math.max(1, Math.min(maxSteps, 12));
  const phases: readonly AgentPlanNode['phase'][] = ['plan', 'act', 'observe', 'reflect'];
  const nodes: AgentPlanNode[] = [];
  for (let i = 0; i < boundedSteps; i += 1) {
    const tool = allowedTools[i % allowedTools.length] ?? 'noop';
    nodes.push({
      step: i + 1,
      phase: phases[i % phases.length] ?? 'plan',
      tool,
      guardrailPassed: objective.trim().length > 0 && TOOL_NAME_REGEX.test(tool),
    });
  }
  return nodes;
}

export function validateCreateAgentRunInput(raw: unknown): ValidationResult<CreateAgentRunInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const objective = typeof obj.objective === 'string' ? obj.objective.trim() : '';
  if (objective.length < 4 || objective.length > 500) {
    errors.push('objective must be between 4 and 500 characters.');
  }

  let maxSteps = 6;
  if (obj.maxSteps !== undefined) {
    if (typeof obj.maxSteps !== 'number' || !Number.isInteger(obj.maxSteps) || obj.maxSteps < 1 || obj.maxSteps > 12) {
      errors.push('maxSteps must be an integer between 1 and 12.');
    } else {
      maxSteps = obj.maxSteps;
    }
  }

  const allowedTools: string[] = [];
  if (!Array.isArray(obj.allowedTools) || obj.allowedTools.length === 0 || obj.allowedTools.length > 16) {
    errors.push('allowedTools must be a non-empty array of up to 16 tool names.');
  } else {
    const seen = new Set<string>();
    for (const t of obj.allowedTools) {
      if (typeof t !== 'string' || !TOOL_NAME_REGEX.test(t.trim())) {
        errors.push(`Invalid tool identifier: ${String(t)}`);
      } else {
        const norm = t.trim();
        if (!seen.has(norm)) {
          seen.add(norm);
          allowedTools.push(norm);
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: { objective, maxSteps, allowedTools },
  };
}

export function validateUpdateAgentRunInput(raw: unknown): ValidationResult<UpdateAgentRunInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: AgentRunStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as AgentRunStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as AgentRunStatus;
    }
  }

  let additionalTools: string[] | undefined;
  if (obj.additionalTools !== undefined) {
    if (!Array.isArray(obj.additionalTools) || obj.additionalTools.length > 8) {
      errors.push('additionalTools must be an array of up to 8 tool names.');
    } else {
      additionalTools = [];
      for (const t of obj.additionalTools) {
        if (typeof t !== 'string' || !TOOL_NAME_REGEX.test(t.trim())) {
          errors.push(`Invalid tool identifier: ${String(t)}`);
        } else {
          additionalTools.push(t.trim());
        }
      }
    }
  }

  if (status === undefined && additionalTools === undefined) {
    errors.push('At least one of status or additionalTools must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(additionalTools !== undefined ? { additionalTools } : {}),
    },
  };
}
