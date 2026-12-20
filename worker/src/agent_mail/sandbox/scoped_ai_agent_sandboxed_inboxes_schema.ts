export type AgentInboxStatus = 'active' | 'throttled' | 'suspended';

export interface AgentInboxRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  agentName: string;
  agentAddress: string;
  allowedRecipients: string[];
  hourlyOutboundCap: number;
  outboundSentCount: number;
  requireHumanApproval: boolean;
  status: AgentInboxStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAgentInboxInput {
  idempotencyKey: string;
  agentName: string;
  allowedRecipients?: string[];
  hourlyOutboundCap?: number;
  requireHumanApproval?: boolean;
}

export interface UpdateAgentInboxInput {
  allowedRecipients?: string[];
  hourlyOutboundCap?: number;
  requireHumanApproval?: boolean;
  status?: AgentInboxStatus;
  expectedVersion: number;
}

export interface EvaluateOutboundResult {
  allowed: boolean;
  reason?: string;
  requiresHumanApproval: boolean;
  remainingHourlyQuota: number;
  latencyMs: number;
  record: AgentInboxRecord;
}

export interface AgentInboxUsageSummary {
  tenantId: string;
  totalAgentInboxes: number;
  totalOutboundBlocked: number;
  totalOutboundAllowed: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<AgentInboxStatus>(['active', 'throttled', 'suspended']);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_PATTERN_RE = /^@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;

function normalizeAllowedRecipients(raw: unknown): ValidationOutcome<string[]> {
  if (!Array.isArray(raw)) {
    return {
      ok: false,
      code: 'INVALID_ALLOWED_RECIPIENTS',
      message: 'allowedRecipients must be an array of email addresses or @domain patterns.',
    };
  }
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const entry of raw) {
    if (typeof entry !== 'string') {
      return {
        ok: false,
        code: 'INVALID_ALLOWED_RECIPIENTS',
        message: 'Each entry in allowedRecipients must be a string.',
      };
    }
    const val = entry.trim().toLowerCase();
    if (!EMAIL_RE.test(val) && !DOMAIN_PATTERN_RE.test(val)) {
      return {
        ok: false,
        code: 'INVALID_ALLOWED_RECIPIENTS',
        message: `Invalid recipient pattern: ${entry}. Expected a valid email address or @domain.`,
      };
    }
    if (!seen.has(val)) {
      seen.add(val);
      normalized.push(val);
    }
  }
  return { ok: true, value: normalized };
}

export function validateCreateAgentInboxInput(
  input: unknown,
): ValidationOutcome<CreateAgentInboxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const agentName = typeof obj.agentName === 'string' ? obj.agentName.trim() : '';
  if (agentName.length < 2 || agentName.length > 64) {
    return {
      ok: false,
      code: 'INVALID_AGENT_NAME',
      message: 'agentName must be 2-64 characters.',
    };
  }

  let allowedRecipients: string[] = [];
  if (obj.allowedRecipients !== undefined) {
    const parsed = normalizeAllowedRecipients(obj.allowedRecipients);
    if (!parsed.ok) return parsed;
    allowedRecipients = parsed.value;
  }

  let hourlyOutboundCap = 20;
  if (obj.hourlyOutboundCap !== undefined) {
    if (
      typeof obj.hourlyOutboundCap !== 'number' ||
      !Number.isInteger(obj.hourlyOutboundCap) ||
      obj.hourlyOutboundCap < 1 ||
      obj.hourlyOutboundCap > 1000
    ) {
      return {
        ok: false,
        code: 'INVALID_HOURLY_CAP',
        message: 'hourlyOutboundCap must be an integer between 1 and 1000.',
      };
    }
    hourlyOutboundCap = obj.hourlyOutboundCap;
  }

  const requireHumanApproval =
    obj.requireHumanApproval === undefined ? true : Boolean(obj.requireHumanApproval);

  return {
    ok: true,
    value: {
      idempotencyKey,
      agentName,
      allowedRecipients,
      hourlyOutboundCap,
      requireHumanApproval,
    },
  };
}

export function validateUpdateAgentInboxInput(
  input: unknown,
): ValidationOutcome<UpdateAgentInboxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateAgentInboxInput = { expectedVersion };

  if (obj.allowedRecipients !== undefined) {
    const parsed = normalizeAllowedRecipients(obj.allowedRecipients);
    if (!parsed.ok) return parsed;
    out.allowedRecipients = parsed.value;
  }

  if (obj.hourlyOutboundCap !== undefined) {
    if (
      typeof obj.hourlyOutboundCap !== 'number' ||
      !Number.isInteger(obj.hourlyOutboundCap) ||
      obj.hourlyOutboundCap < 1 ||
      obj.hourlyOutboundCap > 1000
    ) {
      return {
        ok: false,
        code: 'INVALID_HOURLY_CAP',
        message: 'hourlyOutboundCap must be an integer between 1 and 1000.',
      };
    }
    out.hourlyOutboundCap = obj.hourlyOutboundCap;
  }

  if (obj.requireHumanApproval !== undefined) {
    out.requireHumanApproval = Boolean(obj.requireHumanApproval);
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as AgentInboxStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active, throttled, or suspended.',
      };
    }
    out.status = obj.status as AgentInboxStatus;
  }

  return { ok: true, value: out };
}
