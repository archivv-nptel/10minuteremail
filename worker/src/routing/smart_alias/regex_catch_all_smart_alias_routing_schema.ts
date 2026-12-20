export type SmartAliasAction = 'forward' | 'webhook' | 'drop';
export type SmartAliasStatus = 'active' | 'paused';

export interface SmartAliasRuleRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  ruleName: string;
  matchPattern: string;
  cidrAllowlist: string;
  action: SmartAliasAction;
  destination: string;
  rateLimitPerMin: number;
  matchCount: number;
  status: SmartAliasStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSmartAliasRuleInput {
  idempotencyKey: string;
  ruleName: string;
  matchPattern: string;
  cidrAllowlist?: string;
  action?: SmartAliasAction;
  destination: string;
  rateLimitPerMin?: number;
}

export interface UpdateSmartAliasRuleInput {
  destination?: string;
  rateLimitPerMin?: number;
  status?: SmartAliasStatus;
  expectedVersion: number;
}

export interface EvaluateAliasResult {
  ruleId: string;
  recipientAddress: string;
  matched: boolean;
  action: SmartAliasAction | null;
  destination: string | null;
  matchCount: number;
  status: SmartAliasStatus;
}

export interface SmartAliasUsageSummary {
  tenantId: string;
  totalRulesCreated: number;
  totalEvaluations: number;
  totalMatches: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_ACTIONS = new Set<SmartAliasAction>(['forward', 'webhook', 'drop']);
const VALID_STATUSES = new Set<SmartAliasStatus>(['active', 'paused']);
const NESTED_QUANTIFIER_RE = /\([^()]*[+*][^()]*\)[+*?{]/;
const REPEATED_QUANTIFIER_RE = /(?:\+\+|\*\*|\{\d+,\}[+*])/;

function isRedosUnsafePattern(pattern: string): boolean {
  if (pattern.length > 128) {
    return true;
  }
  return NESTED_QUANTIFIER_RE.test(pattern) || REPEATED_QUANTIFIER_RE.test(pattern);
}

export function validateCreateSmartAliasRuleInput(
  input: unknown,
): ValidationOutcome<CreateSmartAliasRuleInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const ruleName = typeof obj.ruleName === 'string' ? obj.ruleName.trim() : '';
  if (ruleName.length < 2 || ruleName.length > 128) {
    return { ok: false, code: 'INVALID_RULE_NAME', message: 'ruleName must be 2-128 characters.' };
  }

  const matchPattern = typeof obj.matchPattern === 'string' ? obj.matchPattern.trim() : '';
  if (matchPattern.length < 1) {
    return { ok: false, code: 'INVALID_MATCH_PATTERN', message: 'matchPattern must be a non-empty regex string.' };
  }
  if (isRedosUnsafePattern(matchPattern)) {
    return {
      ok: false,
      code: 'REDOS_PATTERN_REJECTED',
      message: 'matchPattern rejected by ReDoS guard (max 128 chars, no nested quantifiers).',
    };
  }
  try {
    // Validate regex syntax without retaining the compiled object.
    new RegExp(matchPattern);
  } catch {
    return { ok: false, code: 'INVALID_MATCH_PATTERN', message: 'matchPattern must be a valid regular expression.' };
  }

  const cidrAllowlist =
    obj.cidrAllowlist === undefined
      ? '0.0.0.0/0'
      : typeof obj.cidrAllowlist === 'string' && obj.cidrAllowlist.trim().length > 0
        ? obj.cidrAllowlist.trim()
        : '';
  if (!cidrAllowlist) {
    return { ok: false, code: 'INVALID_CIDR_ALLOWLIST', message: 'cidrAllowlist must be a non-empty string.' };
  }

  const actionRaw = obj.action === undefined ? 'forward' : obj.action;
  if (typeof actionRaw !== 'string' || !VALID_ACTIONS.has(actionRaw as SmartAliasAction)) {
    return { ok: false, code: 'INVALID_ACTION', message: 'action must be forward, webhook, or drop.' };
  }
  const action = actionRaw as SmartAliasAction;

  const destination = typeof obj.destination === 'string' ? obj.destination.trim() : '';
  if (destination.length < 2 || destination.length > 254) {
    return { ok: false, code: 'INVALID_DESTINATION', message: 'destination must be 2-254 characters.' };
  }

  const rateLimitRaw = obj.rateLimitPerMin === undefined ? 120 : obj.rateLimitPerMin;
  if (
    typeof rateLimitRaw !== 'number' ||
    !Number.isInteger(rateLimitRaw) ||
    rateLimitRaw < 1 ||
    rateLimitRaw > 10000
  ) {
    return {
      ok: false,
      code: 'INVALID_RATE_LIMIT',
      message: 'rateLimitPerMin must be an integer between 1 and 10000.',
    };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      ruleName,
      matchPattern,
      cidrAllowlist,
      action,
      destination,
      rateLimitPerMin: rateLimitRaw,
    },
  };
}

export function validateUpdateSmartAliasRuleInput(
  input: unknown,
): ValidationOutcome<UpdateSmartAliasRuleInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateSmartAliasRuleInput = { expectedVersion };

  if (obj.destination !== undefined) {
    const destination = typeof obj.destination === 'string' ? obj.destination.trim() : '';
    if (destination.length < 2 || destination.length > 254) {
      return { ok: false, code: 'INVALID_DESTINATION', message: 'destination must be 2-254 characters.' };
    }
    out.destination = destination;
  }

  if (obj.rateLimitPerMin !== undefined) {
    const rateLimitPerMin = obj.rateLimitPerMin;
    if (
      typeof rateLimitPerMin !== 'number' ||
      !Number.isInteger(rateLimitPerMin) ||
      rateLimitPerMin < 1 ||
      rateLimitPerMin > 10000
    ) {
      return {
        ok: false,
        code: 'INVALID_RATE_LIMIT',
        message: 'rateLimitPerMin must be an integer between 1 and 10000.',
      };
    }
    out.rateLimitPerMin = rateLimitPerMin;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as SmartAliasStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be active or paused.' };
    }
    out.status = obj.status as SmartAliasStatus;
  }

  return { ok: true, value: out };
}
