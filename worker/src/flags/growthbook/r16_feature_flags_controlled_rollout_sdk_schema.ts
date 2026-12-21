export type FlagStatus = 'active' | 'paused' | 'archived';

export interface FlagVariant {
  key: string;
  weight: number;
}

export interface TargetingRule {
  attribute: string;
  equals: string;
  variant: string;
}

export interface CreateFeatureFlagInput {
  flagKey: string;
  rolloutPercentage: number;
  salt?: string;
  variants: FlagVariant[];
  targetingRules?: TargetingRule[];
  defaultVariant: string;
}

export interface UpdateFeatureFlagInput {
  expectedVersion: number;
  rolloutPercentage?: number;
  variants?: FlagVariant[];
  targetingRules?: TargetingRule[];
  defaultVariant?: string;
  status?: FlagStatus;
}

export interface EvaluateFeatureFlagInput {
  subjectId: string;
  attributes?: Record<string, string>;
}

export interface FeatureFlagRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  flagKey: string;
  rolloutPercentage: number;
  salt: string;
  variants: FlagVariant[];
  targetingRules: TargetingRule[];
  defaultVariant: string;
  status: FlagStatus;
  auditChecksum: string;
  flagHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface FlagEvaluationResult {
  flagKey: string;
  subjectId: string;
  bucket: number;
  inRollout: boolean;
  assignedVariant: string;
  reason: 'paused' | 'targeting_rule' | 'rollout_bucket' | 'outside_rollout';
  evalLatencyMs: number;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const FLAG_KEY_REGEX = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const FLAG_STATUSES: readonly FlagStatus[] = ['active', 'paused', 'archived'];

function parseVariants(raw: unknown): ValidationResult<FlagVariant[]> {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 10) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'variants must be a non-empty array of 1 to 10 variant objects.',
    };
  }
  const seen = new Set<string>();
  const out: FlagVariant[] = [];
  let totalWeight = 0;
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Each variant must be an object.' };
    }
    const obj = item as Record<string, unknown>;
    const key = typeof obj.key === 'string' ? obj.key.trim() : '';
    const weight = obj.weight;
    if (!key || key.length > 48 || seen.has(key)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Each variant requires a unique non-empty key (<= 48 chars).',
      };
    }
    if (typeof weight !== 'number' || !Number.isInteger(weight) || weight <= 0 || weight > 100) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Each variant weight must be an integer between 1 and 100.',
      };
    }
    seen.add(key);
    totalWeight += weight;
    out.push({ key, weight });
  }
  if (totalWeight <= 0) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Total variant weight must be positive.' };
  }
  return { ok: true, value: out };
}

function parseTargetingRules(raw: unknown): ValidationResult<TargetingRule[]> {
  if (raw === undefined) return { ok: true, value: [] };
  if (!Array.isArray(raw) || raw.length > 20) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'targetingRules must be an array of <= 20 rules.' };
  }
  const out: TargetingRule[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Each targeting rule must be an object.' };
    }
    const obj = item as Record<string, unknown>;
    const attribute = typeof obj.attribute === 'string' ? obj.attribute.trim() : '';
    const equals = typeof obj.equals === 'string' ? obj.equals.trim() : '';
    const variant = typeof obj.variant === 'string' ? obj.variant.trim() : '';
    if (!attribute || attribute.length > 128 || !equals || equals.length > 512 || !variant || variant.length > 48) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Targeting rules require attribute (1..128 chars), equals (1..512), and variant (1..48).',
      };
    }
    out.push({ attribute, equals, variant });
  }
  return { ok: true, value: out };
}

export function validateVariantReferences(
  variants: readonly FlagVariant[],
  defaultVariant: string,
  rules: readonly TargetingRule[],
): ValidationResult<true> {
  const keys = new Set(variants.map((variant) => variant.key));
  if (!keys.has(defaultVariant)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'defaultVariant must be a declared variant.' };
  }
  if (rules.some((rule) => !keys.has(rule.variant))) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Each targeting rule must point to a declared variant.' };
  }
  return { ok: true, value: true };
}

export function validateCreateFeatureFlagInput(raw: unknown): ValidationResult<CreateFeatureFlagInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const flagKey = typeof obj.flagKey === 'string' ? obj.flagKey.trim().toLowerCase() : '';
  if (!FLAG_KEY_REGEX.test(flagKey)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'flagKey must match /^[a-z0-9][a-z0-9._-]{1,63}$/.',
    };
  }
  const rolloutPercentage = obj.rolloutPercentage;
  if (
    typeof rolloutPercentage !== 'number' ||
    !Number.isInteger(rolloutPercentage) ||
    rolloutPercentage < 0 ||
    rolloutPercentage > 100
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'rolloutPercentage must be an integer between 0 and 100.',
    };
  }
  const variantsRes = parseVariants(obj.variants);
  if (!variantsRes.ok) return variantsRes;
  const rulesRes = parseTargetingRules(obj.targetingRules);
  if (!rulesRes.ok) return rulesRes;

  const defaultVariant = typeof obj.defaultVariant === 'string' ? obj.defaultVariant.trim() : '';
  if (!defaultVariant || defaultVariant.length > 48) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'defaultVariant must be 1..48 chars.' };
  }
  const references = validateVariantReferences(variantsRes.value, defaultVariant, rulesRes.value);
  if (!references.ok) return references;
  let salt: string | undefined;
  if (obj.salt !== undefined) {
    if (typeof obj.salt !== 'string' || obj.salt.trim().length < 2 || obj.salt.trim().length > 64) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'salt must be 2..64 chars when provided.' };
    }
    salt = obj.salt.trim();
  }

  return {
    ok: true,
    value: {
      flagKey,
      rolloutPercentage,
      salt,
      variants: variantsRes.value,
      targetingRules: rulesRes.value,
      defaultVariant,
    },
  };
}

export function validateUpdateFeatureFlagInput(raw: unknown): ValidationResult<UpdateFeatureFlagInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be a positive integer.' };
  }
  const update: UpdateFeatureFlagInput = { expectedVersion: obj.expectedVersion };
  if (obj.rolloutPercentage !== undefined) {
    if (
      typeof obj.rolloutPercentage !== 'number' ||
      !Number.isInteger(obj.rolloutPercentage) ||
      obj.rolloutPercentage < 0 ||
      obj.rolloutPercentage > 100
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'rolloutPercentage must be an integer between 0 and 100.',
      };
    }
    update.rolloutPercentage = obj.rolloutPercentage;
  }
  if (obj.variants !== undefined) {
    const vRes = parseVariants(obj.variants);
    if (!vRes.ok) return vRes;
    update.variants = vRes.value;
  }
  if (obj.targetingRules !== undefined) {
    const rRes = parseTargetingRules(obj.targetingRules);
    if (!rRes.ok) return rRes;
    update.targetingRules = rRes.value;
  }
  if (obj.defaultVariant !== undefined) {
    if (typeof obj.defaultVariant !== 'string' || !obj.defaultVariant.trim() || obj.defaultVariant.trim().length > 48) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'defaultVariant must be 1..48 chars.' };
    }
    update.defaultVariant = obj.defaultVariant.trim();
  }
  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim() : '';
    if (!FLAG_STATUSES.includes(status as FlagStatus)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'status must be active, paused, or archived.' };
    }
    update.status = status as FlagStatus;
  }
  return { ok: true, value: update };
}

export function validateEvaluateFeatureFlagInput(raw: unknown): ValidationResult<EvaluateFeatureFlagInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const subjectId = typeof obj.subjectId === 'string' ? obj.subjectId.trim() : '';
  if (!subjectId || subjectId.length > 128) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'subjectId must be 1..128 chars.' };
  }
  const attributePairs: [string, string][] = [];
  if (obj.attributes !== undefined) {
    if (!obj.attributes || typeof obj.attributes !== 'object' || Array.isArray(obj.attributes)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'attributes must be a string-keyed object.' };
    }
    const entries = Object.entries(obj.attributes as Record<string, unknown>);
    if (entries.length > 32) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'At most 32 attributes are supported.' };
    }
    for (const [k, v] of entries) {
      if (!k || k.length > 128 || typeof v !== 'string' || v.length > 512) {
        return { ok: false, code: 'VALIDATION_ERROR', message: 'Attribute names must be 1..128 chars and string values at most 512 chars.' };
      }
      attributePairs.push([k, v]);
    }
  }
  return { ok: true, value: { subjectId, attributes: Object.fromEntries(attributePairs) } };
}
