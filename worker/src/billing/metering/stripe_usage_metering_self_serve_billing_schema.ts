export type PlanTier = 'free' | 'pro' | 'scale' | 'enterprise';
export type BillingStatus = 'active' | 'past_due' | 'canceled';

export interface PlanTierConfig {
  tier: PlanTier;
  includedQuota: number;
  basePriceCents: number;
  overageUnitCents: number;
}

export const PLAN_TIER_CATALOG: Readonly<Record<PlanTier, PlanTierConfig>> = {
  free: { tier: 'free', includedQuota: 1_000, basePriceCents: 0, overageUnitCents: 0 },
  pro: { tier: 'pro', includedQuota: 50_000, basePriceCents: 2_900, overageUnitCents: 2 },
  scale: { tier: 'scale', includedQuota: 500_000, basePriceCents: 14_900, overageUnitCents: 1 },
  enterprise: { tier: 'enterprise', includedQuota: 5_000_000, basePriceCents: 99_900, overageUnitCents: 1 },
};

export interface CreateBillingEntitlementInput {
  planTier: PlanTier;
  billingPeriod: string;
  meteredUnits: number;
  stripeCustomerRef?: string | null;
}

export interface UpdateBillingEntitlementInput {
  expectedVersion: number;
  planTier?: PlanTier;
  addMeteredUnits?: number;
  status?: BillingStatus;
}

export interface VerifyStripeWebhookInput {
  signatureHeader: string;
  rawBody: string;
  toleranceSeconds?: number;
}

export interface BillingEntitlementRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  planTier: PlanTier;
  billingPeriod: string;
  includedQuota: number;
  meteredUnits: number;
  overageUnits: number;
  estimatedCostCents: number;
  stripeCustomerRef: string | null;
  status: BillingStatus;
  auditChecksum: string;
  entitlementHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const PLAN_TIERS: readonly PlanTier[] = ['free', 'pro', 'scale', 'enterprise'];
const BILLING_STATUSES: readonly BillingStatus[] = ['active', 'past_due', 'canceled'];
const PERIOD_REGEX = /^\d{4}-(0[1-9]|1[0-2])$/;

export function computeBillingCharges(
  planTier: PlanTier,
  meteredUnits: number,
): { includedQuota: number; overageUnits: number; estimatedCostCents: number } {
  const cfg = PLAN_TIER_CATALOG[planTier];
  const safeUnits = Math.max(0, Math.trunc(meteredUnits));
  const overageUnits = Math.max(0, safeUnits - cfg.includedQuota);
  const estimatedCostCents = cfg.basePriceCents + overageUnits * cfg.overageUnitCents;
  return {
    includedQuota: cfg.includedQuota,
    overageUnits,
    estimatedCostCents,
  };
}

export function validateCreateBillingEntitlementInput(
  raw: unknown,
): ValidationResult<CreateBillingEntitlementInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const planTier = typeof obj.planTier === 'string' ? obj.planTier.trim() : '';
  if (!PLAN_TIERS.includes(planTier as PlanTier)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'planTier must be free, pro, scale, or enterprise.' };
  }
  const billingPeriod = typeof obj.billingPeriod === 'string' ? obj.billingPeriod.trim() : '';
  if (!PERIOD_REGEX.test(billingPeriod)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'billingPeriod must match YYYY-MM.' };
  }
  const meteredUnits = obj.meteredUnits === undefined ? 0 : obj.meteredUnits;
  if (typeof meteredUnits !== 'number' || !Number.isInteger(meteredUnits) || meteredUnits < 0) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'meteredUnits must be a non-negative integer.' };
  }
  let stripeCustomerRef: string | null = null;
  if (obj.stripeCustomerRef !== undefined && obj.stripeCustomerRef !== null) {
    if (typeof obj.stripeCustomerRef !== 'string' || obj.stripeCustomerRef.trim().length > 128) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'stripeCustomerRef must be <= 128 chars.' };
    }
    stripeCustomerRef = obj.stripeCustomerRef.trim() || null;
  }

  return {
    ok: true,
    value: {
      planTier: planTier as PlanTier,
      billingPeriod,
      meteredUnits,
      stripeCustomerRef,
    },
  };
}

export function validateUpdateBillingEntitlementInput(
  raw: unknown,
): ValidationResult<UpdateBillingEntitlementInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Update body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be an integer >= 1.' };
  }
  const result: UpdateBillingEntitlementInput = { expectedVersion: obj.expectedVersion };
  let hasField = false;

  if (obj.planTier !== undefined) {
    if (typeof obj.planTier !== 'string' || !PLAN_TIERS.includes(obj.planTier as PlanTier)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Invalid planTier.' };
    }
    result.planTier = obj.planTier as PlanTier;
    hasField = true;
  }
  if (obj.addMeteredUnits !== undefined) {
    if (typeof obj.addMeteredUnits !== 'number' || !Number.isInteger(obj.addMeteredUnits) || obj.addMeteredUnits < 0) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'addMeteredUnits must be a non-negative integer.' };
    }
    result.addMeteredUnits = obj.addMeteredUnits;
    hasField = true;
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !BILLING_STATUSES.includes(obj.status as BillingStatus)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Invalid billing status.' };
    }
    result.status = obj.status as BillingStatus;
    hasField = true;
  }

  if (!hasField) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'At least one of planTier, addMeteredUnits, or status is required.' };
  }
  return { ok: true, value: result };
}
