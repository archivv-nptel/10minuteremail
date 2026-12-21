import {
  computeBillingCharges,
  type BillingEntitlementRecord,
  type BillingStatus,
  type CreateBillingEntitlementInput,
  type PlanTier,
  type UpdateBillingEntitlementInput,
} from './stripe_usage_metering_self_serve_billing_schema.ts';

export class BillingConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BillingConflictError';
  }
}

export class BillingNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BillingNotFoundError';
  }
}

interface BillingRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  plan_tier: string;
  billing_period: string;
  included_quota: number;
  metered_units: number;
  overage_units: number;
  estimated_cost_cents: number;
  stripe_customer_ref: string | null;
  status: string;
  audit_checksum: string;
  entitlement_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

export async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyStripeWebhookSignature(params: {
  signatureHeader: string;
  rawBody: string;
  webhookSecret: string;
  nowSeconds?: number;
  toleranceSeconds?: number;
}): Promise<{ valid: boolean; reason?: string; timestamp?: number }> {
  const parts = params.signatureHeader.split(',').map((s) => s.trim());
  let timestampStr: string | undefined;
  const v1Sigs: string[] = [];

  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === 't') timestampStr = v;
    if (k === 'v1' && v.length > 0) v1Sigs.push(v);
  }

  if (!timestampStr || v1Sigs.length === 0) {
    return { valid: false, reason: 'Missing t or v1 component in Stripe-Signature header.' };
  }
  const timestamp = Number(timestampStr);
  if (!Number.isInteger(timestamp) || timestamp <= 0) {
    return { valid: false, reason: 'Invalid Stripe-Signature timestamp.' };
  }

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = params.toleranceSeconds ?? 300;
  if (Math.abs(nowSec - timestamp) > tolerance) {
    return { valid: false, reason: 'Stripe webhook timestamp outside replay tolerance window.' };
  }

  const expected = await hmacSha256Hex(params.webhookSecret, `${timestamp}.${params.rawBody}`);
  const matched = v1Sigs.some((sig) => constantTimeEqual(sig.toLowerCase(), expected.toLowerCase()));
  if (!matched) {
    return { valid: false, reason: 'Stripe webhook HMAC-SHA256 signature mismatch.' };
  }
  return { valid: true, timestamp };
}

function mapRow(row: BillingRow): BillingEntitlementRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    planTier: row.plan_tier as PlanTier,
    billingPeriod: row.billing_period,
    includedQuota: row.included_quota,
    meteredUnits: row.metered_units,
    overageUnits: row.overage_units,
    estimatedCostCents: row.estimated_cost_cents,
    stripeCustomerRef: row.stripe_customer_ref,
    status: row.status as BillingStatus,
    auditChecksum: row.audit_checksum,
    entitlementHmac: row.entitlement_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'plan_tier',
  'billing_period',
  'included_quota',
  'metered_units',
  'overage_units',
  'estimated_cost_cents',
  'stripe_customer_ref',
  'status',
  'audit_checksum',
  'entitlement_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class BillingEntitlementRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async mutateWithLedger(
    mutation: D1PreparedStatement,
    tenantId: string,
    entitlementId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<number> {
    const ledger = this.db.prepare(
      `INSERT INTO f20_billing_usage_ledger (id, tenant_id, entitlement_id, action, latency_ms, created_at)
       SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
    ).bind(crypto.randomUUID(), tenantId, entitlementId, action, latencyMs, createdAt);
    const result = await this.db.batch([mutation, ledger]);
    const changed = result[0]?.meta?.changes;
    if (result.length !== 2 || result.some(row => !row.success) ||
        (changed !== 0 && changed !== 1) || changed !== result[1]?.meta?.changes) {
      throw new Error('Billing state and usage ledger changes were not confirmed.');
    }
    return changed;
  }

  async createEntitlement(
    tenantId: string,
    actorId: string,
    input: CreateBillingEntitlementInput,
    idempotencyKey?: string,
  ): Promise<{ record: BillingEntitlementRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    const readReplay = async () => {
      if (normKey === null) return null;
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f20_billing_entitlements WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<BillingRow>();
      if (!existing) return null;
      if (existing.deleted_at !== null || existing.plan_tier !== input.planTier ||
          existing.billing_period !== input.billingPeriod || existing.metered_units !== input.meteredUnits ||
          existing.stripe_customer_ref !== (input.stripeCustomerRef ?? null)) {
        throw new BillingConflictError('Idempotency key is already used by another or deleted entitlement.');
      }
      return { record: mapRow(existing), replayed: true, latencyMs: Math.max(0, Date.now() - startedAt) };
    };
    const replay = await readReplay();
    if (replay) return replay;

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const charges = computeBillingCharges(input.planTier, input.meteredUnits);
    const canonical = JSON.stringify({
      id,
      tenantId,
      planTier: input.planTier,
      billingPeriod: input.billingPeriod,
      includedQuota: charges.includedQuota,
      meteredUnits: input.meteredUnits,
      overageUnits: charges.overageUnits,
      estimatedCostCents: charges.estimatedCostCents,
      status: 'active',
      version: 1,
    });
    const [auditChecksum, entitlementHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:1:${canonical}`),
    ]);

    const insert = this.db
      .prepare(
        `INSERT INTO f20_billing_entitlements (${SELECT_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.planTier,
        input.billingPeriod,
        charges.includedQuota,
        input.meteredUnits,
        charges.overageUnits,
        charges.estimatedCostCents,
        input.stripeCustomerRef ?? null,
        'active',
        auditChecksum,
        entitlementHmac,
        1,
        nowIso,
        nowIso,
      );

    const latencyMs = Math.max(0, Date.now() - startedAt);
    try {
      if (await this.mutateWithLedger(insert, tenantId, id, `create:${actorId}`, latencyMs, nowIso) !== 1) {
        throw new Error('Entitlement was not stored.');
      }
    } catch (error) {
      const winner = await readReplay();
      if (winner) return winner;
      throw error;
    }

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: normKey,
        planTier: input.planTier,
        billingPeriod: input.billingPeriod,
        includedQuota: charges.includedQuota,
        meteredUnits: input.meteredUnits,
        overageUnits: charges.overageUnits,
        estimatedCostCents: charges.estimatedCostCents,
        stripeCustomerRef: input.stripeCustomerRef ?? null,
        status: 'active',
        auditChecksum,
        entitlementHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async listEntitlements(tenantId: string, limit = 50): Promise<BillingEntitlementRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f20_billing_entitlements WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<BillingRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getEntitlement(tenantId: string, id: string): Promise<BillingEntitlementRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f20_billing_entitlements WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<BillingRow>();
    return row ? mapRow(row) : null;
  }

  async updateEntitlement(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateBillingEntitlementInput,
  ): Promise<BillingEntitlementRecord> {
    const startedAt = Date.now();
    const existing = await this.getEntitlement(tenantId, id);
    if (!existing) {
      throw new BillingNotFoundError(`Billing entitlement '${id}' not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new BillingConflictError(
        `Version conflict for '${id}': expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextTier = input.planTier ?? existing.planTier;
    const nextUnits = existing.meteredUnits + (input.addMeteredUnits ?? 0);
    const nextStatus = input.status ?? existing.status;
    const charges = computeBillingCharges(nextTier, nextUnits);
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const canonical = JSON.stringify({
      id,
      tenantId,
      planTier: nextTier,
      billingPeriod: existing.billingPeriod,
      includedQuota: charges.includedQuota,
      meteredUnits: nextUnits,
      overageUnits: charges.overageUnits,
      estimatedCostCents: charges.estimatedCostCents,
      status: nextStatus,
      version: nextVersion,
    });
    const [auditChecksum, entitlementHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${nextVersion}:${canonical}`),
    ]);

    const update = this.db
      .prepare(
        `UPDATE f20_billing_entitlements
         SET plan_tier = ?, included_quota = ?, metered_units = ?, overage_units = ?,
             estimated_cost_cents = ?, status = ?, audit_checksum = ?, entitlement_hmac = ?,
             version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextTier,
        charges.includedQuota,
        nextUnits,
        charges.overageUnits,
        charges.estimatedCostCents,
        nextStatus,
        auditChecksum,
        entitlementHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      );

    const changed = await this.mutateWithLedger(update, tenantId, id, `update:${actorId}`, Math.max(0, Date.now() - startedAt), nowIso);
    if (changed === 0) {
      throw new BillingConflictError(`Concurrent modification detected for '${id}'.`);
    }


    return {
      ...existing,
      planTier: nextTier,
      includedQuota: charges.includedQuota,
      meteredUnits: nextUnits,
      overageUnits: charges.overageUnits,
      estimatedCostCents: charges.estimatedCostCents,
      status: nextStatus,
      auditChecksum,
      entitlementHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteEntitlement(tenantId: string, actorId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const archive = this.db
      .prepare(
        'UPDATE f20_billing_entitlements SET deleted_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL',
      )
      .bind(nowIso, nowIso, tenantId, id);
    const changed = await this.mutateWithLedger(archive, tenantId, id, `delete:${actorId}`, Math.max(0, Date.now() - startedAt), nowIso);
    if (changed === 0) {
      throw new BillingNotFoundError(`Billing entitlement '${id}' not found.`);
    }
  }
}
