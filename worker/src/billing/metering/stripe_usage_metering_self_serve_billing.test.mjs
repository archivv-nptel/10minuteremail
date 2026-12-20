import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import {
  computeBillingCharges,
  validateCreateBillingEntitlementInput,
  validateUpdateBillingEntitlementInput,
} from './stripe_usage_metering_self_serve_billing_schema.ts';
import {
  BillingConflictError,
  BillingEntitlementRepository,
  BillingNotFoundError,
  hmacSha256Hex,
  verifyStripeWebhookSignature,
} from './stripe_usage_metering_self_serve_billing_adapter.ts';

function createDb() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(`
    CREATE TABLE f20_billing_entitlements (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT,
      plan_tier TEXT NOT NULL,
      billing_period TEXT NOT NULL,
      included_quota INTEGER NOT NULL,
      metered_units INTEGER NOT NULL DEFAULT 0,
      overage_units INTEGER NOT NULL DEFAULT 0,
      estimated_cost_cents INTEGER NOT NULL DEFAULT 0,
      stripe_customer_ref TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      audit_checksum TEXT NOT NULL,
      entitlement_hmac TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      deleted_at TEXT
    );
    CREATE TABLE f20_billing_usage_ledger (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      entitlement_id TEXT,
      action TEXT NOT NULL,
      latency_ms INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );
  `);
  return {
    sqlite,
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          const r = sqlite.prepare(sql).get(...params);
          return r === undefined ? null : r;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...params), success: true, meta: { changes: 0 } };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...params);
          return { results: [], success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
      return stmt;
    },
  };
}

describe('R25-F20 Stripe/Usage Metering & Self-Serve Billing', () => {
  it('calculates tier quota, overage, and validates inputs', () => {
    const charges = computeBillingCharges('pro', 55_000);
    assert.equal(charges.includedQuota, 50_000);
    assert.equal(charges.overageUnits, 5_000);
    assert.equal(charges.estimatedCostCents, 2_900 + 5_000 * 2);

    assert.equal(validateCreateBillingEntitlementInput({ planTier: 'pro', billingPeriod: '2026-12', meteredUnits: 100 }).ok, true);
    assert.equal(validateCreateBillingEntitlementInput({ planTier: 'invalid', billingPeriod: '2026-12' }).ok, false);
    assert.equal(validateUpdateBillingEntitlementInput({ expectedVersion: 1 }).ok, false);
  });

  it('verifies Stripe HMAC-SHA256 webhook signatures and rejects tampered/expired payloads', async () => {
    const secret = 'whsec_test_12345';
    const rawBody = JSON.stringify({ id: 'evt_1', type: 'invoice.paid' });
    const ts = 1_700_000_000;
    const sig = await hmacSha256Hex(secret, `${ts}.${rawBody}`);

    const ok = await verifyStripeWebhookSignature({
      signatureHeader: `t=${ts},v1=${sig}`,
      rawBody,
      webhookSecret: secret,
      nowSeconds: ts + 10,
    });
    assert.equal(ok.valid, true);

    const expired = await verifyStripeWebhookSignature({
      signatureHeader: `t=${ts},v1=${sig}`,
      rawBody,
      webhookSecret: secret,
      nowSeconds: ts + 600,
    });
    assert.equal(expired.valid, false);

    const tampered = await verifyStripeWebhookSignature({
      signatureHeader: `t=${ts},v1=${sig}`,
      rawBody: rawBody + ' ',
      webhookSecret: secret,
      nowSeconds: ts + 10,
    });
    assert.equal(tampered.valid, false);
  });

  it('supports CRUD, idempotency replay, 409 lock, tenant isolation, and immutable ledger', async () => {
    const db = createDb();
    const repo = new BillingEntitlementRepository(db, 'billing-signing-secret');

    const c1 = await repo.createEntitlement(
      'tenant-a',
      'actor-1',
      { planTier: 'pro', billingPeriod: '2026-12', meteredUnits: 49_000 },
      'idem-b1',
    );
    assert.equal(c1.replayed, false);
    assert.equal(c1.record.overageUnits, 0);

    const c2 = await repo.createEntitlement(
      'tenant-a',
      'actor-1',
      { planTier: 'pro', billingPeriod: '2026-12', meteredUnits: 49_000 },
      'idem-b1',
    );
    assert.equal(c2.replayed, true);
    assert.equal(c2.record.id, c1.record.id);

    const updated = await repo.updateEntitlement('tenant-a', 'actor-1', c1.record.id, {
      expectedVersion: 1,
      addMeteredUnits: 3_000,
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.overageUnits, 2_000);

    await assert.rejects(
      () => repo.updateEntitlement('tenant-a', 'actor-1', c1.record.id, { expectedVersion: 1, status: 'past_due' }),
      BillingConflictError,
    );

    // Cross-tenant isolation
    assert.equal(await repo.getEntitlement('tenant-b', c1.record.id), null);
    await assert.rejects(() => repo.deleteEntitlement('tenant-b', 'actor-2', c1.record.id), BillingNotFoundError);

    await repo.deleteEntitlement('tenant-a', 'actor-1', c1.record.id);
    assert.equal(await repo.getEntitlement('tenant-a', c1.record.id), null);

    const ledgerCount = db.sqlite.prepare('SELECT COUNT(*) AS cnt FROM f20_billing_usage_ledger').get();
    assert.equal(ledgerCount.cnt, 4);
  });
});
