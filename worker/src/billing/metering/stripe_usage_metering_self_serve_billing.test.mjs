import { readFileSync } from "node:fs";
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
  sqlite.exec(readFileSync(new URL(
    '../../../../db/migrations/r25-f20_stripe_usage_metering_self_serve_billing.sql', import.meta.url,
  ), 'utf8'));
  return {
    sqlite,
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const results = statements.map(statement => statement.runSync());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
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
          return this.runSync();
        },
        runSync() {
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
    assert.equal(ledgerCount.cnt, 3);
  });
});

it('rolls back local metering when the ledger fails and counts simultaneous creates once', async () => {
  const db = createDb();
  const repo = new BillingEntitlementRepository(db, 'synthetic-billing-signing-secret');
  const input = { planTier: 'pro', billingPeriod: '2026-12', meteredUnits: 12 };
  const fail = () => db.sqlite.exec(`CREATE TRIGGER fail_billing_ledger BEFORE INSERT ON f20_billing_usage_ledger
    BEGIN SELECT RAISE(ABORT, 'synthetic ledger failure'); END;`);
  const recover = () => db.sqlite.exec('DROP TRIGGER fail_billing_ledger');
  const catalog = () => db.sqlite.prepare('SELECT * FROM f20_billing_entitlements').all();
  fail();
  await assert.rejects(() => repo.createEntitlement('tenant-a', 'actor-a', input, 'fixture'));
  assert.deepEqual(catalog(), []);
  recover();
  const same = await Promise.all(Array.from({ length: 4 }, () =>
    repo.createEntitlement('tenant-a', 'actor-a', input, 'fixture')));
  assert.equal(same.filter(x => !x.replayed).length, 1);
  assert.equal(new Set(same.map(x => x.record.id)).size, 1);
  const id = same[0].record.id;
  await assert.rejects(
    () => repo.createEntitlement('tenant-a', 'actor-a', { ...input, meteredUnits: 13 }, 'fixture'),
    BillingConflictError,
  );
  const before = catalog();
  fail();
  await assert.rejects(() => repo.updateEntitlement('tenant-a', 'actor-a', id, {
    expectedVersion: 1, addMeteredUnits: 10,
  }));
  await assert.rejects(() => repo.deleteEntitlement('tenant-a', 'actor-a', id));
  assert.deepEqual(catalog(), before);
  recover();
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM f20_billing_usage_ledger').get().n, 1);
  db.sqlite.close();
});
