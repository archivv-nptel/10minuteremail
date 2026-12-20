import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SovereignPinConflictError,
  SovereignPinNotFoundError,
  SovereignRegionalPinRepository,
} from './sovereign_regional_mx_webhook_pinning_adapter.ts';
import {
  validateCreateSovereignPinInput,
  validateUpdateSovereignPinInput,
} from './sovereign_regional_mx_webhook_pinning_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f69_sovereign_pins (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      domain_name TEXT NOT NULL,
      region TEXT NOT NULL,
      pinned_mx_host TEXT NOT NULL,
      compliance_regime TEXT NOT NULL,
      webhook_url TEXT NOT NULL,
      cross_border_hops INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pinned',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f69_usage (
      tenant_id TEXT PRIMARY KEY,
      total_pins_configured INTEGER NOT NULL DEFAULT 0,
      total_cross_border_blocked INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );
  `);
  return {
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          return sqlite.prepare(sql).get(...this._params) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...this._params), success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}

describe('R25-F69 Sovereign Regional MX & Webhook Pinning', () => {
  it('validates create and update payloads', () => {
    assert.equal(
      validateCreateSovereignPinInput({
        idempotencyKey: 'ab',
        domainName: 'mail.example.com',
        region: 'EU',
        webhookUrl: 'https://hooks.eu.example.com/ingest',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateSovereignPinInput({
        idempotencyKey: 'idem-pin-bad-domain',
        domainName: 'not a domain',
        region: 'EU',
        webhookUrl: 'https://hooks.eu.example.com/ingest',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateSovereignPinInput({
        idempotencyKey: 'idem-pin-http',
        domainName: 'mail.example.com',
        region: 'IN',
        webhookUrl: 'http://hooks.in.example.com/ingest',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateSovereignPinInput({
        idempotencyKey: 'idem-pin-region',
        domainName: 'mail.example.com',
        region: 'APAC',
        webhookUrl: 'https://hooks.example.com/ingest',
      }).ok,
      false,
    );
    assert.equal(validateUpdateSovereignPinInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateSovereignPinInput({
        expectedVersion: 1,
        region: 'US',
        webhookUrl: 'https://hooks.us.example.com/ingest',
        status: 'paused',
      }).ok,
      true,
    );
  });

  it('maps EU, IN, and US regional MX hosts and regimes with 0 cross-border hops', async () => {
    const repo = new SovereignRegionalPinRepository(createTestD1());
    const cases = [
      {
        region: 'EU',
        expectedHost: 'mx.eu-central.10minuteremail.local',
        expectedRegime: 'GDPR',
        fallback: false,
        expectedStatus: 'pinned',
      },
      {
        region: 'IN',
        expectedHost: 'mx.ap-south-in.10minuteremail.local',
        expectedRegime: 'DPDP',
        fallback: true,
        expectedStatus: 'external_redirect',
      },
      {
        region: 'US',
        expectedHost: 'mx.us-east.10minuteremail.local',
        expectedRegime: 'CCPA_SOC2',
        fallback: false,
        expectedStatus: 'pinned',
      },
    ];

    for (const c of cases) {
      const parsed = validateCreateSovereignPinInput({
        idempotencyKey: `idem-pin-${c.region.toLowerCase()}`,
        domainName: `${c.region.toLowerCase()}.example.com`,
        region: c.region,
        webhookUrl: `https://hooks.${c.region.toLowerCase()}.example.com/webhook`,
        externalSenderFallback: c.fallback,
      });
      assert.equal(parsed.ok, true);
      if (parsed.ok) {
        const { record, replayed } = await repo.create('tenant-geo', parsed.value);
        assert.equal(replayed, false);
        assert.equal(record.pinnedMxHost, c.expectedHost);
        assert.equal(record.complianceRegime, c.expectedRegime);
        assert.equal(record.crossBorderHops, 0);
        assert.equal(record.status, c.expectedStatus);
        assert.match(record.auditChecksum, /^[a-f0-9]{64}$/);
      }
    }

    const usage = await repo.getUsage('tenant-geo');
    assert.equal(usage.totalPinsConfigured, 3);
    assert.equal(usage.totalCrossBorderBlocked, 0);
  });

  it('enforces cross-border block policy, idempotency replay, tenant isolation, optimistic locking, and immutable usage on delete', async () => {
    const repo = new SovereignRegionalPinRepository(createTestD1());
    const parsed = validateCreateSovereignPinInput({
      idempotencyKey: 'idem-pin-eu-core',
      domainName: 'corp.example.eu',
      region: 'EU',
      webhookUrl: 'https://eu.example.eu/hooks/mail',
    });
    assert.equal(parsed.ok, true);

    const created = await repo.create('tenant-a', parsed.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.crossBorderHops, 0);

    const replay = await repo.create('tenant-a', parsed.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), SovereignPinNotFoundError);

    const allowedHop = await repo.checkHopPolicy('tenant-a', created.record.id, 'EU');
    assert.equal(allowedHop.allowed, true);
    assert.equal(allowedHop.pinnedRegion, 'EU');
    assert.equal(allowedHop.targetRegion, 'EU');

    const blockedHop = await repo.checkHopPolicy('tenant-a', created.record.id, 'US');
    assert.equal(blockedHop.allowed, false);
    assert.equal(blockedHop.pinnedRegion, 'EU');
    assert.equal(blockedHop.targetRegion, 'US');
    assert.ok(blockedHop.reason.includes('Cross-border hop blocked'));

    const updated = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      region: 'IN',
      status: 'paused',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.region, 'IN');
    assert.equal(updated.pinnedMxHost, 'mx.ap-south-in.10minuteremail.local');
    assert.equal(updated.complianceRegime, 'DPDP');
    assert.equal(updated.crossBorderHops, 0);
    assert.equal(updated.status, 'paused');

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'pinned' }),
      SovereignPinConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    await assert.rejects(() => repo.getById('tenant-a', created.record.id), SovereignPinNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalPinsConfigured, 1);
    assert.equal(usage.totalCrossBorderBlocked, 1);
  });
});
