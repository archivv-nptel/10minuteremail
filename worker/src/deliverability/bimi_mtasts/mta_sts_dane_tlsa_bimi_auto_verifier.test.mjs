import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  TlsBimiCheckConflictError,
  TlsBimiCheckNotFoundError,
  TlsBimiVerifierRepository,
} from './mta_sts_dane_tlsa_bimi_auto_verifier_adapter.ts';
import {
  validateCreateTlsBimiCheckInput,
  validateUpdateTlsBimiCheckInput,
} from './mta_sts_dane_tlsa_bimi_auto_verifier_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f53_tls_bimi_checks (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      domain TEXT NOT NULL,
      mta_sts_mode TEXT NOT NULL DEFAULT 'none',
      mta_sts_valid INTEGER NOT NULL DEFAULT 0,
      dane_tlsa_valid INTEGER NOT NULL DEFAULT 0,
      bimi_svg_tiny_ps_valid INTEGER NOT NULL DEFAULT 0,
      vmc_days_until_expiry INTEGER NOT NULL DEFAULT 90,
      renewal_alert INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'invalid',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f53_usage (
      tenant_id TEXT PRIMARY KEY,
      total_verifications INTEGER NOT NULL DEFAULT 0,
      total_renewal_alerts INTEGER NOT NULL DEFAULT 0,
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

const VALID_MTA_STS = [
  'version: STSv1',
  'mode: enforce',
  'mx: mail.example.com',
  'max_age: 604800',
].join('\n');

const VALID_DANE_TLSA = '3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const VALID_SVG_TINY_PS = '<svg xmlns="http://www.w3.org/2000/svg" baseProfile="tiny-ps" viewBox="0 0 100 100"><circle cx="50" cy="50" r="40"/></svg>';

describe('R25-F53 MTA-STS, DANE/TLSA & BIMI Auto-Verifier', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateTlsBimiCheckInput(null).ok, false);
    assert.equal(
      validateCreateTlsBimiCheckInput({ idempotencyKey: 'ab', domain: 'example.com', mtaStsPolicyText: VALID_MTA_STS }).ok,
      false,
    );
    assert.equal(
      validateCreateTlsBimiCheckInput({ idempotencyKey: 'idem-f53-1', domain: 'not-a-domain', mtaStsPolicyText: VALID_MTA_STS }).ok,
      false,
    );
    assert.equal(
      validateCreateTlsBimiCheckInput({
        idempotencyKey: 'idem-f53-1',
        domain: 'example.com',
        mtaStsPolicyText: VALID_MTA_STS,
        daneTlsaRecord: VALID_DANE_TLSA,
        bimiSvgText: VALID_SVG_TINY_PS,
        vmcDaysUntilExpiry: 90,
      }).ok,
      true,
    );
    assert.equal(validateUpdateTlsBimiCheckInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateTlsBimiCheckInput({ expectedVersion: 1, vmcDaysUntilExpiry: 15, status: 'expiring_soon' }).ok, true);
  });

  it('verifies valid MTA-STS + DANE + SVG-Tiny-PS, replays idempotently, and isolates tenants', async () => {
    const repo = new TlsBimiVerifierRepository(createTestD1());
    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-bimi-1',
      domain: 'example.com',
      mtaStsPolicyText: VALID_MTA_STS,
      daneTlsaRecord: VALID_DANE_TLSA,
      bimiSvgText: VALID_SVG_TINY_PS,
      vmcDaysUntilExpiry: 90,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.mtaStsMode, 'enforce');
    assert.equal(created.record.mtaStsValid, true);
    assert.equal(created.record.daneTlsaValid, true);
    assert.equal(created.record.bimiSvgTinyPsValid, true);
    assert.equal(created.record.renewalAlert, false);
    assert.equal(created.record.status, 'verified');
    assert.equal(created.record.auditChecksum.length, 64);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-bimi-1',
      domain: 'example.com',
      mtaStsPolicyText: VALID_MTA_STS,
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    const listA = await repo.list('tenant-a');
    assert.equal(listA.length, 1);
    const listB = await repo.list('tenant-b');
    assert.equal(listB.length, 0);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), TlsBimiCheckNotFoundError);
  });

  it('triggers VMC <= 30d renewal alert and rejects script-injected SVG and invalid MTA-STS', async () => {
    const repo = new TlsBimiVerifierRepository(createTestD1());

    const expiring = await repo.create('tenant-a', {
      idempotencyKey: 'idem-bimi-exp',
      domain: 'expiring.example.com',
      mtaStsPolicyText: VALID_MTA_STS,
      daneTlsaRecord: '3 1 2 deadbeef0123456789abcdef',
      bimiSvgText: '<svg baseProfile="tiny-ps"><script>alert(1)</script></svg>',
      vmcDaysUntilExpiry: 30,
    });
    assert.equal(expiring.record.mtaStsValid, true);
    assert.equal(expiring.record.daneTlsaValid, true);
    assert.equal(expiring.record.bimiSvgTinyPsValid, false);
    assert.equal(expiring.record.renewalAlert, true);
    assert.equal(expiring.record.status, 'expiring_soon');

    const invalid = await repo.create('tenant-a', {
      idempotencyKey: 'idem-bimi-inv',
      domain: 'invalid.example.com',
      mtaStsPolicyText: 'version: STSv1\nmode: none\n',
      daneTlsaRecord: '0 0 0 bad',
      bimiSvgText: null,
      vmcDaysUntilExpiry: 60,
    });
    assert.equal(invalid.record.mtaStsMode, 'none');
    assert.equal(invalid.record.mtaStsValid, false);
    assert.equal(invalid.record.daneTlsaValid, false);
    assert.equal(invalid.record.bimiSvgTinyPsValid, false);
    assert.equal(invalid.record.status, 'invalid');
  });

  it('enforces optimistic locking 409 and immutable usage on delete', async () => {
    const repo = new TlsBimiVerifierRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-bimi-lock',
      domain: 'lock.example.com',
      mtaStsPolicyText: VALID_MTA_STS,
      daneTlsaRecord: '2 1 1 abcdef0123456789',
      bimiSvgText: VALID_SVG_TINY_PS,
      vmcDaysUntilExpiry: 90,
    });
    assert.equal(record.status, 'verified');
    assert.equal(record.version, 1);

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: 1,
      vmcDaysUntilExpiry: 14,
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.renewalAlert, true);
    assert.equal(updated.status, 'expiring_soon');

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'verified' }),
      TlsBimiCheckConflictError,
    );

    await repo.delete('tenant-a', record.id);
    await assert.rejects(() => repo.getById('tenant-a', record.id), TlsBimiCheckNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalVerifications, 1);
    assert.equal(usage.totalRenewalAlerts, 1);
  });
});
