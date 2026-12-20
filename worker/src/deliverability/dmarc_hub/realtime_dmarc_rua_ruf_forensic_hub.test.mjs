import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DmarcForensicHubRepository,
  DmarcReportConflictError,
  DmarcReportNotFoundError,
} from './realtime_dmarc_rua_ruf_forensic_hub_adapter.ts';
import {
  validateCreateDmarcReportInput,
  validateUpdateDmarcReportInput,
} from './realtime_dmarc_rua_ruf_forensic_hub_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f47_dmarc_reports (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      domain TEXT NOT NULL,
      report_type TEXT NOT NULL DEFAULT 'rua',
      reporter_org TEXT NOT NULL,
      total_messages INTEGER NOT NULL DEFAULT 0,
      pass_count INTEGER NOT NULL DEFAULT 0,
      fail_count INTEGER NOT NULL DEFAULT 0,
      spf_pass_rate_bps INTEGER NOT NULL DEFAULT 0,
      dkim_pass_rate_bps INTEGER NOT NULL DEFAULT 0,
      dns_fix_suggestion TEXT,
      status TEXT NOT NULL DEFAULT 'ingested',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f47_usage (
      tenant_id TEXT PRIMARY KEY,
      total_reports_ingested INTEGER NOT NULL DEFAULT 0,
      total_failed_messages INTEGER NOT NULL DEFAULT 0,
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

const VALID_RUA_XML = `
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
  </report_metadata>
  <record>
    <row>
      <source_ip>203.0.113.10</source_ip>
      <count>8</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.25</source_ip>
      <count>2</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
  </record>
</feedback>
`;

describe('R25-F47 Real-Time DMARC RUA/RUF Forensic Hub', () => {
  it('validates create and update payloads strictly', () => {
    assert.equal(validateCreateDmarcReportInput(null).ok, false);
    assert.equal(
      validateCreateDmarcReportInput({
        idempotencyKey: 'ab',
        domain: 'example.com',
        reporterOrg: 'google.com',
        rawXml: '<feedback/>',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDmarcReportInput({
        idempotencyKey: 'idem-f47-1',
        domain: 'not a domain',
        reporterOrg: 'google.com',
        rawXml: '<feedback/>',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDmarcReportInput({
        idempotencyKey: 'idem-f47-1',
        domain: 'example.com',
        reportType: 'invalid',
        reporterOrg: 'google.com',
        rawXml: '<feedback/>',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDmarcReportInput({
        idempotencyKey: 'idem-f47-1',
        domain: 'example.com',
        reporterOrg: 'g',
        rawXml: '<feedback/>',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDmarcReportInput({
        idempotencyKey: 'idem-f47-1',
        domain: 'example.com',
        reporterOrg: 'google.com',
        rawXml: '   ',
      }).ok,
      false,
    );

    const valid = validateCreateDmarcReportInput({
      idempotencyKey: 'idem-f47-1',
      domain: 'Example.COM',
      reporterOrg: 'google.com',
      rawXml: VALID_RUA_XML,
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.reportType, 'rua');
      assert.equal(valid.value.domain, 'example.com');
    }

    assert.equal(validateUpdateDmarcReportInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateDmarcReportInput({ expectedVersion: 1, status: 'bad' }).ok, false);
    assert.equal(validateUpdateDmarcReportInput({ expectedVersion: 1, status: 'resolved' }).ok, true);
  });

  it('parses valid RUA XML, computes pass/fail rates, generates DNS fix, replays idempotently, and isolates tenants', async () => {
    const repo = new DmarcForensicHubRepository(createTestD1());
    const first = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dmarc-1',
      domain: 'example.com',
      reportType: 'rua',
      reporterOrg: 'google.com',
      rawXml: VALID_RUA_XML,
    });

    assert.equal(first.replayed, false);
    assert.equal(first.record.totalMessages, 10);
    assert.equal(first.record.passCount, 8);
    assert.equal(first.record.failCount, 2);
    assert.equal(first.record.spfPassRateBps, 8000);
    assert.equal(first.record.dkimPassRateBps, 8000);
    assert.equal(first.record.status, 'alerted');
    assert.equal(
      first.record.dnsFixSuggestion,
      'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; adkim=s; aspf=s',
    );
    assert.equal(first.record.auditChecksum.length, 64);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dmarc-1',
      domain: 'example.com',
      reportType: 'rua',
      reporterOrg: 'google.com',
      rawXml: VALID_RUA_XML,
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    const otherList = await repo.list('tenant-b');
    assert.equal(otherList.length, 0);
    await assert.rejects(() => repo.getById('tenant-b', first.record.id), DmarcReportNotFoundError);
  });

  it('handles malformed ISP XML gracefully without throwing', async () => {
    const repo = new DmarcForensicHubRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dmarc-malformed',
      domain: 'broken.example',
      reportType: 'ruf',
      reporterOrg: 'legacy-isp.net',
      rawXml: '<feedback><record><row><count>abc<broken></feedback',
    });

    assert.equal(record.totalMessages, 0);
    assert.equal(record.passCount, 0);
    assert.equal(record.failCount, 0);
    assert.equal(record.spfPassRateBps, 0);
    assert.equal(record.dkimPassRateBps, 0);
    assert.equal(record.status, 'ingested');
    assert.equal(record.dnsFixSuggestion, null);
  });

  it('enforces optimistic locking and preserves immutable usage on delete', async () => {
    const repo = new DmarcForensicHubRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dmarc-2',
      domain: 'alerts.example',
      reportType: 'rua',
      reporterOrg: 'microsoft.com',
      rawXml: VALID_RUA_XML,
    });

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 2, status: 'resolved' }),
      DmarcReportConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: record.version,
      status: 'resolved',
      dnsFixSuggestion: 'v=DMARC1; p=reject; rua=mailto:dmarc@alerts.example; adkim=s; aspf=s',
    });
    assert.equal(updated.status, 'resolved');
    assert.equal(updated.version, 2);

    await repo.delete('tenant-a', record.id);
    await assert.rejects(() => repo.getById('tenant-a', record.id), DmarcReportNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalReportsIngested, 1);
    assert.equal(usage.totalFailedMessages, 2);
  });
});
