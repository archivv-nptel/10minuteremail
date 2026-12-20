import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  PreSendGateConflictError,
  PreSendGateNotFoundError,
  PreSendGateRepository,
} from './pre_send_spam_blacklist_deliverability_gate_adapter.ts';
import {
  validateCreatePreSendGateInput,
  validateUpdatePreSendGateInput,
} from './pre_send_spam_blacklist_deliverability_gate_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f62_presend_gates (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      template_name TEXT NOT NULL,
      sender_domain TEXT NOT NULL,
      spam_score INTEGER NOT NULL,
      block_threshold INTEGER NOT NULL DEFAULT 60,
      triggered_rules_json TEXT NOT NULL,
      allowlist_override INTEGER NOT NULL DEFAULT 0,
      verdict TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f62_usage (
      tenant_id TEXT PRIMARY KEY,
      total_checks_run INTEGER NOT NULL DEFAULT 0,
      total_blocked INTEGER NOT NULL DEFAULT 0,
      total_overrides INTEGER NOT NULL DEFAULT 0,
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

describe('R25-F62 Pre-Send Spam/Blacklist Deliverability Gate', () => {
  it('validates create and update inputs and applies default blockThreshold', () => {
    const ok = validateCreatePreSendGateInput({
      idempotencyKey: 'idem-psg-1',
      templateName: 'Welcome Email',
      subject: 'Welcome to Acme',
      bodyText: 'Hello! To unsubscribe click here: https://acme.example.com/unsub',
      senderDomain: 'mail.acme.example.com',
    });
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.equal(ok.value.blockThreshold, 60);
    }

    assert.equal(
      validateCreatePreSendGateInput({
        idempotencyKey: 'bad',
        templateName: 'Welcome',
        subject: 'Hi',
        bodyText: 'Body',
        senderDomain: 'not-a-domain',
      }).ok,
      false,
    );
    assert.equal(validateUpdatePreSendGateInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdatePreSendGateInput({ expectedVersion: 1, allowlistOverride: true }).ok,
      true,
    );
  });

  it('passes clean templates, blocks spammy templates, supports override, replay, tenant isolation, optimistic locking, and immutable usage', async () => {
    const repo = new PreSendGateRepository(createTestD1());

    const cleanInput = validateCreatePreSendGateInput({
      idempotencyKey: 'idem-clean-1',
      templateName: 'Monthly Digest',
      subject: 'Your monthly product update',
      bodyText: 'Here are the highlights for this month. You can unsubscribe anytime.',
      senderDomain: 'updates.acme.example.com',
    });
    assert.equal(cleanInput.ok, true);
    const clean = await repo.create('tenant-a', cleanInput.value);
    assert.equal(clean.replayed, false);
    assert.equal(clean.record.spamScore, 0);
    assert.equal(clean.record.verdict, 'pass');
    assert.equal(clean.record.auditChecksum.length, 64);

    const spamInput = validateCreatePreSendGateInput({
      idempotencyKey: 'idem-spam-1',
      templateName: 'Promo Blast',
      subject: 'FREE MONEY ACT NOW!',
      bodyText: 'Claim 100% free cash and wire now via https://bit.ly/claim-now',
      senderDomain: 'promo.acme.example.com',
    });
    assert.equal(spamInput.ok, true);
    const blocked = await repo.create('tenant-a', spamInput.value);
    assert.equal(blocked.replayed, false);
    assert.equal(blocked.record.spamScore, 100);
    assert.equal(blocked.record.verdict, 'block');
    assert.ok(blocked.record.triggeredRules.includes('ALL_CAPS_SUBJECT'));
    assert.ok(blocked.record.triggeredRules.includes('MISSING_UNSUBSCRIBE_HINT'));

    // Idempotency replay
    const replay = await repo.create('tenant-a', spamInput.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, blocked.record.id);

    // Tenant isolation
    await assert.rejects(
      () => repo.getById('tenant-b', blocked.record.id),
      PreSendGateNotFoundError,
    );

    // Allowlist override release
    const overridden = await repo.update('tenant-a', blocked.record.id, {
      expectedVersion: 1,
      allowlistOverride: true,
    });
    assert.equal(overridden.verdict, 'override_allow');
    assert.equal(overridden.allowlistOverride, true);
    assert.equal(overridden.version, 2);

    // Optimistic locking conflict (409)
    await assert.rejects(
      () =>
        repo.update('tenant-a', blocked.record.id, {
          expectedVersion: 1,
          verdict: 'block',
        }),
      PreSendGateConflictError,
    );

    // List check
    const listed = await repo.list('tenant-a');
    assert.equal(listed.length, 2);

    // Delete & immutable usage check
    await repo.delete('tenant-a', blocked.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalChecksRun, 2);
    assert.equal(usage.totalBlocked, 1);
    assert.equal(usage.totalOverrides, 1);
  });
});
