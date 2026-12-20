import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DomainOnboardingConflictError,
  DomainOnboardingNotFoundError,
  DomainOnboardingRepository,
} from './white_label_customer_domain_onboarding_kit_adapter.ts';
import {
  validateCreateDomainOnboardingInput,
  validateUpdateDomainOnboardingInput,
} from './white_label_customer_domain_onboarding_kit_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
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

describe('R25-F64 White-Label Customer-Domain Onboarding Kit', () => {
  it('validates create and update payloads with defaults and strict checks', () => {
    const valid = validateCreateDomainOnboardingInput({
      idempotencyKey: 'idem-dom-1',
      customerDomain: 'Mail.Acme.Example.com',
      propagationWebhookUrl: 'https://hooks.acme.example.com/dns',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.customerDomain, 'mail.acme.example.com');
      assert.equal(valid.value.dkimSelector, 'remail1');
      assert.equal(valid.value.domainConnectProvider, 'auto');
      assert.equal(valid.value.propagationWebhookUrl, 'https://hooks.acme.example.com/dns');
    }

    assert.equal(
      validateCreateDomainOnboardingInput({
        idempotencyKey: 'ok12',
        customerDomain: 'invalid domain',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDomainOnboardingInput({
        idempotencyKey: 'ok12',
        customerDomain: 'acme.example.com',
        dkimSelector: 'a',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDomainOnboardingInput({
        idempotencyKey: 'ok12',
        customerDomain: 'acme.example.com',
        propagationWebhookUrl: 'http://insecure.example.com/hook',
      }).ok,
      false,
    );

    assert.equal(validateUpdateDomainOnboardingInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateDomainOnboardingInput({
        expectedVersion: 1,
        spfVerified: true,
        status: 'propagating',
      }).ok,
      true,
    );
  });

  it('creates tenant-isolated DKIM hints, auto-promotes to verified once, replays idempotently, isolates tenants, handles 409 conflicts, and preserves immutable usage', async () => {
    const repo = new DomainOnboardingRepository(createTestD1());

    const inputA = validateCreateDomainOnboardingInput({
      idempotencyKey: 'idem-onboard-1',
      customerDomain: 'mail.acme.example.com',
      dkimSelector: 's2026',
      domainConnectProvider: 'cloudflare',
    });
    assert.equal(inputA.ok, true);

    const createdA = await repo.create('tenant-a', inputA.value);
    assert.equal(createdA.replayed, false);
    assert.equal(createdA.record.status, 'pending_dns');
    assert.match(createdA.record.dkimPublicKeyHint, /^v=DKIM1; k=rsa; p=[a-f0-9]{32}$/);
    assert.match(createdA.record.auditChecksum, /^[a-f0-9]{64}$/);

    // Same domain/selector on another tenant yields a distinct DKIM key hint
    const createdB = await repo.create('tenant-b', inputA.value);
    assert.notEqual(createdB.record.dkimPublicKeyHint, createdA.record.dkimPublicKeyHint);

    // Idempotency replay
    const replay = await repo.create('tenant-a', inputA.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, createdA.record.id);

    // Tenant isolation
    await assert.rejects(
      () => repo.getById('tenant-b', createdA.record.id),
      DomainOnboardingNotFoundError,
    );

    // Partial DNS verification does not promote to verified
    const step1 = await repo.update('tenant-a', createdA.record.id, {
      expectedVersion: 1,
      spfVerified: true,
      dkimVerified: true,
      status: 'propagating',
    });
    assert.equal(step1.status, 'propagating');
    assert.equal(step1.version, 2);
    assert.equal((await repo.getUsage('tenant-a')).totalDomainsVerified, 0);

    // Optimistic locking conflict (stale version 1)
    await assert.rejects(
      () =>
        repo.update('tenant-a', createdA.record.id, {
          expectedVersion: 1,
          dmarcVerified: true,
        }),
      DomainOnboardingConflictError,
    );

    // All three DNS flags true -> auto-promote to verified & increment usage once
    const verified = await repo.update('tenant-a', createdA.record.id, {
      expectedVersion: 2,
      dmarcVerified: true,
    });
    assert.equal(verified.status, 'verified');
    assert.equal(verified.spfVerified, true);
    assert.equal(verified.dkimVerified, true);
    assert.equal(verified.dmarcVerified, true);
    assert.equal((await repo.getUsage('tenant-a')).totalDomainsVerified, 1);

    // Updating an already verified record must not double-increment totalDomainsVerified
    await repo.update('tenant-a', createdA.record.id, {
      expectedVersion: 3,
      dmarcVerified: true,
    });
    assert.equal((await repo.getUsage('tenant-a')).totalDomainsVerified, 1);

    // Immutable usage on delete
    await repo.delete('tenant-a', createdA.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalDomainsStarted, 1);
    assert.equal(usage.totalDomainsVerified, 1);
  });
});
