import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SmartAliasConflictError,
  SmartAliasNotFoundError,
  SmartAliasRoutingRepository,
} from './regex_catch_all_smart_alias_routing_adapter.ts';
import {
  validateCreateSmartAliasRuleInput,
  validateUpdateSmartAliasRuleInput,
} from './regex_catch_all_smart_alias_routing_schema.ts';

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

describe('R25-F57 Regex & Catch-All Smart Alias Routing', () => {
  it('rejects ReDoS nested quantifier patterns and oversized patterns', () => {
    for (const pattern of ['(a+)+', '(.*)*', '(.+)+', `^${'a'.repeat(129)}@acme\\.com$`]) {
      const res = validateCreateSmartAliasRuleInput({
        idempotencyKey: 'idem-redos-1',
        ruleName: 'Unsafe Rule',
        matchPattern: pattern,
        destination: 'ops@acme.com',
      });
      assert.equal(res.ok, false);
      assert.equal(res.code, 'REDOS_PATTERN_REJECTED');
    }

    const valid = validateCreateSmartAliasRuleInput({
      idempotencyKey: 'idem-valid-1',
      ruleName: 'Support Catch-All',
      matchPattern: '^support\\+[a-z0-9-]+@acme\\.com$',
      destination: 'support@acme.com',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.cidrAllowlist, '0.0.0.0/0');
      assert.equal(valid.value.action, 'forward');
      assert.equal(valid.value.rateLimitPerMin, 120);
    }

    assert.equal(validateUpdateSmartAliasRuleInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateSmartAliasRuleInput({ expectedVersion: 1, status: 'paused' }).ok, true);
  });

  it('creates rules, evaluates match/non-match, replays idempotency, enforces isolation/409/immutable usage', async () => {
    const repo = new SmartAliasRoutingRepository(createTestD1());

    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-alias-1',
      ruleName: 'Billing Smart Alias',
      matchPattern: '^billing(\\+[a-z0-9]+)?@acme\\.com$',
      action: 'forward',
      destination: 'finance@acme.com',
      rateLimitPerMin: 240,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'active');
    assert.equal(created.record.matchCount, 0);
    assert.match(created.record.auditChecksum, /^[a-f0-9]{64}$/);

    const hit = await repo.evaluateAddress('tenant-a', created.record.id, 'billing+eu2026@acme.com');
    assert.equal(hit.matched, true);
    assert.equal(hit.action, 'forward');
    assert.equal(hit.destination, 'finance@acme.com');
    assert.equal(hit.matchCount, 1);

    const miss = await repo.evaluateAddress('tenant-a', created.record.id, 'sales@acme.com');
    assert.equal(miss.matched, false);
    assert.equal(miss.action, null);
    assert.equal(miss.destination, null);
    assert.equal(miss.matchCount, 1);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-alias-1',
      ruleName: 'Billing Smart Alias',
      matchPattern: '^billing(\\+[a-z0-9]+)?@acme\\.com$',
      destination: 'finance@acme.com',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), SmartAliasNotFoundError);

    const paused = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      status: 'paused',
      destination: 'archive@acme.com',
      rateLimitPerMin: 60,
    });
    assert.equal(paused.status, 'paused');
    assert.equal(paused.destination, 'archive@acme.com');
    assert.equal(paused.version, 2);

    const pausedEval = await repo.evaluateAddress('tenant-a', created.record.id, 'billing@acme.com');
    assert.equal(pausedEval.matched, false);

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'active' }),
      SmartAliasConflictError,
    );

    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalRulesCreated, 1);
    assert.equal(usage.totalEvaluations, 3);
    assert.equal(usage.totalMatches, 1);
  });
});
