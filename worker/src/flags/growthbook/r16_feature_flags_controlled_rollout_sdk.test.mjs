import process from 'node:process';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  FeatureFlagConflictError,
  FeatureFlagRepository,
  evaluateFeatureFlag,
  murmurHash3_32,
} from './r16_feature_flags_controlled_rollout_sdk_adapter.ts';
import {
  validateCreateFeatureFlagInput,
  validateEvaluateFeatureFlagInput,
  validateUpdateFeatureFlagInput,
} from './r16_feature_flags_controlled_rollout_sdk_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const migrationPath = path.resolve(process.cwd(), '../db/migrations/r25-f25_r16_feature_flags_controlled_rollout_sdk.sql');
  sqlite.exec(fs.readFileSync(migrationPath, 'utf8'));
  return {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(sql).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(sql).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(sql).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F25 schema validation rejects invalid flagKey, rolloutPercentage, and variants', () => {
  assert.equal(validateCreateFeatureFlagInput(null).ok, false);
  assert.equal(
    validateCreateFeatureFlagInput({
      flagKey: 'INVALID KEY!',
      rolloutPercentage: 50,
      variants: [{ key: 'a', weight: 100 }],
      defaultVariant: 'control',
    }).ok,
    false,
  );
  assert.equal(
    validateCreateFeatureFlagInput({
      flagKey: 'edge-router-v2',
      rolloutPercentage: 150,
      variants: [{ key: 'a', weight: 100 }],
      defaultVariant: 'control',
    }).ok,
    false,
  );
  assert.equal(validateUpdateFeatureFlagInput({ expectedVersion: 0 }).ok, false);
  assert.equal(validateEvaluateFeatureFlagInput({ subjectId: '' }).ok, false);
});

test('R25-F25 MurmurHash3 sticky bucketing is deterministic and respects targeting rules', async () => {
  const h1 = murmurHash3_32('tenant-a:edge-v2:salt1:user-42', 1337);
  const h2 = murmurHash3_32('tenant-a:edge-v2:salt1:user-42', 1337);
  assert.equal(h1, h2);

  const db = createSqliteD1();
  const repo = new FeatureFlagRepository(db, 'test-f25-signing-secret-123456');

  const created = await repo.create(
    'tenant-a',
    {
      flagKey: 'edge-v2-rollout',
      rolloutPercentage: 100,
      salt: 'stable-salt',
      variants: [
        { key: 'control', weight: 50 },
        { key: 'treatment', weight: 50 },
      ],
      targetingRules: [{ attribute: 'plan', equals: 'enterprise', variant: 'treatment' }],
      defaultVariant: 'control',
    },
    'idem-f25-1',
  );
  assert.equal(created.deduplicated, false);
  assert.equal(created.record.version, 1);

  const dedup = await repo.create(
    'tenant-a',
    {
      flagKey: 'edge-v2-rollout',
      rolloutPercentage: 100,
      variants: [{ key: 'control', weight: 100 }],
      defaultVariant: 'control',
    },
    'idem-f25-1',
  );
  assert.equal(dedup.deduplicated, true);
  assert.equal(dedup.record.id, created.record.id);

  // Sticky evaluation
  const e1 = evaluateFeatureFlag(created.record, { subjectId: 'user-99' });
  const e2 = evaluateFeatureFlag(created.record, { subjectId: 'user-99' });
  assert.equal(e1.assignedVariant, e2.assignedVariant);
  assert.equal(e1.bucket, e2.bucket);
  assert.equal(e1.reason, 'rollout_bucket');

  // Targeting rule override
  const targeted = await repo.evaluate('tenant-a', created.record.id, {
    subjectId: 'user-vip',
    attributes: { plan: 'enterprise' },
  });
  assert.equal(targeted.assignedVariant, 'treatment');
  assert.equal(targeted.reason, 'targeting_rule');

  // Optimistic locking & tenant isolation
  assert.equal(await repo.getById('tenant-b', created.record.id), null);
  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    status: 'paused',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'paused');

  const pausedEval = await repo.evaluate('tenant-a', created.record.id, { subjectId: 'user-99' });
  assert.equal(pausedEval.reason, 'paused');
  assert.equal(pausedEval.assignedVariant, 'control');

  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, rolloutPercentage: 10 }),
    FeatureFlagConflictError,
  );

  // Soft delete preserves immutable usage ledger
  const usageBefore = await repo.countUsageEvents('tenant-a');
  assert.ok(usageBefore >= 4);
  assert.equal(await repo.softDelete('tenant-a', created.record.id), true);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBefore + 1);
});

test('rejects undeclared variants after partial edits without changing the stored flag or usage', async () => {
  const db = createSqliteD1();
  const repo = new FeatureFlagRepository(db, 'fixture-only-key');
  const config = {
    flagKey: 'report-preview',
    rolloutPercentage: 70,
    variants: [{ key: 'control', weight: 70 }, { key: 'preview', weight: 30 }],
    defaultVariant: 'control',
    targetingRules: [{ attribute: 'plan', equals: 'team', variant: 'preview' }],
  };
  assert.equal(validateCreateFeatureFlagInput({ ...config, defaultVariant: 'retired' }).ok, false);
  await assert.rejects(() => repo.create('tenant', {
    ...config, targetingRules: [{ attribute: 'plan', equals: 'team', variant: 'retired' }],
  }), /declared variant/);
  const { record } = await repo.create('tenant', config);
  await assert.rejects(() => repo.update('tenant', record.id, {
    expectedVersion: 1, variants: [{ key: 'control', weight: 100 }],
  }), /declared variant/);
  assert.deepEqual(await repo.getById('tenant', record.id), record);
  await assert.rejects(() => repo.evaluate('tenant', record.id,
    { subjectId: 'fixture', attributes: { plan: 'a'.repeat(513) } }), /512/);
  assert.equal(await repo.countUsageEvents('tenant'), 1);
  const updated = await repo.update('tenant', record.id, {
    expectedVersion: 1, variants: [{ key: 'control', weight: 100 }], targetingRules: [],
  });
  const result = await repo.evaluate('tenant', updated.id, { subjectId: 'fixture', attributes: { plan: 'team' } });
  assert.equal(result.assignedVariant, 'control');
});
