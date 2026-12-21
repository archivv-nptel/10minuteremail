import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';

import {
  AiRouterConflictError,
  AiRouterDlpRepository,
  AiRouterNotFoundError,
  redactPromptWithDlp,
  selectParetoModel,
} from './r38_unified_ai_router_dlp_guardrails_adapter.ts';
import {
  validateCreateAiRouteInput,
  validateUpdateAiTraceInput,
} from './r38_unified_ai_router_dlp_guardrails_schema.ts';

// Run the repository SQL against SQLite, with D1-style ordered transactional batches.
function createTestD1(context) {
  const db = new DatabaseSync(':memory:');
  context.after(() => db.close());
  db.exec(readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8'));
  return {
    exec: (sql) => db.exec(sql),
    count: (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n,
    prepare(sql) {
      const stmt = db.prepare(sql);
      let args = {};
      return {
        bind(...values) {
          args = Object.fromEntries(values.map((value, index) => [`?${index + 1}`, value]));
          return this;
        },
        async first() { return stmt.get(args) ?? null; },
        async all() { return { success: true, results: stmt.all(args) }; },
        run() { return { success: true, meta: { changes: Number(stmt.run(args).changes) } }; },
      };
    },
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((stmt) => stmt.run());
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

describe('R25-F10: R38 Unified AI Router & DLP Guardrails', () => {
  it('requires an independent key and keeps even unrecognized text out of durable traces', async (t) => {
    const db = createTestD1(t);
    assert.throws(() => new AiRouterDlpRepository(db, '  '), /required/);
    const repo = new AiRouterDlpRepository(db, 'test-f10-signing-secret');
    const valid = validateCreateAiRouteInput({ taskType: 'summarize', prompt: 'private synthetic test marker' });
    assert.equal(valid.ok, true);
    const repeated = await Promise.all(Array.from({ length: 6 }, () => repo.routeAndPersist('a', 'editor', valid.value, 'key')));
    assert.ok(repeated.every((r) => r.record.id === repeated[0].record.id && r.record.redactedPrompt === ''));
    assert.equal(db.count('f10_ai_dlp_usage_ledger'), 1);
    assert.equal((await db.prepare("SELECT redacted_prompt FROM f10_ai_routing_traces WHERE id = ?1").bind(repeated[0].record.id).first()).redacted_prompt, '');
    db.exec(`CREATE TRIGGER fail_trace_usage BEFORE INSERT ON f10_ai_dlp_usage_ledger
      BEGIN SELECT RAISE(ABORT, 'fixture usage failure'); END;`);
    await assert.rejects(repo.routeAndPersist('a', 'editor', valid.value, 'different'), /fixture usage failure/);
    assert.equal(db.count('f10_ai_routing_traces'), 1);
  });

  it('does not substitute a model outside budgets even when simulating an outage', () => {
    const limits = { routingPolicy: 'lowest_cost', maxCostUsd: 0.000001, maxLatencyMs: 50, promptLength: 400 };
    assert.equal(selectParetoModel({ ...limits, simulatePrimaryOutage: false }), null);
    assert.equal(selectParetoModel({ ...limits, simulatePrimaryOutage: true }), null);
  });

  it('redacts SSN, API keys, emails, and phones with deterministic SHA-256 hash', async () => {
    const res = await redactPromptWithDlp(
      'Contact alice@example.com or 415-555-0199 with SSN 123-45-6789 and key sk-AbCdEf1234567890XYZ',
    );
    assert.equal(res.hasHighRisk, true);
    assert.equal(res.totalRedactions, 4);
    assert.ok(res.redactedPrompt.includes('[REDACTED_SSN]'));
    assert.ok(res.redactedPrompt.includes('[REDACTED_API_SECRET]'));
    assert.ok(res.redactedPrompt.includes('[REDACTED_EMAIL]'));
    assert.ok(res.redactedPrompt.includes('[REDACTED_PHONE]'));
    assert.equal(res.redactionSha256.length, 64);
  });

  it('routes on Pareto frontier and falls back cleanly on primary outage', () => {
    const fast = selectParetoModel({
      routingPolicy: 'lowest_latency',
      maxCostUsd: 0.05,
      maxLatencyMs: 1000,
      promptLength: 400,
      simulatePrimaryOutage: false,
    });
    assert.equal(fast.selectedModel, 'r38-edge-nano-v1');

    const quality = selectParetoModel({
      routingPolicy: 'highest_quality',
      maxCostUsd: 0.05,
      maxLatencyMs: 1000,
      promptLength: 400,
      simulatePrimaryOutage: false,
    });
    assert.equal(quality.selectedModel, 'r38-pro-reasoner-v2');
    assert.equal(quality.fallbackUsed, false);

    const outage = selectParetoModel({
      routingPolicy: 'highest_quality',
      maxCostUsd: 0.05,
      maxLatencyMs: 1000,
      promptLength: 400,
      simulatePrimaryOutage: true,
    });
    assert.equal(outage.fallbackUsed, true);
    assert.equal(outage.selectedModel, 'r38-edge-nano-v1');
  });

  it('persists traces to D1, replays idempotency, enforces 409 lock, tenant isolation & immutable ledger', async (t) => {
    const db = createTestD1(t);
    const repo = new AiRouterDlpRepository(db, 'test-f10-signing-secret');

    const valid = validateCreateAiRouteInput({
      taskType: 'summarize',
      prompt: 'Summarize invoice for bob@corp.io with SSN 123-45-6789',
      routingPolicy: 'pareto_balanced',
      blockOnHighRiskDlp: true,
    });
    assert.equal(valid.ok, true);

    const first = await repo.routeAndPersist('tenant-a', 'actor-1', valid.value, 'idem-f10-1');
    assert.equal(first.replayed, false);
    assert.equal(first.record.status, 'blocked_dlp');
    assert.equal(first.record.selectedModel, '');
    assert.equal(first.record.redactedPrompt, '');
    assert.equal(first.record.auditChecksum.length, 64);
    assert.equal(first.record.traceHmac.length, 64);

    // Idempotency replay
    const replay = await repo.routeAndPersist('tenant-a', 'actor-1', valid.value, 'idem-f10-1');
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    // Cross-tenant isolation
    const cross = await repo.getTrace('tenant-b', first.record.id);
    assert.equal(cross, null);

    // Optimistic update
    const updVal = validateUpdateAiTraceInput({ expectedVersion: 1, status: 'archived' });
    assert.equal(updVal.ok, true);
    const updated = await repo.updateTrace('tenant-a', 'actor-1', first.record.id, updVal.value);
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'archived');

    // Stale version -> 409 conflict
    await assert.rejects(
      () => repo.updateTrace('tenant-a', 'actor-1', first.record.id, { expectedVersion: 1, status: 'completed' }),
      AiRouterConflictError,
    );

    // Soft-delete preserves immutable ledger
    await repo.deleteTrace('tenant-a', 'actor-1', first.record.id);
    assert.equal(await repo.getTrace('tenant-a', first.record.id), null);
    await assert.rejects(
      () => repo.deleteTrace('tenant-a', 'actor-1', first.record.id),
      AiRouterNotFoundError,
    );
    assert.equal(db.count('f10_ai_dlp_usage_ledger'), 3);
  });
});
