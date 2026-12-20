import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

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

function createF10MockD1() {
  const traces = new Map();
  const ledger = [];

  return {
    traces,
    ledger,
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          const s = sql.toLowerCase();
          if (s.includes('idempotency_key = ?2')) {
            for (const r of traces.values()) {
              if (r.tenant_id === params[0] && r.idempotency_key === params[1] && !r.deleted_at) {
                return { ...r };
              }
            }
            return null;
          }
          if (s.includes('where id = ?1 and tenant_id = ?2')) {
            const r = traces.get(params[0]);
            return r && r.tenant_id === params[1] && !r.deleted_at ? { ...r } : null;
          }
          return null;
        },
        async all() {
          const rows = [...traces.values()]
            .filter((r) => r.tenant_id === params[0] && !r.deleted_at)
            .slice(0, params[1] ?? 50);
          return { results: rows, success: true, meta: { changes: 0 } };
        },
        async run() {
          const s = sql.toLowerCase();
          if (s.includes('insert into f10_ai_routing_traces')) {
            traces.set(params[0], {
              id: params[0],
              tenant_id: params[1],
              idempotency_key: params[2],
              task_type: params[3],
              selected_model: params[4],
              fallback_used: params[5],
              estimated_cost_usd: params[6],
              estimated_latency_ms: params[7],
              quality_score: params[8],
              dlp_findings_json: params[9],
              redacted_prompt: params[10],
              redaction_sha256: params[11],
              status: params[12],
              audit_checksum: params[13],
              trace_hmac: params[14],
              version: 1,
              created_at: params[15],
              updated_at: params[15],
              deleted_at: null,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('insert into f10_ai_dlp_usage_ledger')) {
            ledger.push({ id: params[0], tenant_id: params[1], trace_id: params[2], action: params[3] });
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('set status = ?1')) {
            const r = traces.get(params[5]);
            if (!r || r.tenant_id !== params[6] || r.version !== params[7] || r.deleted_at) {
              return { success: true, meta: { changes: 0 } };
            }
            r.status = params[0];
            r.audit_checksum = params[1];
            r.trace_hmac = params[2];
            r.version = params[3];
            r.updated_at = params[4];
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('set deleted_at = ?1')) {
            const r = traces.get(params[1]);
            if (!r || r.tenant_id !== params[2] || r.deleted_at) {
              return { success: true, meta: { changes: 0 } };
            }
            r.deleted_at = params[0];
            r.updated_at = params[0];
            return { success: true, meta: { changes: 1 } };
          }
          return { success: true, meta: { changes: 0 } };
        },
      };
      return stmt;
    },
  };
}

describe('R25-F10: R38 Unified AI Router & DLP Guardrails', () => {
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

  it('persists traces to D1, replays idempotency, enforces 409 lock, tenant isolation & immutable ledger', async () => {
    const db = createF10MockD1();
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
    assert.equal(db.ledger.length, 3);
  });
});
