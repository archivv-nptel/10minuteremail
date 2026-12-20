import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  TelemetryConflictError,
  TelemetryNotFoundError,
  TelemetrySloRepository,
  evaluateAdaptiveSampling,
  validateIngestTelemetryInput,
  validateUpdateTelemetryInput,
} from './r07_telemetry_error_usage_metering_hook_adapter.ts';

function createMockD1() {
  const windows = [];
  const ledger = [];

  function cloneRow(row) {
    return row ? { ...row } : null;
  }

  const db = {
    windows,
    ledger,
    prepare(sql) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      let bound = [];

      const statement = {
        bind(...args) {
          bound = args;
          return statement;
        },
        async first() {
          if (
            normalized.includes('FROM f11_telemetry_slo_windows') &&
            normalized.includes('idempotency_key = ?')
          ) {
            const [tenantId, idempotencyKey] = bound;
            const match = windows.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.idempotency_key === idempotencyKey,
            );
            return cloneRow(match);
          }

          if (
            normalized.includes('FROM f11_telemetry_slo_windows') &&
            normalized.includes('id = ?') &&
            normalized.includes('deleted_at IS NULL')
          ) {
            const [tenantId, id] = bound;
            const match = windows.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.id === id &&
                r.deleted_at === null,
            );
            return cloneRow(match);
          }

          throw new Error(`Unsupported first() query: ${normalized}`);
        },
        async all() {
          if (
            normalized.includes('FROM f11_telemetry_slo_windows') &&
            normalized.includes('deleted_at IS NULL') &&
            normalized.includes('ORDER BY created_at DESC LIMIT ?')
          ) {
            const [tenantId, limit] = bound;
            const filtered = windows
              .filter((r) => r.tenant_id === tenantId && r.deleted_at === null)
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .slice(0, limit)
              .map(cloneRow);
            return { results: filtered, success: true, meta: {} };
          }

          throw new Error(`Unsupported all() query: ${normalized}`);
        },
        async run() {
          if (normalized.startsWith('INSERT INTO f11_telemetry_slo_windows')) {
            const [
              id,
              tenant_id,
              idempotency_key,
              service_name,
              trace_id,
              span_name,
              latency_ms,
              error_count,
              cost_usd,
              sampled,
              sampling_reason,
              slo_burn_rate,
              status,
              audit_checksum,
              trace_hmac,
              version,
              created_at,
              updated_at,
              deleted_at,
            ] = bound;

            windows.push({
              id,
              tenant_id,
              idempotency_key,
              service_name,
              trace_id,
              span_name,
              latency_ms,
              error_count,
              cost_usd,
              sampled,
              sampling_reason,
              slo_burn_rate,
              status,
              audit_checksum,
              trace_hmac,
              version,
              created_at,
              updated_at,
              deleted_at,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (normalized.startsWith('INSERT INTO f11_telemetry_usage_ledger')) {
            const [id, tenant_id, window_id, action, latency_ms, created_at] =
              bound;
            ledger.push({
              id,
              tenant_id,
              window_id,
              action,
              latency_ms,
              created_at,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (
            normalized.startsWith('UPDATE f11_telemetry_slo_windows') &&
            normalized.includes('SET status = ?')
          ) {
            const [
              status,
              audit_checksum,
              trace_hmac,
              nextVersion,
              updated_at,
              tenantId,
              id,
              expectedVersion,
            ] = bound;

            const match = windows.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.id === id &&
                r.version === expectedVersion &&
                r.deleted_at === null,
            );
            if (!match) {
              return { success: true, meta: { changes: 0 } };
            }
            match.status = status;
            match.audit_checksum = audit_checksum;
            match.trace_hmac = trace_hmac;
            match.version = nextVersion;
            match.updated_at = updated_at;
            return { success: true, meta: { changes: 1 } };
          }

          if (
            normalized.startsWith('UPDATE f11_telemetry_slo_windows') &&
            normalized.includes('SET deleted_at = ?')
          ) {
            const [
              deleted_at,
              updated_at,
              nextVersion,
              audit_checksum,
              trace_hmac,
              tenantId,
              id,
            ] = bound;

            const match = windows.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.id === id &&
                r.deleted_at === null,
            );
            if (!match) {
              return { success: true, meta: { changes: 0 } };
            }
            match.deleted_at = deleted_at;
            match.updated_at = updated_at;
            match.version = nextVersion;
            match.audit_checksum = audit_checksum;
            match.trace_hmac = trace_hmac;
            return { success: true, meta: { changes: 1 } };
          }

          throw new Error(`Unsupported run() query: ${normalized}`);
        },
      };

      return statement;
    },
  };

  return db;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

describe('R25-F11 Telemetry Schema Validators', () => {
  it('applies defaults on valid ingest input', () => {
    const res = validateIngestTelemetryInput({
      serviceName: 'mail-worker',
      traceId: 'trace-001',
      spanName: 'POST /api/send',
      latencyMs: 120,
    });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.errorCount, 0);
      assert.equal(res.value.costUsd, 0);
      assert.equal(res.value.headSampleRate, 0.1);
      assert.equal(res.value.latencyThresholdMs, 500);
      assert.equal(res.value.costAnomalyThresholdUsd, 1.0);
    }
  });

  it('returns structured error objects for invalid ingest and update payloads', () => {
    const badLatency = validateIngestTelemetryInput({
      serviceName: 'mail-worker',
      traceId: 'trace-002',
      spanName: 'GET /health',
      latencyMs: -5,
    });
    assert.equal(badLatency.ok, false);
    if (!badLatency.ok) {
      assert.equal(typeof badLatency.code, 'string');
      assert.equal(typeof badLatency.message, 'string');
    }

    const badRate = validateIngestTelemetryInput({
      serviceName: 'mail-worker',
      traceId: 'trace-003',
      spanName: 'GET /health',
      latencyMs: 10,
      headSampleRate: 1.5,
    });
    assert.equal(badRate.ok, false);

    const badUpdate = validateUpdateTelemetryInput({
      expectedVersion: 0,
      status: 'unknown',
    });
    assert.equal(badUpdate.ok, false);
    if (!badUpdate.ok) {
      assert.equal(typeof badUpdate.code, 'string');
      assert.equal(typeof badUpdate.message, 'string');
    }
  });
});

describe('R25-F11 Adaptive Head+Tail Sampling Engine', () => {
  it('retains 100% of error spans with tail_error reason and burn rate cap', async () => {
    const decision = await evaluateAdaptiveSampling({
      serviceName: 'worker',
      traceId: 'err-trace-1',
      spanName: 'deliver',
      latencyMs: 40,
      errorCount: 3,
      costUsd: 0.01,
      headSampleRate: 0,
      latencyThresholdMs: 500,
      costAnomalyThresholdUsd: 1.0,
    });
    assert.equal(decision.sampled, true);
    assert.equal(decision.reason, 'tail_error');
    assert.equal(decision.sloBurnRate, 4.5);

    const highError = await evaluateAdaptiveSampling({
      serviceName: 'worker',
      traceId: 'err-trace-2',
      spanName: 'deliver',
      latencyMs: 40,
      errorCount: 20,
      costUsd: 0.01,
      headSampleRate: 0,
      latencyThresholdMs: 500,
      costAnomalyThresholdUsd: 1.0,
    });
    assert.equal(highError.sloBurnRate, 10);
  });

  it('retains 100% of high-latency spans with tail_high_latency reason', async () => {
    const decision = await evaluateAdaptiveSampling({
      serviceName: 'worker',
      traceId: 'slow-trace-1',
      spanName: 'parse-mime',
      latencyMs: 750,
      errorCount: 0,
      costUsd: 0.02,
      headSampleRate: 0,
      latencyThresholdMs: 500,
      costAnomalyThresholdUsd: 1.0,
    });
    assert.equal(decision.sampled, true);
    assert.equal(decision.reason, 'tail_high_latency');
    assert.equal(decision.sloBurnRate, 1.5);
  });

  it('retains 100% of cost-anomaly spans with tail_cost_anomaly reason', async () => {
    const decision = await evaluateAdaptiveSampling({
      serviceName: 'worker',
      traceId: 'cost-trace-1',
      spanName: 'llm-classify',
      latencyMs: 120,
      errorCount: 0,
      costUsd: 1.25,
      headSampleRate: 0,
      latencyThresholdMs: 500,
      costAnomalyThresholdUsd: 1.0,
    });
    assert.equal(decision.sampled, true);
    assert.equal(decision.reason, 'tail_cost_anomaly');
    assert.equal(decision.sloBurnRate, 120 / 500);
  });

  it('performs deterministic SHA-256 head sampling for normal spans', async () => {
    const base = {
      serviceName: 'worker',
      traceId: 'deterministic-trace-xyz',
      spanName: 'list-inbox',
      latencyMs: 50,
      errorCount: 0,
      costUsd: 0.001,
      headSampleRate: 0.5,
      latencyThresholdMs: 500,
      costAnomalyThresholdUsd: 1.0,
    };
    const first = await evaluateAdaptiveSampling(base);
    const second = await evaluateAdaptiveSampling(base);
    assert.equal(first.sampled, second.sampled);
    assert.equal(first.reason, second.reason);
    assert.equal(first.traceHashHex, second.traceHashHex);

    const alwaysDrop = await evaluateAdaptiveSampling({
      ...base,
      headSampleRate: 0,
    });
    assert.equal(alwaysDrop.sampled, false);
    assert.equal(alwaysDrop.reason, 'dropped_head');

    const alwaysKeep = await evaluateAdaptiveSampling({
      ...base,
      headSampleRate: 1,
    });
    assert.equal(alwaysKeep.sampled, true);
    assert.equal(alwaysKeep.reason, 'head_sampled');
  });
});

describe('R25-F11 TelemetrySloRepository', () => {
  it('computes verifiable SHA-256 checksum and HMAC-SHA256 trace signature', async () => {
    const db = createMockD1();
    const secret = 'test-signing-secret-r25-f11';
    const repo = new TelemetrySloRepository(db, secret);

    const validated = validateIngestTelemetryInput({
      serviceName: 'otel-gateway',
      traceId: 'trace-hmac-1',
      spanName: 'ingest',
      latencyMs: 650,
      errorCount: 0,
      costUsd: 0.05,
    });
    assert.equal(validated.ok, true);
    if (!validated.ok) return;

    const { record, replayed } = await repo.ingestWindow(
      'tenant-a',
      'actor-1',
      validated.value,
      'idem-hmac-1',
    );
    assert.equal(replayed, false);
    assert.match(record.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(record.traceHmac, /^[0-9a-f]{64}$/);

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      encoder.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const expectedSig = await crypto.subtle.sign(
      'HMAC',
      key,
      encoder.encode(
        `tenant-a:trace-hmac-1:ingest:${record.auditChecksum}`,
      ),
    );
    assert.equal(record.traceHmac, bytesToHex(new Uint8Array(expectedSig)));
  });

  it('replays idempotent ingests without duplicating windows or ledger rows', async () => {
    const db = createMockD1();
    const repo = new TelemetrySloRepository(db, 'secret-1');
    const input = validateIngestTelemetryInput({
      serviceName: 'mail-api',
      traceId: 'trace-idem-1',
      spanName: 'send',
      latencyMs: 80,
    });
    assert.equal(input.ok, true);
    if (!input.ok) return;

    const first = await repo.ingestWindow(
      'tenant-a',
      'actor-1',
      input.value,
      'idem-key-42',
    );
    const second = await repo.ingestWindow(
      'tenant-a',
      'actor-1',
      input.value,
      'idem-key-42',
    );

    assert.equal(first.replayed, false);
    assert.equal(second.replayed, true);
    assert.equal(second.record.id, first.record.id);
    assert.equal(db.windows.length, 1);
    assert.equal(db.ledger.length, 1);
  });

  it('enforces optimistic locking (409) and not-found (404) on updates', async () => {
    const db = createMockD1();
    const repo = new TelemetrySloRepository(db, 'secret-2');
    const input = validateIngestTelemetryInput({
      serviceName: 'mail-api',
      traceId: 'trace-lock-1',
      spanName: 'send',
      latencyMs: 600,
    });
    assert.equal(input.ok, true);
    if (!input.ok) return;

    const { record } = await repo.ingestWindow(
      'tenant-a',
      'actor-1',
      input.value,
    );

    const updated = await repo.updateWindow('tenant-a', 'actor-2', record.id, {
      expectedVersion: 1,
      status: 'acknowledged',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'acknowledged');

    await assert.rejects(
      () =>
        repo.updateWindow('tenant-a', 'actor-2', record.id, {
          expectedVersion: 1,
          status: 'resolved',
        }),
      (err) => err instanceof TelemetryConflictError && err.statusCode === 409,
    );

    await assert.rejects(
      () =>
        repo.updateWindow('tenant-a', 'actor-2', 'missing-id', {
          expectedVersion: 1,
          status: 'resolved',
        }),
      (err) => err instanceof TelemetryNotFoundError && err.statusCode === 404,
    );
  });

  it('soft-deletes windows while preserving the immutable usage ledger', async () => {
    const db = createMockD1();
    const repo = new TelemetrySloRepository(db, 'secret-3');
    const input = validateIngestTelemetryInput({
      serviceName: 'mail-api',
      traceId: 'trace-del-1',
      spanName: 'archive',
      latencyMs: 95,
    });
    assert.equal(input.ok, true);
    if (!input.ok) return;

    const { record } = await repo.ingestWindow(
      'tenant-a',
      'actor-1',
      input.value,
    );
    await repo.updateWindow('tenant-a', 'actor-1', record.id, {
      expectedVersion: 1,
      status: 'resolved',
    });
    const deleted = await repo.deleteWindow('tenant-a', 'actor-1', record.id);

    assert.notEqual(deleted.deletedAt, null);
    assert.equal(await repo.getWindow('tenant-a', record.id), null);
    assert.deepEqual(await repo.listWindows('tenant-a'), []);

    assert.equal(db.ledger.length, 3);
    assert.deepEqual(
      db.ledger.map((entry) => entry.action),
      ['ingest', 'update', 'delete'],
    );
  });

  it('enforces strict tenant isolation across reads, updates, and deletes', async () => {
    const db = createMockD1();
    const repo = new TelemetrySloRepository(db, 'secret-4');
    const input = validateIngestTelemetryInput({
      serviceName: 'mail-api',
      traceId: 'trace-iso-1',
      spanName: 'receive',
      latencyMs: 110,
    });
    assert.equal(input.ok, true);
    if (!input.ok) return;

    const { record } = await repo.ingestWindow(
      'tenant-alpha',
      'actor-a',
      input.value,
      'shared-key',
    );

    assert.equal(await repo.getWindow('tenant-beta', record.id), null);
    assert.deepEqual(await repo.listWindows('tenant-beta'), []);

    await assert.rejects(
      () =>
        repo.updateWindow('tenant-beta', 'actor-b', record.id, {
          expectedVersion: 1,
          status: 'acknowledged',
        }),
      (err) => err instanceof TelemetryNotFoundError && err.statusCode === 404,
    );

    await assert.rejects(
      () => repo.deleteWindow('tenant-beta', 'actor-b', record.id),
      (err) => err instanceof TelemetryNotFoundError && err.statusCode === 404,
    );

    const betaIngest = await repo.ingestWindow(
      'tenant-beta',
      'actor-b',
      input.value,
      'shared-key',
    );
    assert.equal(betaIngest.replayed, false);
    assert.notEqual(betaIngest.record.id, record.id);
  });
});
