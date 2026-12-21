import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  CiQualitySuiteRepository,
  CiSuiteConflictError,
  CiSuiteNotFoundError,
  evaluateCiQualityGate,
} from './automated_contract_load_regression_ci_suite_adapter.ts';
import {
  validateCreateCiSnapshotInput,
  validateUpdateCiSnapshotInput,
} from './automated_contract_load_regression_ci_suite_schema.ts';

function createF15MockD1() {
  const snapshots = new Map();
  const ledger = [];
  return {
    snapshots,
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
            for (const r of snapshots.values()) {
              if (r.tenant_id === params[0] && r.idempotency_key === params[1] && !r.deleted_at) return { ...r };
            }
            return null;
          }
          const r = snapshots.get(params[0]);
          return r && r.tenant_id === params[1] && !r.deleted_at ? { ...r } : null;
        },
        async all() {
          return {
            results: [...snapshots.values()].filter((r) => r.tenant_id === params[0] && !r.deleted_at),
            success: true,
            meta: { changes: 0 },
          };
        },
        async run() {
          const s = sql.toLowerCase();
          if (s.includes('insert into f15_ci_quality_snapshots')) {
            snapshots.set(params[0], {
              id: params[0],
              tenant_id: params[1],
              idempotency_key: params[2],
              suite_name: params[3],
              git_sha: params[4],
              contract_drift_count: params[5],
              idor_fuzz_failures: params[6],
              p95_latency_ms: params[7],
              latency_budget_ms: params[8],
              findings_json: params[9],
              gate_verdict: params[10],
              status: 'completed',
              audit_checksum: params[11],
              snapshot_hmac: params[12],
              version: 1,
              created_at: params[13],
              updated_at: params[13],
              deleted_at: null,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('insert into f15_ci_usage_ledger')) {
            ledger.push({ id: params[0], tenant_id: params[1], snapshot_id: params[2], action: params[3] });
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('set status = ?1')) {
            const r = snapshots.get(params[5]);
            if (!r || r.tenant_id !== params[6] || r.version !== params[7] || r.deleted_at) {
              return { success: true, meta: { changes: 0 } };
            }
            r.status = params[0];
            r.audit_checksum = params[1];
            r.snapshot_hmac = params[2];
            r.version = params[3];
            r.updated_at = params[4];
            return { success: true, meta: { changes: 1 } };
          }
          if (s.includes('set deleted_at = ?1')) {
            const r = snapshots.get(params[1]);
            if (!r || r.tenant_id !== params[2] || r.deleted_at) return { success: true, meta: { changes: 0 } };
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

describe('R25-F15: Automated Contract, Load & Regression CI Suite', () => {
  it('detects breaking contract drift, IDOR cross-tenant leaks, and P95 latency regressions', () => {
    const failed = evaluateCiQualityGate({
      suiteName: 'prod-nightly',
      gitSha: '180d3e5',
      baselineSchema: [
        { name: 'id', type: 'string', required: true },
        { name: 'count', type: 'number', required: false },
      ],
      candidateSchema: [
        { name: 'id', type: 'number', required: true },
        { name: 'strictNewField', type: 'string', required: true },
      ],
      idorFuzzCases: [
        { caseId: 'idor-1', callerTenantId: 'tenant-a', targetTenantId: 'tenant-b', observedStatus: 200 },
        { caseId: 'idor-2', callerTenantId: 'tenant-a', targetTenantId: 'tenant-b', observedStatus: 403 },
      ],
      latencySamplesMs: [20, 45, 90, 150, 210],
      latencyBudgetMs: 120,
    });
    assert.equal(failed.gateVerdict, 'failed');
    assert.equal(failed.contractDriftCount, 3);
    assert.equal(failed.idorFuzzFailures, 1);
    assert.equal(failed.p95LatencyMs, 210);
  });

  it('persists snapshots to D1, replays idempotency, enforces 409 lock, tenant isolation & immutable ledger', async () => {
    const db = createF15MockD1();
    const repo = new CiQualitySuiteRepository(db, 'independent-fixture-signing-secret-32-min');
    const valid = validateCreateCiSnapshotInput({
      suiteName: 'batch-3-gate',
      gitSha: 'abcdef123456',
      baselineSchema: [{ name: 'id', type: 'string', required: true }],
      candidateSchema: [{ name: 'id', type: 'string', required: true }],
      idorFuzzCases: [{ caseId: 'c1', callerTenantId: 't1', targetTenantId: 't2', observedStatus: 403 }],
      latencySamplesMs: [10, 15, 22, 30],
      latencyBudgetMs: 100,
    });
    assert.equal(valid.ok, true);

    const first = await repo.createSnapshot('tenant-a', 'actor-ci', valid.value, 'idem-f15-1');
    assert.equal(first.replayed, false);
    assert.equal(first.record.gateVerdict, 'passed');
    assert.equal(first.record.auditChecksum.length, 64);

    const replay = await repo.createSnapshot('tenant-a', 'actor-ci', valid.value, 'idem-f15-1');
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    assert.equal(await repo.getSnapshot('tenant-b', first.record.id), null);

    const upd = validateUpdateCiSnapshotInput({ expectedVersion: 1, status: 'archived' });
    assert.equal(upd.ok, true);
    const updated = await repo.updateSnapshot('tenant-a', 'actor-ci', first.record.id, upd.value);
    assert.equal(updated.version, 2);

    await assert.rejects(
      () => repo.updateSnapshot('tenant-a', 'actor-ci', first.record.id, { expectedVersion: 1, status: 'superseded' }),
      CiSuiteConflictError,
    );

    await repo.deleteSnapshot('tenant-a', 'actor-ci', first.record.id);
    await assert.rejects(
      () => repo.deleteSnapshot('tenant-a', 'actor-ci', first.record.id),
      CiSuiteNotFoundError,
    );
    assert.equal(db.ledger.length, 3);
  });
});

const fixtureEvidence = {
  suiteName: 'synthetic-fixture', gitSha: 'abcdef1',
  baselineSchema: [{name: 'id', type: 'string', required: true}],
  candidateSchema: [{name: 'id', type: 'string', required: true}],
  idorFuzzCases: [{caseId: 'case-a', callerTenantId: 'team-a', targetTenantId: 'team-b', observedStatus: 403}],
  latencySamplesMs: [5, 25, 30],
  latencyBudgetMs: 100,
};

it('requires explicit and unambiguous evidence, including a cross-tenant check', async () => {
  assert.equal(validateCreateCiSnapshotInput(fixtureEvidence).ok, true);
  for (const overrides of [
    { latencySamplesMs: undefined },
    { latencyBudgetMs: undefined },
    { candidateSchema: undefined },
    { idorFuzzCases: [] },
    { idorFuzzCases: [{ ...fixtureEvidence.idorFuzzCases[0], targetTenantId: 'team-a' }] },
    { idorFuzzCases: [{ ...fixtureEvidence.idorFuzzCases[0], observedStatus: 403.2 }] },
    { candidateSchema: [...fixtureEvidence.candidateSchema, ...fixtureEvidence.candidateSchema] },
  ]) {
    const incomplete = { ...fixtureEvidence, ...overrides };
    assert.equal(validateCreateCiSnapshotInput(incomplete).ok, false);
    assert.throws(() => evaluateCiQualityGate(incomplete), /evidence/i);
  }
  const repo = new CiQualitySuiteRepository(createF15MockD1(), 'independent-test-signing-secret-minimum');
  await repo.createSnapshot('tenant-a', 'ci', fixtureEvidence, 'same-key');
  await assert.rejects(() => repo.createSnapshot('tenant-a', 'ci', { ...fixtureEvidence, latencySamplesMs: [] }, 'same-key'), /evidence/i);
});

it('fails the gate on inconclusive isolation evidence and compares an unrounded P95', () => {
  const serverError = evaluateCiQualityGate({
    ...fixtureEvidence,
    idorFuzzCases: [{ ...fixtureEvidence.idorFuzzCases[0], observedStatus: 503 }],
  });
  assert.equal(serverError.gateVerdict, 'failed');
  assert.equal(serverError.idorFuzzFailures, 1);
  const over = evaluateCiQualityGate({ ...fixtureEvidence, latencySamplesMs: [100.004] });
  assert.equal(over.gateVerdict, 'failed');
  assert.equal(over.p95LatencyMs, 100.004);
});

it('rejects absent, malformed, or short signing configuration', () => {
  for (const secret of [undefined, '', ' ', 'short-key', ' independent-test-signing-secret-minimum']) {
    assert.throws(() => new CiQualitySuiteRepository(createF15MockD1(), secret), /signing secret/i);
  }
});


it('stores a snapshot with the real SQLite migration and does not replay a stale passing verdict', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const { readFileSync } = await import('node:fs');
  const sql = new DatabaseSync(':memory:');
  sql.exec(readFileSync(new URL('../../../../db/migrations/r25-f15_automated_contract_load_regression_ci_suite.sql', import.meta.url), 'utf8'));
  const db = { prepare(query) {
    const stmt = sql.prepare(query);
    return { bind: (...params) => {
      const bind = Object.fromEntries(params.map((value, index) => [String(index + 1), value]));
      return { first: async () => stmt.get(bind) ?? null, run: async () => ({ success: true, meta: stmt.run(bind) }) };
    } };
  } };
  const repo = new CiQualitySuiteRepository(db, 'independent-test-signing-secret-minimum');
  const first = await repo.createSnapshot('tenant-a', 'ci', fixtureEvidence, 'fixture');
  assert.equal(first.record.gateVerdict, 'passed');
  await assert.rejects(
    () => repo.createSnapshot('tenant-a', 'ci', { ...fixtureEvidence, latencySamplesMs: [101] }, 'fixture'),
    CiSuiteConflictError,
  );
  assert.equal(sql.prepare('SELECT COUNT(*) AS count FROM f15_ci_quality_snapshots').get().count, 1);
});
