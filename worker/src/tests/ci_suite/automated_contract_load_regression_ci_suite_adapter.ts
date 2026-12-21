/**
 * R25-F15: Automated Contract, Load & Regression CI Suite (`Core-Unique`, `internal.core.v1`).
 *
 * Implements:
 *  - Breaking OpenAPI/Pact contract drift detector (removed fields, type changes, new required fields).
 *  - Property-based IDOR fuzz assertion verifier (cross-tenant access must return 403/404, never 2xx).
 *  - Deterministic P95 latency budget verifier.
 *  - Live Cloudflare D1 repository (`f15_ci_quality_snapshots` + immutable `f15_ci_usage_ledger`),
 *    WebCrypto SHA-256 + HMAC-SHA256 integrity, Idempotency-Key replay, optimistic locking (409).
 */

import { validateCreateCiSnapshotInput } from "./automated_contract_load_regression_ci_suite_schema.ts";
import type {
  CiGateVerdict,
  CiSnapshotStatus,
  ContractFieldSpec,
  CreateCiSnapshotInput,
  IdorFuzzCase,
  UpdateCiSnapshotInput,
} from './automated_contract_load_regression_ci_suite_schema.ts';

export class CiSuiteConflictError extends Error {
  readonly code = 'VERSION_CONFLICT';
  constructor(message: string) {
    super(message);
    this.name = 'CiSuiteConflictError';
  }
}

export class CiSuiteNotFoundError extends Error {
  readonly code = 'NOT_FOUND';
  constructor(message: string) {
    super(message);
    this.name = 'CiSuiteNotFoundError';
  }
}

export interface CiQualityFinding {
  category: 'contract_drift' | 'idor_violation' | 'latency_budget';
  severity: 'critical' | 'high';
  detail: string;
}

export interface CiEvaluationSummary {
  contractDriftCount: number;
  idorFuzzFailures: number;
  p95LatencyMs: number;
  gateVerdict: CiGateVerdict;
  findings: CiQualityFinding[];
}

export interface CiQualitySnapshotRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  suiteName: string;
  gitSha: string;
  contractDriftCount: number;
  idorFuzzFailures: number;
  p95LatencyMs: number;
  latencyBudgetMs: number;
  findings: CiQualityFinding[];
  gateVerdict: CiGateVerdict;
  status: CiSnapshotStatus;
  auditChecksum: string;
  snapshotHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
}

interface SnapshotRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  suite_name: string;
  git_sha: string;
  contract_drift_count: number;
  idor_fuzz_failures: number;
  p95_latency_ms: number;
  latency_budget_ms: number;
  findings_json: string;
  gate_verdict: string;
  status: string;
  audit_checksum: string;
  snapshot_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value));
  return toHex(new Uint8Array(digest));
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
  return toHex(new Uint8Array(sig));
}

export function detectContractDrift(
  baseline: readonly ContractFieldSpec[],
  candidate: readonly ContractFieldSpec[],
): CiQualityFinding[] {
  const findings: CiQualityFinding[] = [];
  const candMap = new Map(candidate.map((f) => [f.name, f]));
  const baseMap = new Map(baseline.map((f) => [f.name, f]));

  for (const baseField of baseline) {
    const next = candMap.get(baseField.name);
    if (!next) {
      findings.push({
        category: 'contract_drift',
        severity: 'critical',
        detail: `Breaking removal of field '${baseField.name}'`,
      });
      continue;
    }
    if (next.type !== baseField.type) {
      findings.push({
        category: 'contract_drift',
        severity: 'critical',
        detail: `Breaking type change on '${baseField.name}': ${baseField.type} -> ${next.type}`,
      });
    }
    if (!baseField.required && next.required) {
      findings.push({
        category: 'contract_drift',
        severity: 'high',
        detail: `Breaking tightening on '${baseField.name}': optional -> required`,
      });
    }
  }

  for (const candField of candidate) {
    if (!baseMap.has(candField.name) && candField.required) {
      findings.push({
        category: 'contract_drift',
        severity: 'high',
        detail: `Breaking new required field '${candField.name}'`,
      });
    }
  }

  return findings;
}

export function evaluateIdorFuzzCases(cases: readonly IdorFuzzCase[]): CiQualityFinding[] {
  const findings: CiQualityFinding[] = [];
  for (const fc of cases) {
    const crossTenant = fc.callerTenantId !== fc.targetTenantId;
    if (crossTenant && fc.observedStatus !== 403 && fc.observedStatus !== 404) {
      findings.push({
        category: 'idor_violation',
        severity: 'critical',
        detail: `Cross-tenant check ${fc.caseId} did not confirm denial (HTTP ${fc.observedStatus})`,
      });
    }
  }
  return findings;
}

export function computeP95(samples: readonly number[]): number {
  const sorted = [...samples].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
  return sorted[idx];
}

export function evaluateCiQualityGate(evidence: CreateCiSnapshotInput): CiEvaluationSummary {
  const validated = validateCreateCiSnapshotInput(evidence);
  if (!validated.ok) throw new Error(`Invalid CI evidence: ${validated.message}`);
  const input = validated.value;
  const driftFindings = detectContractDrift(input.baselineSchema, input.candidateSchema);
  const idorFindings = evaluateIdorFuzzCases(input.idorFuzzCases);
  const p95LatencyMs = computeP95(input.latencySamplesMs);
  const findings: CiQualityFinding[] = [...driftFindings, ...idorFindings];

  if (p95LatencyMs > input.latencyBudgetMs) {
    findings.push({
      category: 'latency_budget',
      severity: 'high',
      detail: `P95 latency ${p95LatencyMs}ms exceeded budget ${input.latencyBudgetMs}ms`,
    });
  }

  return {
    contractDriftCount: driftFindings.length,
    idorFuzzFailures: idorFindings.length,
    p95LatencyMs,
    gateVerdict: findings.length === 0 ? 'passed' : 'failed',
    findings,
  };
}

function rowToRecord(row: SnapshotRow): CiQualitySnapshotRecord {
  let findings: CiQualityFinding[] = [];
  try {
    findings = JSON.parse(row.findings_json) as CiQualityFinding[];
  } catch {
    findings = [];
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    suiteName: row.suite_name,
    gitSha: row.git_sha,
    contractDriftCount: row.contract_drift_count,
    idorFuzzFailures: row.idor_fuzz_failures,
    p95LatencyMs: row.p95_latency_ms,
    latencyBudgetMs: row.latency_budget_ms,
    findings,
    gateVerdict: row.gate_verdict as CiGateVerdict,
    status: row.status as CiSnapshotStatus,
    auditChecksum: row.audit_checksum,
    snapshotHmac: row.snapshot_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class CiQualitySuiteRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (typeof signingSecret !== 'string' || signingSecret.length < 32 || signingSecret.trim() !== signingSecret) {
      throw new Error('An independent CI signing secret of at least 32 characters is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  async createSnapshot(
    tenantId: string,
    actorId: string,
    input: CreateCiSnapshotInput,
    idempotencyKey?: string,
  ): Promise<{ record: CiQualitySnapshotRecord; replayed: boolean; latencyMs: number }> {
    const startMs = Date.now();
    const cleanKey = idempotencyKey?.trim() || null;
    const evalRes = evaluateCiQualityGate(input);

    if (cleanKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f15_ci_quality_snapshots
           WHERE tenant_id = ?1 AND idempotency_key = ?2 AND deleted_at IS NULL
           LIMIT 1`,
        )
        .bind(tenantId, cleanKey)
        .first<SnapshotRow>();
      if (existing) {
        if (existing.suite_name !== input.suiteName.trim() || existing.git_sha !== input.gitSha.trim() ||
            existing.gate_verdict !== evalRes.gateVerdict || existing.latency_budget_ms !== input.latencyBudgetMs ||
            existing.p95_latency_ms !== evalRes.p95LatencyMs ||
            existing.findings_json !== JSON.stringify(evalRes.findings)) {
          throw new CiSuiteConflictError('Idempotency key is already used by different gate evidence.');
        }
        return {
          record: rowToRecord(existing),
          replayed: true,
          latencyMs: Math.max(1, Date.now() - startMs),
        };
      }
    }

    const id = `f15_${crypto.randomUUID()}`;
    const nowIso = new Date().toISOString();
    const findingsJson = JSON.stringify(evalRes.findings);
    const auditChecksum = await sha256Hex(
      `${id}|${tenantId}|${actorId}|${input.suiteName}|${input.gitSha}|${evalRes.gateVerdict}|${findingsJson}|v1`,
    );
    const snapshotHmac = await hmacSha256Hex(this.signingSecret, `${id}|${tenantId}|${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f15_ci_quality_snapshots (
          id, tenant_id, idempotency_key, suite_name, git_sha, contract_drift_count,
          idor_fuzz_failures, p95_latency_ms, latency_budget_ms, findings_json,
          gate_verdict, status, audit_checksum, snapshot_hmac, version,
          created_at, updated_at, deleted_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'completed', ?12, ?13, 1, ?14, ?14, NULL)`,
      )
      .bind(
        id,
        tenantId,
        cleanKey,
        input.suiteName.trim(),
        input.gitSha.trim(),
        evalRes.contractDriftCount,
        evalRes.idorFuzzFailures,
        evalRes.p95LatencyMs,
        input.latencyBudgetMs,
        findingsJson,
        evalRes.gateVerdict,
        auditChecksum,
        snapshotHmac,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(1, Date.now() - startMs);
    await this.db
      .prepare(
        `INSERT INTO f15_ci_usage_ledger (id, tenant_id, snapshot_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      )
      .bind(`f15_ldg_${crypto.randomUUID()}`, tenantId, id, `gate:${evalRes.gateVerdict}`, latencyMs, nowIso)
      .run();

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: cleanKey,
        suiteName: input.suiteName.trim(),
        gitSha: input.gitSha.trim(),
        contractDriftCount: evalRes.contractDriftCount,
        idorFuzzFailures: evalRes.idorFuzzFailures,
        p95LatencyMs: evalRes.p95LatencyMs,
        latencyBudgetMs: input.latencyBudgetMs,
        findings: evalRes.findings,
        gateVerdict: evalRes.gateVerdict,
        status: 'completed',
        auditChecksum,
        snapshotHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
      latencyMs,
    };
  }

  async listSnapshots(tenantId: string, limit = 50): Promise<CiQualitySnapshotRecord[]> {
    const safeLimit = Math.min(Math.max(1, limit), 100);
    const res = await this.db
      .prepare(
        `SELECT * FROM f15_ci_quality_snapshots
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<SnapshotRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getSnapshot(tenantId: string, id: string): Promise<CiQualitySnapshotRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f15_ci_quality_snapshots
         WHERE id = ?1 AND tenant_id = ?2 AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<SnapshotRow>();
    return row ? rowToRecord(row) : null;
  }

  async updateSnapshot(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateCiSnapshotInput,
  ): Promise<CiQualitySnapshotRecord> {
    const startMs = Date.now();
    const existing = await this.getSnapshot(tenantId, id);
    if (!existing) throw new CiSuiteNotFoundError(`CI snapshot ${id} not found.`);
    if (existing.version !== input.expectedVersion) {
      throw new CiSuiteConflictError(`Expected version ${input.expectedVersion}, got ${existing.version}.`);
    }

    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const nextChecksum = await sha256Hex(
      `${existing.id}|${tenantId}|${actorId}|${existing.suiteName}|${existing.gitSha}|${input.status}|v${nextVersion}`,
    );
    const nextHmac = await hmacSha256Hex(this.signingSecret, `${existing.id}|${tenantId}|${nextChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f15_ci_quality_snapshots
         SET status = ?1, audit_checksum = ?2, snapshot_hmac = ?3, version = ?4, updated_at = ?5
         WHERE id = ?6 AND tenant_id = ?7 AND version = ?8 AND deleted_at IS NULL`,
      )
      .bind(input.status, nextChecksum, nextHmac, nextVersion, nowIso, id, tenantId, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new CiSuiteConflictError('Concurrent update detected on CI snapshot.');
    }

    await this.db
      .prepare(
        `INSERT INTO f15_ci_usage_ledger (id, tenant_id, snapshot_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, 'update', ?4, ?5)`,
      )
      .bind(`f15_ldg_${crypto.randomUUID()}`, tenantId, id, Math.max(1, Date.now() - startMs), nowIso)
      .run();

    return {
      ...existing,
      status: input.status,
      auditChecksum: nextChecksum,
      snapshotHmac: nextHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteSnapshot(tenantId: string, actorId: string, id: string): Promise<void> {
    const startMs = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f15_ci_quality_snapshots
         SET deleted_at = ?1, updated_at = ?1
         WHERE id = ?2 AND tenant_id = ?3 AND deleted_at IS NULL`,
      )
      .bind(nowIso, id, tenantId)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new CiSuiteNotFoundError(`CI snapshot ${id} not found.`);
    }

    await this.db
      .prepare(
        `INSERT INTO f15_ci_usage_ledger (id, tenant_id, snapshot_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      )
      .bind(`f15_ldg_${crypto.randomUUID()}`, tenantId, id, `delete:${actorId}`, Math.max(1, Date.now() - startMs), nowIso)
      .run();
  }
}
