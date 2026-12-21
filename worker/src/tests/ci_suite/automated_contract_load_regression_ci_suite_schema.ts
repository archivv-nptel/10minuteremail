/**
 * R25-F15: Automated Contract, Load & Regression CI Suite — Schema (`Core-Unique`, `internal.core.v1`).
 */

export type CiGateVerdict = 'passed' | 'failed';
export type CiSnapshotStatus = 'completed' | 'archived' | 'superseded';

export interface ContractFieldSpec {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'object' | 'array';
  required: boolean;
}

export interface IdorFuzzCase {
  caseId: string;
  callerTenantId: string;
  targetTenantId: string;
  observedStatus: number;
}

export interface CreateCiSnapshotInput {
  suiteName: string;
  gitSha: string;
  baselineSchema: ContractFieldSpec[];
  candidateSchema: ContractFieldSpec[];
  idorFuzzCases: IdorFuzzCase[];
  latencySamplesMs: number[];
  latencyBudgetMs: number;
}

export interface UpdateCiSnapshotInput {
  expectedVersion: number;
  status: CiSnapshotStatus;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const ALLOWED_TYPES = new Set(['string', 'number', 'boolean', 'object', 'array']);
const ALLOWED_STATUSES = new Set<CiSnapshotStatus>(['completed', 'archived', 'superseded']);

function parseSchemaFields(raw: unknown, label: string): ValidationResult<ContractFieldSpec[]> {
  if (!Array.isArray(raw) || raw.length > 256) {
    return { ok: false, code: 'VALIDATION_ERROR', message: `${label} must be an array of at most 256 entries.` };
  }
  const out: ContractFieldSpec[] = [];
  const names = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: `Each entry in ${label} must be an object.` };
    }
    const o = item as Record<string, unknown>;
    const name = typeof o.name === 'string' ? o.name.trim() : '';
    const type = typeof o.type === 'string' ? o.type.trim() : '';
    if (!name || name.length > 256 || names.has(name) || !ALLOWED_TYPES.has(type) || typeof o.required !== 'boolean') {
      return { ok: false, code: 'VALIDATION_ERROR', message: `Invalid field spec in ${label}.` };
    }
    names.add(name);
    out.push({
      name,
      type: type as ContractFieldSpec['type'],
      required: o.required === true,
    });
  }
  return { ok: true, value: out };
}

export function validateCreateCiSnapshotInput(raw: unknown): ValidationResult<CreateCiSnapshotInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const suiteName = typeof obj.suiteName === 'string' ? obj.suiteName.trim() : '';
  if (!suiteName || suiteName.length > 120) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'suiteName must be 1..120 chars.' };
  }
  const gitSha = typeof obj.gitSha === 'string' ? obj.gitSha.trim() : '';
  if (!/^[a-fA-F0-9]{7,40}$/.test(gitSha)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'gitSha must be a 7..40 char hex commit SHA.' };
  }

  const baseRes = parseSchemaFields(obj.baselineSchema, 'baselineSchema');
  if (!baseRes.ok) return baseRes;
  const candRes = parseSchemaFields(obj.candidateSchema, 'candidateSchema');
  if (!candRes.ok) return candRes;

  const rawFuzz = obj.idorFuzzCases;
  if (!Array.isArray(rawFuzz) || rawFuzz.length > 256) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'idorFuzzCases must be an array.' };
  }
  const idorFuzzCases: IdorFuzzCase[] = [];
  for (const fc of rawFuzz) {
    if (!fc || typeof fc !== 'object' || Array.isArray(fc)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Invalid idorFuzzCases entry.' };
    }
    const f = fc as Record<string, unknown>;
    if (
      typeof f.caseId !== 'string' ||
      typeof f.callerTenantId !== 'string' ||
      typeof f.targetTenantId !== 'string' ||
      !f.caseId.trim() || f.caseId.length > 256 ||
      !f.callerTenantId.trim() || f.callerTenantId.length > 256 ||
      !f.targetTenantId.trim() || f.targetTenantId.length > 256 ||
      typeof f.observedStatus !== 'number' || !Number.isInteger(f.observedStatus) ||
      f.observedStatus < 100 || f.observedStatus > 599
    ) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'idorFuzzCases entry missing required fields.' };
    }
    idorFuzzCases.push({
      caseId: f.caseId.trim(),
      callerTenantId: f.callerTenantId.trim(),
      targetTenantId: f.targetTenantId.trim(),
      observedStatus: f.observedStatus,
    });
  }

  if (!idorFuzzCases.some(check => check.callerTenantId !== check.targetTenantId)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'At least one cross-tenant check is required.' };
  }

  const rawSamples = obj.latencySamplesMs;
  if (!Array.isArray(rawSamples) || rawSamples.length === 0 || rawSamples.length > 4096) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'latencySamplesMs must be a non-empty number array.' };
  }
  const latencySamplesMs: number[] = [];
  for (const n of rawSamples) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'latencySamplesMs must contain non-negative numbers.' };
    }
    latencySamplesMs.push(n);
  }

  const latencyBudgetMs = obj.latencyBudgetMs;
  if (typeof latencyBudgetMs !== 'number' || !Number.isFinite(latencyBudgetMs) || latencyBudgetMs <= 0) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'An explicit positive latencyBudgetMs is required.' };
  }

  return {
    ok: true,
    value: {
      suiteName,
      gitSha,
      baselineSchema: baseRes.value,
      candidateSchema: candRes.value,
      idorFuzzCases,
      latencySamplesMs,
      latencyBudgetMs,
    },
  };
}

export function validateUpdateCiSnapshotInput(raw: unknown): ValidationResult<UpdateCiSnapshotInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be a positive integer.' };
  }
  const status = typeof obj.status === 'string' ? obj.status.trim() : '';
  if (!ALLOWED_STATUSES.has(status as CiSnapshotStatus)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'status must be completed, archived, or superseded.' };
  }
  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion,
      status: status as CiSnapshotStatus,
    },
  };
}
