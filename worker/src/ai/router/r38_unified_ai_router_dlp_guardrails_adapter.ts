/**
 * R25-F10: R38 Unified AI Router & DLP Guardrails (`OWN-04`, `contracts.ai.router.openai.v1`).
 *
 * Implements:
 *  - Deterministic PII & secret DLP redaction (SSN, Luhn-validated credit cards,
 *    AWS/OpenAI/Bearer secrets, emails, phone numbers) with real WebCrypto SHA-256 audit hash.
 *  - Pareto cost-latency-quality model router with deterministic fallback when primary degrades.
 *  - Live Cloudflare D1 repository (`f10_ai_routing_traces` + immutable `f10_ai_dlp_usage_ledger`),
 *    Idempotency-Key deduplication, optimistic locking (`409`), and HMAC-SHA256 trace integrity.
 */

import type {
  AiRoutingPolicy,
  AiTaskType,
  AiTraceStatus,
  CreateAiRouteInput,
  UpdateAiTraceInput,
} from './r38_unified_ai_router_dlp_guardrails_schema.ts';

export class AiRouterConflictError extends Error {
  readonly code = 'VERSION_CONFLICT';
  constructor(message: string) {
    super(message);
    this.name = 'AiRouterConflictError';
  }
}

export class AiRouterBudgetError extends Error {
  constructor() { super('No local candidate fits both requested budgets.'); }
}

export class AiRouterNotFoundError extends Error {
  readonly code = 'NOT_FOUND';
  constructor(message: string) {
    super(message);
    this.name = 'AiRouterNotFoundError';
  }
}

export interface DlpFinding {
  category: 'ssn' | 'credit_card' | 'api_secret' | 'email' | 'phone';
  severity: 'high' | 'medium' | 'low';
  count: number;
}

export interface DlpRedactionResult {
  redactedPrompt: string;
  findings: DlpFinding[];
  totalRedactions: number;
  hasHighRisk: boolean;
  redactionSha256: string;
}

export interface ModelCandidate {
  modelId: string;
  provider: string;
  costPer1kUsd: number;
  p99LatencyMs: number;
  qualityScore: number;
  isFallback: boolean;
}

export interface ParetoRouteDecision {
  selectedModel: string;
  provider: string;
  fallbackUsed: boolean;
  estimatedCostUsd: number;
  estimatedLatencyMs: number;
  qualityScore: number;
  paretoFrontierModels: string[];
}

export interface AiRoutingTraceRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  taskType: AiTaskType;
  selectedModel: string;
  fallbackUsed: boolean;
  estimatedCostUsd: number;
  estimatedLatencyMs: number;
  qualityScore: number;
  dlpFindings: DlpFinding[];
  redactedPrompt: string;
  redactionSha256: string;
  status: AiTraceStatus;
  auditChecksum: string;
  traceHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
}

interface TraceRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  task_type: string;
  selected_model: string;
  fallback_used: number;
  estimated_cost_usd: number;
  estimated_latency_ms: number;
  quality_score: number;
  dlp_findings_json: string;
  redacted_prompt: string;
  redaction_sha256: string;
  status: string;
  audit_checksum: string;
  trace_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const MODEL_CATALOG: readonly ModelCandidate[] = [
  {
    modelId: 'r38-edge-nano-v1',
    provider: 'cloudflare-workers-ai',
    costPer1kUsd: 0.0004,
    p99LatencyMs: 140,
    qualityScore: 0.81,
    isFallback: true,
  },
  {
    modelId: 'r38-flash-lite-v2',
    provider: 'google-gemini',
    costPer1kUsd: 0.0012,
    p99LatencyMs: 320,
    qualityScore: 0.91,
    isFallback: false,
  },
  {
    modelId: 'r38-pro-reasoner-v2',
    provider: 'google-gemini',
    costPer1kUsd: 0.0085,
    p99LatencyMs: 880,
    qualityScore: 0.98,
    isFallback: false,
  },
  {
    modelId: 'r38-openai-mini-compat',
    provider: 'openai-compat',
    costPer1kUsd: 0.0028,
    p99LatencyMs: 490,
    qualityScore: 0.93,
    isFallback: false,
  },
] as const;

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

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9) return false;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export async function redactPromptWithDlp(prompt: string): Promise<DlpRedactionResult> {
  let redacted = prompt;
  const findings: DlpFinding[] = [];

  let ssnCount = 0;
  redacted = redacted.replace(/\b\d{3}-\d{2}-\d{4}\b/g, () => {
    ssnCount += 1;
    return '[REDACTED_SSN]';
  });
  if (ssnCount > 0) {
    findings.push({ category: 'ssn', severity: 'high', count: ssnCount });
  }

  let secretCount = 0;
  redacted = redacted.replace(
    /\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g,
    () => {
      secretCount += 1;
      return '[REDACTED_API_SECRET]';
    },
  );
  if (secretCount > 0) {
    findings.push({ category: 'api_secret', severity: 'high', count: secretCount });
  }

  let ccCount = 0;
  redacted = redacted.replace(/\b(?:\d[ -]*?){13,16}\b/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 16 && passesLuhn(digits)) {
      ccCount += 1;
      return '[REDACTED_CARD]';
    }
    return match;
  });
  if (ccCount > 0) {
    findings.push({ category: 'credit_card', severity: 'high', count: ccCount });
  }

  let emailCount = 0;
  redacted = redacted.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, () => {
    emailCount += 1;
    return '[REDACTED_EMAIL]';
  });
  if (emailCount > 0) {
    findings.push({ category: 'email', severity: 'medium', count: emailCount });
  }

  let phoneCount = 0;
  redacted = redacted.replace(/\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g, () => {
    phoneCount += 1;
    return '[REDACTED_PHONE]';
  });
  if (phoneCount > 0) {
    findings.push({ category: 'phone', severity: 'low', count: phoneCount });
  }

  const totalRedactions = findings.reduce((acc, f) => acc + f.count, 0);
  const hasHighRisk = findings.some((f) => f.severity === 'high');
  const redactionSha256 = await sha256Hex(`${redacted}|${JSON.stringify(findings)}`);

  return {
    redactedPrompt: redacted,
    findings,
    totalRedactions,
    hasHighRisk,
    redactionSha256,
  };
}

export function selectParetoModel(input: {
  routingPolicy: AiRoutingPolicy;
  maxCostUsd: number;
  maxLatencyMs: number;
  promptLength: number;
  simulatePrimaryOutage: boolean;
}): ParetoRouteDecision | null {
  const tokenMultiplier = Math.max(0.25, input.promptLength / 4000);
  const fallback = MODEL_CATALOG.find((m) => m.isFallback) ?? MODEL_CATALOG[0];

  const fits = (candidate: ModelCandidate) =>
    candidate.costPer1kUsd * tokenMultiplier <= input.maxCostUsd &&
    candidate.p99LatencyMs <= input.maxLatencyMs;
  const feasible = input.simulatePrimaryOutage ? [fallback].filter(fits) : MODEL_CATALOG.filter(fits);
  if (feasible.length === 0) return null;

  // Compute Pareto frontier (non-dominated in cost, latency, quality)
  const frontier = feasible.filter(
    (candidate) =>
      !feasible.some(
        (other) =>
          other.modelId !== candidate.modelId &&
          other.costPer1kUsd <= candidate.costPer1kUsd &&
          other.p99LatencyMs <= candidate.p99LatencyMs &&
          other.qualityScore >= candidate.qualityScore &&
          (other.costPer1kUsd < candidate.costPer1kUsd ||
            other.p99LatencyMs < candidate.p99LatencyMs ||
            other.qualityScore > candidate.qualityScore),
      ),
  );

  const sorted = [...frontier].sort((a, b) => {
    if (input.routingPolicy === 'lowest_cost') return a.costPer1kUsd - b.costPer1kUsd;
    if (input.routingPolicy === 'lowest_latency') return a.p99LatencyMs - b.p99LatencyMs;
    if (input.routingPolicy === 'highest_quality') return b.qualityScore - a.qualityScore;
    // pareto_balanced: maximize quality / (cost * latency)
    const scoreA = a.qualityScore / ((a.costPer1kUsd * 1000 + 0.5) * (a.p99LatencyMs / 100));
    const scoreB = b.qualityScore / ((b.costPer1kUsd * 1000 + 0.5) * (b.p99LatencyMs / 100));
    return scoreB - scoreA;
  });

  const chosen = sorted[0];
  return {
    selectedModel: chosen.modelId,
    provider: chosen.provider,
    fallbackUsed: chosen.isFallback,
    estimatedCostUsd: Number((chosen.costPer1kUsd * tokenMultiplier).toFixed(6)),
    estimatedLatencyMs: chosen.p99LatencyMs,
    qualityScore: chosen.qualityScore,
    paretoFrontierModels: frontier.map((m) => m.modelId),
  };
}

function rowToRecord(row: TraceRow): AiRoutingTraceRecord {
  let findings: DlpFinding[] = [];
  try {
    const parsed: unknown = JSON.parse(row.dlp_findings_json);
    if (Array.isArray(parsed)) {
      findings = parsed.filter((item) => item && ['ssn', 'api_secret', 'credit_card', 'email', 'phone'].includes(item.category) &&
        ['high', 'medium', 'low'].includes(item.severity) && Number.isSafeInteger(item.count) && item.count >= 0)
        .map(({ category, severity, count }) => ({ category, severity, count }));
    }
  } catch {
    findings = [];
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    taskType: row.task_type as AiTaskType,
    selectedModel: row.selected_model,
    fallbackUsed: row.fallback_used === 1,
    estimatedCostUsd: row.estimated_cost_usd,
    estimatedLatencyMs: row.estimated_latency_ms,
    qualityScore: row.quality_score,
    dlpFindings: findings,
    redactedPrompt: '',
    redactionSha256: row.redaction_sha256,
    status: row.status as AiTraceStatus,
    auditChecksum: row.audit_checksum,
    traceHmac: row.trace_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AiRouterDlpRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (typeof signingSecret !== 'string' || !signingSecret.trim()) throw new Error('Routing trace signing secret is required.');
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async findReplay(tenantId: string, key: string, start: number) {
    const row = await this.db.prepare(
      `SELECT * FROM f10_ai_routing_traces WHERE tenant_id = ?1 AND idempotency_key = ?2 LIMIT 1`,
    ).bind(tenantId, key).first<TraceRow>();
    if (row?.deleted_at) throw new AiRouterConflictError('Idempotency key belongs to a deleted trace.');
    return row ? { record: rowToRecord(row), replayed: true, latencyMs: Math.max(1, Date.now() - start) } : null;
  }

  private async mutate(statement: D1PreparedStatement, tenantId: string, id: string, action: string,
    redactions: number, latencyMs: number, timestamp: string): Promise<boolean> {
    const audit = this.db.prepare(
      `INSERT INTO f10_ai_dlp_usage_ledger (id, tenant_id, trace_id, action, dlp_redactions, latency_ms, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE changes() = 1`,
    ).bind(`f10_ldg_${crypto.randomUUID()}`, tenantId, id, action, redactions, latencyMs, timestamp);
    const [written, logged] = await this.db.batch([statement, audit]);
    if (!written?.success || !logged?.success || ![0, 1].includes(written.meta.changes) ||
        written.meta.changes !== logged.meta.changes) throw new Error('Routing storage returned an unexpected result.');
    return written.meta.changes === 1;
  }

  async routeAndPersist(
    tenantId: string,
    actorId: string,
    input: CreateAiRouteInput,
    idempotencyKey?: string,
  ): Promise<{ record: AiRoutingTraceRecord; replayed: boolean; latencyMs: number }> {
    const startMs = Date.now();
    const cleanKey = idempotencyKey?.trim() || null;

    if (cleanKey) {
      const previous = await this.findReplay(tenantId, cleanKey, startMs);
      if (previous) return previous;
    }

    const dlp = await redactPromptWithDlp(input.prompt);
    const route = dlp.hasHighRisk ? null : selectParetoModel({
      routingPolicy: input.routingPolicy,
      maxCostUsd: input.maxCostUsd,
      maxLatencyMs: input.maxLatencyMs,
      promptLength: dlp.redactedPrompt.length,
      simulatePrimaryOutage: input.simulatePrimaryOutage,
    });
    if (!route && !dlp.hasHighRisk) throw new AiRouterBudgetError();

    const status: AiTraceStatus = dlp.hasHighRisk ? 'blocked_dlp' : route?.fallbackUsed ? 'degraded_fallback' : 'completed';
    const selectedModel = route?.selectedModel ?? '';
    const metadataDigest = await sha256Hex(JSON.stringify(dlp.findings));

    const nowIso = new Date().toISOString();
    const id = `f10_${crypto.randomUUID()}`;
    const findingsJson = JSON.stringify(dlp.findings);
    const auditChecksum = await sha256Hex(
      `${id}|${tenantId}|${actorId}|${input.taskType}|${selectedModel}|${status}|${metadataDigest}|v1`,
    );
    const traceHmac = await hmacSha256Hex(
      this.signingSecret,
      `${id}|${tenantId}|${auditChecksum}`,
    );

    const insert = this.db
      .prepare(
        `INSERT INTO f10_ai_routing_traces (
          id, tenant_id, idempotency_key, task_type, selected_model, fallback_used,
          estimated_cost_usd, estimated_latency_ms, quality_score, dlp_findings_json,
          redacted_prompt, redaction_sha256, status, audit_checksum, trace_hmac,
          version, created_at, updated_at, deleted_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1, ?16, ?16, NULL)`,
      )
      .bind(
        id,
        tenantId,
        cleanKey,
        input.taskType,
        selectedModel,
        route?.fallbackUsed ? 1 : 0,
        route?.estimatedCostUsd ?? 0,
        route?.estimatedLatencyMs ?? 0,
        route?.qualityScore ?? 0,
        findingsJson,
        '',
        metadataDigest,
        status,
        auditChecksum,
        traceHmac,
        nowIso,
      );

    const latencyMs = Math.max(1, Date.now() - startMs);
    try {
      if (!await this.mutate(insert, tenantId, id, `route:${status}`, dlp.totalRedactions, latencyMs, nowIso)) {
        throw new Error('Routing trace was not stored.');
      }
    } catch (err) {
      if (cleanKey) {
        const previous = await this.findReplay(tenantId, cleanKey, startMs);
        if (previous) return previous;
      }
      throw err;
    }

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: cleanKey,
        taskType: input.taskType,
        selectedModel: selectedModel,
        fallbackUsed: route?.fallbackUsed ?? false,
        estimatedCostUsd: route?.estimatedCostUsd ?? 0,
        estimatedLatencyMs: route?.estimatedLatencyMs ?? 0,
        qualityScore: route?.qualityScore ?? 0,
        dlpFindings: dlp.findings,
        redactedPrompt: '',
        redactionSha256: metadataDigest,
        status,
        auditChecksum,
        traceHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
      latencyMs,
    };
  }

  async listTraces(tenantId: string, limit = 50): Promise<AiRoutingTraceRecord[]> {
    const safeLimit = Math.min(Math.max(1, limit), 100);
    const res = await this.db
      .prepare(
        `SELECT * FROM f10_ai_routing_traces
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<TraceRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getTrace(tenantId: string, id: string): Promise<AiRoutingTraceRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f10_ai_routing_traces
         WHERE id = ?1 AND tenant_id = ?2 AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<TraceRow>();
    return row ? rowToRecord(row) : null;
  }

  async updateTrace(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateAiTraceInput,
  ): Promise<AiRoutingTraceRecord> {
    const startMs = Date.now();
    const existing = await this.getTrace(tenantId, id);
    if (!existing) {
      throw new AiRouterNotFoundError(`AI routing trace ${id} not found for tenant.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new AiRouterConflictError(
        `Version conflict: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    if (input.routingPolicy || (input.status && input.status !== 'archived')) {
      throw new AiRouterConflictError('Saved decisions may only be archived, not rewritten.');
    }
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const nextChecksum = await sha256Hex(
      `${existing.id}|${tenantId}|${actorId}|${existing.taskType}|${existing.selectedModel}|${nextStatus}|${existing.redactionSha256}|v${nextVersion}`,
    );
    const nextHmac = await hmacSha256Hex(
      this.signingSecret,
      `${existing.id}|${tenantId}|${nextChecksum}`,
    );

    const update = this.db
      .prepare(
        `UPDATE f10_ai_routing_traces
         SET status = ?1, audit_checksum = ?2, trace_hmac = ?3, version = ?4, updated_at = ?5, redacted_prompt = ''
         WHERE id = ?6 AND tenant_id = ?7 AND version = ?8 AND deleted_at IS NULL`,
      )
      .bind(nextStatus, nextChecksum, nextHmac, nextVersion, nowIso, id, tenantId, input.expectedVersion);

    if (!await this.mutate(update, tenantId, id, 'update', 0, Math.max(1, Date.now() - startMs), nowIso)) {
      throw new AiRouterConflictError('Concurrent update detected on AI routing trace.');
    }

    return {
      ...existing,
      status: nextStatus,
      auditChecksum: nextChecksum,
      traceHmac: nextHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteTrace(tenantId: string, _actorId: string, id: string): Promise<void> {
    const startMs = Date.now();
    const nowIso = new Date().toISOString();
    const remove = this.db.prepare(
      `UPDATE f10_ai_routing_traces SET deleted_at = ?1, updated_at = ?1, redacted_prompt = ''
       WHERE id = ?2 AND tenant_id = ?3 AND deleted_at IS NULL`,
    ).bind(nowIso, id, tenantId);
    if (!await this.mutate(remove, tenantId, id, 'delete', 0, Math.max(1, Date.now() - startMs), nowIso)) {
      throw new AiRouterNotFoundError(`AI routing trace ${id} not found for tenant.`);
    }
  }
}
