import type { D1Database } from '@cloudflare/workers-types';
import {
  TELEMETRY_CONTRACT_VERSION,
  TELEMETRY_OWNER_ID,
  evaluateAdaptiveSampling,
  validateIngestTelemetryInput,
  validateUpdateTelemetryInput,
} from './r07_telemetry_error_usage_metering_hook_schema.ts';
import type {
  AdaptiveSamplingDecision,
  IngestTelemetryInput,
  IngestTelemetryResult,
  SamplingReason,
  TelemetrySloWindowRecord,
  TelemetryUsageLedgerRecord,
  TelemetryWindowStatus,
  UpdateTelemetryInput,
  ValidationResult,
} from './r07_telemetry_error_usage_metering_hook_schema.ts';

export {
  TELEMETRY_CONTRACT_VERSION,
  TELEMETRY_OWNER_ID,
  evaluateAdaptiveSampling,
  validateIngestTelemetryInput,
  validateUpdateTelemetryInput,
};

export type {
  AdaptiveSamplingDecision,
  IngestTelemetryInput,
  IngestTelemetryResult,
  SamplingReason,
  TelemetrySloWindowRecord,
  TelemetryUsageLedgerRecord,
  TelemetryWindowStatus,
  UpdateTelemetryInput,
  ValidationResult,
};

interface TelemetrySloWindowRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  service_name: string;
  trace_id: string;
  span_name: string;
  latency_ms: number;
  error_count: number;
  cost_usd: number;
  sampled: number;
  sampling_reason: SamplingReason;
  slo_burn_rate: number;
  status: TelemetryWindowStatus;
  audit_checksum: string;
  trace_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export class TelemetryConflictError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'TelemetryConflictError';
    this.code = 'TELEMETRY_VERSION_CONFLICT';
    this.statusCode = 409;
  }
}

export class TelemetryNotFoundError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'TelemetryNotFoundError';
    this.code = 'TELEMETRY_WINDOW_NOT_FOUND';
    this.statusCode = 404;
  }
}

const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;

const SELECT_WINDOW_COLUMNS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'service_name',
  'trace_id',
  'span_name',
  'latency_ms',
  'error_count',
  'cost_usd',
  'sampled',
  'sampling_reason',
  'slo_burn_rate',
  'status',
  'audit_checksum',
  'trace_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function computeSha256Hex(payload: string): Promise<string> {
  const encoder = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(payload));
  return bytesToHex(new Uint8Array(digest));
}

async function computeHmacSha256Hex(
  secret: string,
  payload: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(payload),
  );
  return bytesToHex(new Uint8Array(signature));
}

function mapRowToRecord(row: TelemetrySloWindowRow): TelemetrySloWindowRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    serviceName: row.service_name,
    traceId: row.trace_id,
    spanName: row.span_name,
    latencyMs: row.latency_ms,
    errorCount: row.error_count,
    costUsd: row.cost_usd,
    sampled: row.sampled === 1,
    samplingReason: row.sampling_reason,
    sloBurnRate: row.slo_burn_rate,
    status: row.status,
    auditChecksum: row.audit_checksum,
    traceHmac: row.trace_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function buildAuditPayload(fields: {
  id: string;
  tenantId: string;
  actorId: string;
  serviceName: string;
  traceId: string;
  spanName: string;
  latencyMs: number;
  errorCount: number;
  costUsd: number;
  sampled: boolean;
  samplingReason: SamplingReason;
  sloBurnRate: number;
  status: TelemetryWindowStatus;
  version: number;
  deletedAt: string | null;
}): string {
  return JSON.stringify({
    contract: TELEMETRY_CONTRACT_VERSION,
    owner: TELEMETRY_OWNER_ID,
    id: fields.id,
    tenantId: fields.tenantId,
    actorId: fields.actorId,
    serviceName: fields.serviceName,
    traceId: fields.traceId,
    spanName: fields.spanName,
    latencyMs: fields.latencyMs,
    errorCount: fields.errorCount,
    costUsd: fields.costUsd,
    sampled: fields.sampled,
    samplingReason: fields.samplingReason,
    sloBurnRate: fields.sloBurnRate,
    status: fields.status,
    version: fields.version,
    deletedAt: fields.deletedAt,
  });
}

export class TelemetrySloRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (typeof signingSecret !== 'string' || !signingSecret.trim()) throw new Error('Telemetry signing secret is required.');
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async findReplay(tenantId: string, key: string, startedAt: number) {
    const row = await this.db.prepare(
      `SELECT ${SELECT_WINDOW_COLUMNS} FROM f11_telemetry_slo_windows WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1`,
    ).bind(tenantId, key).first<TelemetrySloWindowRow>();
    if (row?.deleted_at) throw new TelemetryConflictError('Idempotency key belongs to a removed window.');
    return row ? { record: mapRowToRecord(row), replayed: true, latencyMs: Math.max(0, Date.now() - startedAt) } : null;
  }

  async ingestWindow(
    tenantId: string,
    actorId: string,
    input: IngestTelemetryInput,
    idempotencyKey?: string,
  ): Promise<IngestTelemetryResult> {
    const startedAt = Date.now();
    const normalizedKey =
      typeof idempotencyKey === 'string' && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedKey !== null) {
      const previous = await this.findReplay(tenantId, normalizedKey, startedAt);
      if (previous) return previous;
    }

    const decision = await evaluateAdaptiveSampling(input);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const status: TelemetryWindowStatus = 'active';
    const version = 1;

    const auditPayload = buildAuditPayload({
      id,
      tenantId,
      actorId,
      serviceName: input.serviceName,
      traceId: input.traceId,
      spanName: input.spanName,
      latencyMs: input.latencyMs,
      errorCount: input.errorCount,
      costUsd: input.costUsd,
      sampled: decision.sampled,
      samplingReason: decision.reason,
      sloBurnRate: decision.sloBurnRate,
      status,
      version,
      deletedAt: null,
    });

    const auditChecksum = await computeSha256Hex(auditPayload);
    const traceHmac = await computeHmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${input.traceId}:${input.spanName}:${auditChecksum}`,
    );

    const insert = this.db
      .prepare(
        `INSERT INTO f11_telemetry_slo_windows (
          id, tenant_id, idempotency_key, service_name, trace_id, span_name,
          latency_ms, error_count, cost_usd, sampled, sampling_reason,
          slo_burn_rate, status, audit_checksum, trace_hmac, version,
          created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        tenantId,
        normalizedKey,
        input.serviceName,
        input.traceId,
        input.spanName,
        input.latencyMs,
        input.errorCount,
        input.costUsd,
        decision.sampled ? 1 : 0,
        decision.reason,
        decision.sloBurnRate,
        status,
        auditChecksum,
        traceHmac,
        version,
        now,
        now,
        null,
      );

    try {
      if (!await this.mutate(insert, tenantId, id, 'ingest', input.latencyMs, now)) {
        throw new Error('Telemetry window was not stored.');
      }
    } catch (err) {
      if (normalizedKey !== null) {
        const previous = await this.findReplay(tenantId, normalizedKey, startedAt);
        if (previous) return previous;
      }
      throw err;
    }

    const record: TelemetrySloWindowRecord = {
      id,
      tenantId,
      idempotencyKey: normalizedKey,
      serviceName: input.serviceName,
      traceId: input.traceId,
      spanName: input.spanName,
      latencyMs: input.latencyMs,
      errorCount: input.errorCount,
      costUsd: input.costUsd,
      sampled: decision.sampled,
      samplingReason: decision.reason,
      sloBurnRate: decision.sloBurnRate,
      status,
      auditChecksum,
      traceHmac,
      version,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    };

    return {
      record,
      replayed: false,
      latencyMs: Math.max(0, Date.now() - startedAt),
    };
  }

  async listWindows(
    tenantId: string,
    limit: number = DEFAULT_LIST_LIMIT,
  ): Promise<TelemetrySloWindowRecord[]> {
    const safeLimit = Math.min(
      MAX_LIST_LIMIT,
      Math.max(1, Math.trunc(Number.isFinite(limit) ? limit : DEFAULT_LIST_LIMIT)),
    );

    const result = await this.db
      .prepare(
        `SELECT ${SELECT_WINDOW_COLUMNS} FROM f11_telemetry_slo_windows WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<TelemetrySloWindowRow>();

    if (!result.success || !result.results) throw new Error('Telemetry storage unavailable.');
    return result.results.map(mapRowToRecord);
  }

  async getWindow(
    tenantId: string,
    id: string,
  ): Promise<TelemetrySloWindowRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_WINDOW_COLUMNS} FROM f11_telemetry_slo_windows WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<TelemetrySloWindowRow>();

    return row === null ? null : mapRowToRecord(row);
  }

  async updateWindow(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateTelemetryInput,
  ): Promise<TelemetrySloWindowRecord> {
    const existing = await this.db
      .prepare(
        `SELECT ${SELECT_WINDOW_COLUMNS} FROM f11_telemetry_slo_windows WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<TelemetrySloWindowRow>();

    if (existing === null) {
      throw new TelemetryNotFoundError(
        `Telemetry SLO window ${id} not found for tenant ${tenantId}`,
      );
    }

    if (existing.version !== input.expectedVersion) {
      throw new TelemetryConflictError(
        `Expected version ${input.expectedVersion} but found ${existing.version} for window ${id}`,
      );
    }

    const nextVersion = existing.version + 1;
    const now = new Date().toISOString();

    const auditPayload = buildAuditPayload({
      id: existing.id,
      tenantId: existing.tenant_id,
      actorId,
      serviceName: existing.service_name,
      traceId: existing.trace_id,
      spanName: existing.span_name,
      latencyMs: existing.latency_ms,
      errorCount: existing.error_count,
      costUsd: existing.cost_usd,
      sampled: existing.sampled === 1,
      samplingReason: existing.sampling_reason,
      sloBurnRate: existing.slo_burn_rate,
      status: input.status,
      version: nextVersion,
      deletedAt: null,
    });

    const auditChecksum = await computeSha256Hex(auditPayload);
    const traceHmac = await computeHmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${existing.trace_id}:${existing.span_name}:${auditChecksum}`,
    );

    const update = this.db
      .prepare(
        `UPDATE f11_telemetry_slo_windows
         SET status = ?, audit_checksum = ?, trace_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        input.status,
        auditChecksum,
        traceHmac,
        nextVersion,
        now,
        tenantId,
        id,
        input.expectedVersion,
      );

    if (!await this.mutate(update, tenantId, id, 'update', existing.latency_ms, now)) {
      throw new TelemetryConflictError(`Concurrent update conflict on telemetry window ${id}`);
    }

    return {
      ...mapRowToRecord(existing),
      status: input.status,
      auditChecksum,
      traceHmac,
      version: nextVersion,
      updatedAt: now,
    };
  }

  async deleteWindow(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<TelemetrySloWindowRecord> {
    const existing = await this.db
      .prepare(
        `SELECT ${SELECT_WINDOW_COLUMNS} FROM f11_telemetry_slo_windows WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<TelemetrySloWindowRow>();

    if (existing === null) {
      throw new TelemetryNotFoundError(
        `Telemetry SLO window ${id} not found for tenant ${tenantId}`,
      );
    }

    const now = new Date().toISOString();
    const nextVersion = existing.version + 1;

    const auditPayload = buildAuditPayload({
      id: existing.id,
      tenantId: existing.tenant_id,
      actorId,
      serviceName: existing.service_name,
      traceId: existing.trace_id,
      spanName: existing.span_name,
      latencyMs: existing.latency_ms,
      errorCount: existing.error_count,
      costUsd: existing.cost_usd,
      sampled: existing.sampled === 1,
      samplingReason: existing.sampling_reason,
      sloBurnRate: existing.slo_burn_rate,
      status: existing.status,
      version: nextVersion,
      deletedAt: now,
    });

    const auditChecksum = await computeSha256Hex(auditPayload);
    const traceHmac = await computeHmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${existing.trace_id}:${existing.span_name}:${auditChecksum}`,
    );

    const remove = this.db
      .prepare(
        `UPDATE f11_telemetry_slo_windows
         SET deleted_at = ?, updated_at = ?, version = ?, audit_checksum = ?, trace_hmac = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        now,
        now,
        nextVersion,
        auditChecksum,
        traceHmac,
        tenantId,
        id,
        existing.version,
      );

    if (!await this.mutate(remove, tenantId, id, 'delete', existing.latency_ms, now)) {
      throw new TelemetryConflictError(`Concurrent delete conflict on telemetry window ${id}`);
    }

    return {
      ...mapRowToRecord(existing),
      auditChecksum,
      traceHmac,
      version: nextVersion,
      updatedAt: now,
      deletedAt: now,
    };
  }

  private async mutate(
    write: D1PreparedStatement, tenantId: string, windowId: string,
    action: TelemetryUsageLedgerRecord['action'], latencyMs: number, createdAt: string,
  ): Promise<boolean> {
    const entry = this.db.prepare(
      `INSERT INTO f11_telemetry_usage_ledger (id, tenant_id, window_id, action, latency_ms, created_at)
       SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
    ).bind(crypto.randomUUID(), tenantId, windowId, action, latencyMs, createdAt);
    const [stored, logged] = await this.db.batch([write, entry]);
    if (!stored?.success || !logged?.success || ![0, 1].includes(stored.meta.changes) ||
        stored.meta.changes !== logged.meta.changes) throw new Error('Telemetry storage unavailable.');
    return stored.meta.changes === 1;
  }
}
