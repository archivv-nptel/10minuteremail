/**
 * Feature R25-F09: R22 Authzed ReBAC & Tenant Isolation — Live D1 Repository Adapter
 *
 * Implements:
 * - Tenant-isolated D1 persistence for `f09_rebac_tuples`, `f09_reliability_incidents`,
 *   and immutable `f09_rebac_usage_ledger`
 * - Real WebCrypto SHA-256 `auditChecksum` and HMAC-SHA256 `tupleHmac` (zero FNV-1a/MD5/node:crypto)
 * - Idempotency key replay on tuple creation
 * - Optimistic concurrency control (`expectedVersion` -> `RebacConflictError` 409)
 * - Soft-delete (`deleted_at` + `status='revoked'`) preserving immutable usage ledger
 * - Fail-closed permission evaluation with incident logging on explicit deny or cross-tenant probing
 *
 * Part of #1 (R25-F09)
 */
import {
  evaluateRebacPermission,
  validateCheckPermissionInput,
  validateCreateTupleInput,
  validateUpdateTupleInput,
} from './r22_authzed_rebac_tenant_isolation_schema.ts';
import type {
  CheckPermissionInput,
  CreateTupleInput,
  RebacEffect,
  RebacEvaluationResult,
  RebacIncidentSeverity,
  RebacRelation,
  RebacStatus,
  RebacSubjectType,
  RebacTupleRecord,
  UpdateTupleInput,
} from './r22_authzed_rebac_tenant_isolation_schema.ts';

export {
  evaluateRebacPermission,
  validateCheckPermissionInput,
  validateCreateTupleInput,
  validateUpdateTupleInput,
};

export class RebacConflictError extends Error {
  readonly code = 'R25_F09_VERSION_CONFLICT' as const;
  readonly status = 409 as const;
  readonly tupleId: string;
  readonly expectedVersion: number;
  readonly actualVersion: number;

  constructor(tupleId: string, expectedVersion: number, actualVersion: number) {
    super(
      `Version conflict for tuple "${tupleId}": expected ${String(expectedVersion)}, actual ${String(actualVersion)}.`,
    );
    this.name = 'RebacConflictError';
    this.tupleId = tupleId;
    this.expectedVersion = expectedVersion;
    this.actualVersion = actualVersion;
  }
}

export class RebacNotFoundError extends Error {
  readonly code = 'R25_F09_NOT_FOUND' as const;
  readonly status = 404 as const;
  readonly tenantId: string;
  readonly tupleId: string;

  constructor(tenantId: string, tupleId: string) {
    super(`ReBAC tuple "${tupleId}" not found for tenant "${tenantId}".`);
    this.name = 'RebacNotFoundError';
    this.tenantId = tenantId;
    this.tupleId = tupleId;
  }
}

interface RebacTupleRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  object_type: string;
  object_id: string;
  relation: string;
  subject_type: string;
  subject_id: string;
  effect: string;
  status: string;
  audit_checksum: string;
  tuple_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function computeSha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(payload),
  );
  return bytesToHex(new Uint8Array(digest));
}

async function computeHmacSha256Hex(
  secret: string,
  payload: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload),
  );
  return bytesToHex(new Uint8Array(sig));
}

function mapTupleRow(row: RebacTupleRow): RebacTupleRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    objectType: row.object_type,
    objectId: row.object_id,
    relation: row.relation as RebacRelation,
    subjectType: row.subject_type as RebacSubjectType,
    subjectId: row.subject_id,
    effect: row.effect as RebacEffect,
    status: row.status as RebacStatus,
    auditChecksum: row.audit_checksum,
    tupleHmac: row.tuple_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class RebacTenantIsolationRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret must be a non-empty string.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async computeTupleCrypto(params: {
    tenantId: string;
    id: string;
    actorId: string;
    objectType: string;
    objectId: string;
    relation: RebacRelation;
    subjectType: RebacSubjectType;
    subjectId: string;
    effect: RebacEffect;
    status: RebacStatus;
    version: number;
    deletedAt: string | null;
  }): Promise<{ auditChecksum: string; tupleHmac: string }> {
    const canonical = [
      params.tenantId,
      params.id,
      params.actorId,
      params.objectType,
      params.objectId,
      params.relation,
      params.subjectType,
      params.subjectId,
      params.effect,
      params.status,
      `v${String(params.version)}`,
      params.deletedAt ?? 'active',
    ].join('|');
    const auditChecksum = await computeSha256Hex(canonical);
    const tupleHmac = await computeHmacSha256Hex(
      this.signingSecret,
      `${params.tenantId}|${params.id}|${auditChecksum}|v${String(params.version)}`,
    );
    return { auditChecksum, tupleHmac };
  }

  private async appendUsageLedger(
    tenantId: string,
    tupleId: string | null,
    action: string,
    startedMs: number,
  ): Promise<void> {
    const latencyMs = Number(
      Math.max(0, performance.now() - startedMs).toFixed(3),
    );
    const ledgerId = `led_${crypto.randomUUID()}`;
    const createdAt = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO f09_rebac_usage_ledger
         (id, tenant_id, tuple_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      )
      .bind(ledgerId, tenantId, tupleId, action, latencyMs, createdAt)
      .run();
  }

  private async recordIncident(
    tenantId: string,
    incidentType: string,
    severity: RebacIncidentSeverity,
    details: Record<string, unknown>,
  ): Promise<void> {
    const incidentId = `inc_${crypto.randomUUID()}`;
    const createdAt = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO f09_reliability_incidents
         (id, tenant_id, incident_type, severity, details_json, resolved_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      )
      .bind(
        incidentId,
        tenantId,
        incidentType,
        severity,
        JSON.stringify(details),
        null,
        createdAt,
      )
      .run();
  }

  async createTuple(
    tenantId: string,
    actorId: string,
    input: CreateTupleInput,
    idempotencyKey?: string,
  ): Promise<{ tuple: RebacTupleRecord; replayed: boolean }> {
    const started = performance.now();
    const normalizedIdemKey =
      typeof idempotencyKey === 'string' && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdemKey !== null) {
      const existingRow = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, object_type, object_id, relation,
                  subject_type, subject_id, effect, status, audit_checksum, tuple_hmac,
                  version, created_at, updated_at, deleted_at
           FROM f09_rebac_tuples
           WHERE tenant_id = ?1 AND idempotency_key = ?2`,
        )
        .bind(tenantId, normalizedIdemKey)
        .first<RebacTupleRow>();

      if (existingRow) {
        const existingTuple = mapTupleRow(existingRow);
        await this.appendUsageLedger(
          tenantId,
          existingTuple.id,
          'create_tuple_replay',
          started,
        );
        return { tuple: existingTuple, replayed: true };
      }
    }

    const id = `tup_${crypto.randomUUID()}`;
    const nowIso = new Date().toISOString();
    const effect: RebacEffect = input.effect ?? 'allow';
    const status: RebacStatus = 'active';
    const version = 1;
    const deletedAt: string | null = null;

    const { auditChecksum, tupleHmac } = await this.computeTupleCrypto({
      tenantId,
      id,
      actorId,
      objectType: input.objectType,
      objectId: input.objectId,
      relation: input.relation,
      subjectType: input.subjectType,
      subjectId: input.subjectId,
      effect,
      status,
      version,
      deletedAt,
    });

    await this.db
      .prepare(
        `INSERT INTO f09_rebac_tuples
         (id, tenant_id, idempotency_key, object_type, object_id, relation,
          subject_type, subject_id, effect, status, audit_checksum, tuple_hmac,
          version, created_at, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`,
      )
      .bind(
        id,
        tenantId,
        normalizedIdemKey,
        input.objectType,
        input.objectId,
        input.relation,
        input.subjectType,
        input.subjectId,
        effect,
        status,
        auditChecksum,
        tupleHmac,
        version,
        nowIso,
        nowIso,
        deletedAt,
      )
      .run();

    await this.appendUsageLedger(tenantId, id, 'create_tuple', started);

    return {
      tuple: {
        id,
        tenantId,
        idempotencyKey: normalizedIdemKey,
        objectType: input.objectType,
        objectId: input.objectId,
        relation: input.relation,
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        effect,
        status,
        auditChecksum,
        tupleHmac,
        version,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt,
      },
      replayed: false,
    };
  }

  async listTuples(
    tenantId: string,
    limit: number = 100,
  ): Promise<RebacTupleRecord[]> {
    const safeLimit = Math.max(1, Math.min(Math.trunc(limit), 500));
    const res = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, object_type, object_id, relation,
                subject_type, subject_id, effect, status, audit_checksum, tuple_hmac,
                version, created_at, updated_at, deleted_at
         FROM f09_rebac_tuples
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<RebacTupleRow>();

    return (res.results ?? []).map(mapTupleRow);
  }

  async getTuple(
    tenantId: string,
    id: string,
  ): Promise<RebacTupleRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, object_type, object_id, relation,
                subject_type, subject_id, effect, status, audit_checksum, tuple_hmac,
                version, created_at, updated_at, deleted_at
         FROM f09_rebac_tuples
         WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<RebacTupleRow>();

    return row ? mapTupleRow(row) : null;
  }

  async updateTuple(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateTupleInput,
  ): Promise<RebacTupleRecord> {
    const started = performance.now();
    const existing = await this.getTuple(tenantId, id);
    if (!existing) {
      throw new RebacNotFoundError(tenantId, id);
    }
    if (existing.version !== input.expectedVersion) {
      throw new RebacConflictError(id, input.expectedVersion, existing.version);
    }

    const nextRelation: RebacRelation = input.relation ?? existing.relation;
    const nextEffect: RebacEffect = input.effect ?? existing.effect;
    const nextStatus: RebacStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const { auditChecksum, tupleHmac } = await this.computeTupleCrypto({
      tenantId,
      id,
      actorId,
      objectType: existing.objectType,
      objectId: existing.objectId,
      relation: nextRelation,
      subjectType: existing.subjectType,
      subjectId: existing.subjectId,
      effect: nextEffect,
      status: nextStatus,
      version: nextVersion,
      deletedAt: null,
    });

    const updateResult = await this.db
      .prepare(
        `UPDATE f09_rebac_tuples
         SET relation = ?1, effect = ?2, status = ?3, audit_checksum = ?4,
             tuple_hmac = ?5, version = ?6, updated_at = ?7
         WHERE tenant_id = ?8 AND id = ?9 AND version = ?10 AND deleted_at IS NULL`,
      )
      .bind(
        nextRelation,
        nextEffect,
        nextStatus,
        auditChecksum,
        tupleHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if (
      updateResult.meta &&
      typeof updateResult.meta.changes === 'number' &&
      updateResult.meta.changes === 0
    ) {
      throw new RebacConflictError(id, input.expectedVersion, existing.version);
    }

    await this.appendUsageLedger(tenantId, id, 'update_tuple', started);

    return {
      ...existing,
      relation: nextRelation,
      effect: nextEffect,
      status: nextStatus,
      auditChecksum,
      tupleHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteTuple(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<RebacTupleRecord> {
    const started = performance.now();
    const existing = await this.getTuple(tenantId, id);
    if (!existing) {
      throw new RebacNotFoundError(tenantId, id);
    }

    const nowIso = new Date().toISOString();
    const nextVersion = existing.version + 1;
    const nextStatus: RebacStatus = 'revoked';

    const { auditChecksum, tupleHmac } = await this.computeTupleCrypto({
      tenantId,
      id,
      actorId,
      objectType: existing.objectType,
      objectId: existing.objectId,
      relation: existing.relation,
      subjectType: existing.subjectType,
      subjectId: existing.subjectId,
      effect: existing.effect,
      status: nextStatus,
      version: nextVersion,
      deletedAt: nowIso,
    });

    await this.db
      .prepare(
        `UPDATE f09_rebac_tuples
         SET status = ?1, deleted_at = ?2, updated_at = ?3, version = ?4,
             audit_checksum = ?5, tuple_hmac = ?6
         WHERE tenant_id = ?7 AND id = ?8 AND deleted_at IS NULL`,
      )
      .bind(
        nextStatus,
        nowIso,
        nowIso,
        nextVersion,
        auditChecksum,
        tupleHmac,
        tenantId,
        id,
      )
      .run();

    // Immutable usage ledger: soft-delete appends a record and never removes prior entries.
    await this.appendUsageLedger(tenantId, id, 'delete_tuple', started);

    return {
      ...existing,
      status: nextStatus,
      deletedAt: nowIso,
      updatedAt: nowIso,
      version: nextVersion,
      auditChecksum,
      tupleHmac,
    };
  }

  async checkPermission(
    tenantId: string,
    input: CheckPermissionInput,
  ): Promise<RebacEvaluationResult> {
    const started = performance.now();
    const res = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, object_type, object_id, relation,
                subject_type, subject_id, effect, status, audit_checksum, tuple_hmac,
                version, created_at, updated_at, deleted_at
         FROM f09_rebac_tuples
         WHERE tenant_id = ?1 AND status = 'active' AND deleted_at IS NULL`,
      )
      .bind(tenantId)
      .all<RebacTupleRow>();

    const activeTuples = (res.results ?? []).map(mapTupleRow);
    const result = evaluateRebacPermission(tenantId, activeTuples, input);

    await this.appendUsageLedger(
      tenantId,
      result.matchedTupleIds[0] ?? null,
      result.allowed ? 'check_permission_allow' : 'check_permission_deny',
      started,
    );

    if (result.effect === 'deny') {
      await this.recordIncident(tenantId, 'EXPLICIT_DENY', 'high', {
        objectType: input.objectType,
        objectId: input.objectId,
        permission: input.permission,
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        matchedTupleIds: result.matchedTupleIds,
        reason: result.reason,
      });
    } else if (!result.allowed) {
      // Detect cross-tenant boundary probing without leaking foreign tenant data.
      const crossTenantProbe = await this.db
        .prepare(
          `SELECT id
           FROM f09_rebac_tuples
           WHERE tenant_id != ?1 AND object_type = ?2 AND object_id = ?3
             AND subject_type = ?4 AND subject_id = ?5 AND deleted_at IS NULL
           LIMIT 1`,
        )
        .bind(
          tenantId,
          input.objectType,
          input.objectId,
          input.subjectType,
          input.subjectId,
        )
        .first<{ id: string }>();

      if (crossTenantProbe) {
        await this.recordIncident(
          tenantId,
          'CROSS_TENANT_ACCESS_ATTEMPT',
          'critical',
          {
            objectType: input.objectType,
            objectId: input.objectId,
            permission: input.permission,
            subjectType: input.subjectType,
            subjectId: input.subjectId,
            reason: 'CROSS_TENANT_BOUNDARY_BLOCKED',
          },
        );
      }
    }

    return result;
  }
}
