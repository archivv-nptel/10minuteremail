/**
 * Feature R25-F08: JMAP/IMAP Edge Bridge Protocol — Live D1 Repository Adapter
 *
 * Implements:
 * - D1 persistence for `f08_jmap_imap_sessions` and immutable `f08_jmap_usage_ledger`
 * - Per-tenant idempotency replay
 * - Optimistic concurrency control (`expectedVersion` -> `JmapBridgeConflictError` 409)
 * - Soft delete preserving immutable usage ledger
 * - Strict tenant isolation on every query and mutation
 */
import type {
  BridgeCapability,
  BridgeProtocol,
  BridgeSessionRecord,
  BridgeSessionStatus,
  BridgeUsageLedgerRecord,
  CreateBridgeSessionInput,
  UpdateBridgeSessionInput,
} from './jmap_imap_edge_bridge_protocol_schema.ts';
import {
  validateCreateBridgeSessionInput,
  validateUpdateBridgeSessionInput,
} from './jmap_imap_edge_bridge_protocol_schema.ts';
import {
  deriveInitialUidValidity,
  enforceIsolateQuotas,
  signBridgeSession,
  translateJmapToImapState,
} from './jmap_imap_edge_bridge_protocol_service.ts';

export {
  validateCreateBridgeSessionInput,
  validateUpdateBridgeSessionInput,
  translateJmapToImapState,
  enforceIsolateQuotas,
  signBridgeSession,
};

export class JmapBridgeConflictError extends Error {
  readonly code = 'F08_VERSION_CONFLICT';
  readonly status = 409 as const;

  constructor(message: string) {
    super(message);
    this.name = 'JmapBridgeConflictError';
  }
}

export class JmapBridgeNotFoundError extends Error {
  readonly code = 'F08_NOT_FOUND';
  readonly status = 404 as const;

  constructor(message: string) {
    super(message);
    this.name = 'JmapBridgeNotFoundError';
  }
}

export class JmapBridgeValidationError extends Error {
  readonly code: string;
  readonly status = 400 as const;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'JmapBridgeValidationError';
    this.code = code;
  }
}

interface D1SessionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  protocol: string;
  account_id: string;
  capabilities_json: string;
  imap_uid_validity: number;
  highest_modseq: number;
  cpu_quota_ms: number;
  ram_quota_mb: number;
  status: string;
  audit_checksum: string;
  session_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface D1LedgerRow {
  id: string;
  tenant_id: string;
  session_id: string;
  action: string;
  latency_ms: number;
  created_at: string;
}

const SESSION_SELECT_COLUMNS = `
  id,
  tenant_id,
  idempotency_key,
  protocol,
  account_id,
  capabilities_json,
  imap_uid_validity,
  highest_modseq,
  cpu_quota_ms,
  ram_quota_mb,
  status,
  audit_checksum,
  session_hmac,
  version,
  created_at,
  updated_at,
  deleted_at
`.trim();

function mapSessionRow(row: D1SessionRow): BridgeSessionRecord {
  let capabilities: BridgeCapability[] = [];
  try {
    const parsed: unknown = JSON.parse(row.capabilities_json);
    if (Array.isArray(parsed)) {
      capabilities = parsed.filter(
        (item): item is BridgeCapability => typeof item === 'string',
      );
    }
  } catch {
    capabilities = [];
  }

  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    protocol: row.protocol as BridgeProtocol,
    accountId: row.account_id,
    capabilities,
    imapUidValidity: Number(row.imap_uid_validity),
    highestModseq: Number(row.highest_modseq),
    cpuQuotaMs: Number(row.cpu_quota_ms),
    ramQuotaMb: Number(row.ram_quota_mb),
    status: row.status as BridgeSessionStatus,
    auditChecksum: row.audit_checksum,
    sessionHmac: row.session_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function mapLedgerRow(row: D1LedgerRow): BridgeUsageLedgerRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    sessionId: row.session_id,
    action: row.action,
    latencyMs: Number(row.latency_ms),
    createdAt: row.created_at,
  };
}

function assertNonEmptyIdentifier(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new JmapBridgeValidationError(
      'F08_INVALID_IDENTIFIER',
      `${fieldName} must be a non-empty string.`,
    );
  }
  return trimmed;
}

export class JmapImapBridgeRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret must be a non-empty string.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    sessionId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    const ledgerId = `f08_ldg_${crypto.randomUUID()}`;
    await this.db
      .prepare(
        `INSERT INTO f08_jmap_usage_ledger
         (id, tenant_id, session_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      )
      .bind(ledgerId, tenantId, sessionId, action, latencyMs, createdAt)
      .run();
  }

  async createSession(
    tenantId: string,
    actorId: string,
    input: CreateBridgeSessionInput,
    idempotencyKey?: string,
  ): Promise<{ session: BridgeSessionRecord; replayed: boolean }> {
    const started = performance.now();
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    assertNonEmptyIdentifier(actorId, 'actorId');

    const quotaCheck = enforceIsolateQuotas(input.cpuQuotaMs, input.ramQuotaMb);
    if (!quotaCheck.ok) {
      throw new JmapBridgeValidationError(quotaCheck.code, quotaCheck.message);
    }

    const normalizedIdemKey =
      typeof idempotencyKey === 'string' && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdemKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SESSION_SELECT_COLUMNS}
           FROM f08_jmap_imap_sessions
           WHERE tenant_id = ?1 AND idempotency_key = ?2 AND deleted_at IS NULL
           LIMIT 1`,
        )
        .bind(safeTenantId, normalizedIdemKey)
        .first<D1SessionRow>();

      if (existing) {
        const latencyMs = Number((performance.now() - started).toFixed(3));
        await this.appendLedger(
          safeTenantId,
          existing.id,
          'replay',
          latencyMs,
          new Date().toISOString(),
        );
        return { session: mapSessionRow(existing), replayed: true };
      }
    }

    const id = `f08_sess_${crypto.randomUUID()}`;
    const imapUidValidity = await deriveInitialUidValidity(
      safeTenantId,
      input.accountId,
    );
    const highestModseq = 1;
    const status: BridgeSessionStatus = 'active';
    const version = 1;
    const nowIso = new Date().toISOString();

    const { auditChecksum, sessionHmac } = await signBridgeSession(
      {
        id,
        tenantId: safeTenantId,
        protocol: input.protocol,
        accountId: input.accountId,
        capabilities: input.capabilities,
        imapUidValidity,
        highestModseq,
        cpuQuotaMs: quotaCheck.cpuQuotaMs,
        ramQuotaMb: quotaCheck.ramQuotaMb,
        status,
        version,
      },
      this.signingSecret,
    );

    const capabilitiesJson = JSON.stringify(input.capabilities);

    await this.db
      .prepare(
        `INSERT INTO f08_jmap_imap_sessions
         (id, tenant_id, idempotency_key, protocol, account_id, capabilities_json,
          imap_uid_validity, highest_modseq, cpu_quota_ms, ram_quota_mb, status,
          audit_checksum, session_hmac, version, created_at, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, NULL)`,
      )
      .bind(
        id,
        safeTenantId,
        normalizedIdemKey,
        input.protocol,
        input.accountId,
        capabilitiesJson,
        imapUidValidity,
        highestModseq,
        quotaCheck.cpuQuotaMs,
        quotaCheck.ramQuotaMb,
        status,
        auditChecksum,
        sessionHmac,
        version,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Number((performance.now() - started).toFixed(3));
    await this.appendLedger(safeTenantId, id, 'create', latencyMs, nowIso);

    const session: BridgeSessionRecord = {
      id,
      tenantId: safeTenantId,
      idempotencyKey: normalizedIdemKey,
      protocol: input.protocol,
      accountId: input.accountId,
      capabilities: [...input.capabilities],
      imapUidValidity,
      highestModseq,
      cpuQuotaMs: quotaCheck.cpuQuotaMs,
      ramQuotaMb: quotaCheck.ramQuotaMb,
      status,
      auditChecksum,
      sessionHmac,
      version,
      createdAt: nowIso,
      updatedAt: nowIso,
      deletedAt: null,
    };

    return { session, replayed: false };
  }

  async listSessions(
    tenantId: string,
    limit = 50,
  ): Promise<BridgeSessionRecord[]> {
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));

    const res = await this.db
      .prepare(
        `SELECT ${SESSION_SELECT_COLUMNS}
         FROM f08_jmap_imap_sessions
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(safeTenantId, safeLimit)
      .all<D1SessionRow>();

    return (res.results ?? []).map(mapSessionRow);
  }

  async getSession(
    tenantId: string,
    id: string,
  ): Promise<BridgeSessionRecord | null> {
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    const safeId = assertNonEmptyIdentifier(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT ${SESSION_SELECT_COLUMNS}
         FROM f08_jmap_imap_sessions
         WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(safeTenantId, safeId)
      .first<D1SessionRow>();

    return row ? mapSessionRow(row) : null;
  }

  async updateSession(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateBridgeSessionInput,
  ): Promise<BridgeSessionRecord> {
    const started = performance.now();
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    assertNonEmptyIdentifier(actorId, 'actorId');
    const safeId = assertNonEmptyIdentifier(id, 'id');

    const existing = await this.getSession(safeTenantId, safeId);
    if (!existing) {
      throw new JmapBridgeNotFoundError(
        `Bridge session "${safeId}" not found for tenant "${safeTenantId}".`,
      );
    }

    if (existing.version !== input.expectedVersion) {
      throw new JmapBridgeConflictError(
        `Version conflict on session "${safeId}": expected ${String(input.expectedVersion)}, current is ${String(existing.version)}.`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextHighestModseq = input.highestModseq ?? existing.highestModseq;
    const nextCpuQuotaMs = input.cpuQuotaMs ?? existing.cpuQuotaMs;
    const nextRamQuotaMb = input.ramQuotaMb ?? existing.ramQuotaMb;

    const quotaCheck = enforceIsolateQuotas(nextCpuQuotaMs, nextRamQuotaMb);
    if (!quotaCheck.ok) {
      throw new JmapBridgeValidationError(quotaCheck.code, quotaCheck.message);
    }

    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const { auditChecksum, sessionHmac } = await signBridgeSession(
      {
        id: existing.id,
        tenantId: existing.tenantId,
        protocol: existing.protocol,
        accountId: existing.accountId,
        capabilities: existing.capabilities,
        imapUidValidity: existing.imapUidValidity,
        highestModseq: nextHighestModseq,
        cpuQuotaMs: quotaCheck.cpuQuotaMs,
        ramQuotaMb: quotaCheck.ramQuotaMb,
        status: nextStatus,
        version: nextVersion,
      },
      this.signingSecret,
    );

    const updateResult = await this.db
      .prepare(
        `UPDATE f08_jmap_imap_sessions
         SET status = ?1,
             highest_modseq = ?2,
             cpu_quota_ms = ?3,
             ram_quota_mb = ?4,
             audit_checksum = ?5,
             session_hmac = ?6,
             version = ?7,
             updated_at = ?8
         WHERE tenant_id = ?9 AND id = ?10 AND version = ?11 AND deleted_at IS NULL`,
      )
      .bind(
        nextStatus,
        nextHighestModseq,
        quotaCheck.cpuQuotaMs,
        quotaCheck.ramQuotaMb,
        auditChecksum,
        sessionHmac,
        nextVersion,
        nowIso,
        safeTenantId,
        safeId,
        input.expectedVersion,
      )
      .run();

    const changes = updateResult.meta?.changes ?? 0;
    if (changes === 0) {
      throw new JmapBridgeConflictError(
        `Concurrent update conflict on session "${safeId}" at version ${String(input.expectedVersion)}.`,
      );
    }

    const latencyMs = Number((performance.now() - started).toFixed(3));
    await this.appendLedger(safeTenantId, safeId, 'update', latencyMs, nowIso);

    return {
      ...existing,
      status: nextStatus,
      highestModseq: nextHighestModseq,
      cpuQuotaMs: quotaCheck.cpuQuotaMs,
      ramQuotaMb: quotaCheck.ramQuotaMb,
      auditChecksum,
      sessionHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteSession(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<boolean> {
    const started = performance.now();
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    assertNonEmptyIdentifier(actorId, 'actorId');
    const safeId = assertNonEmptyIdentifier(id, 'id');

    const nowIso = new Date().toISOString();
    const deleteResult = await this.db
      .prepare(
        `UPDATE f08_jmap_imap_sessions
         SET deleted_at = ?1, updated_at = ?2
         WHERE tenant_id = ?3 AND id = ?4 AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, safeTenantId, safeId)
      .run();

    const changes = deleteResult.meta?.changes ?? 0;
    if (changes === 0) {
      return false;
    }

    // Immutable ledger: never delete ledger rows; append delete audit event
    const latencyMs = Number((performance.now() - started).toFixed(3));
    await this.appendLedger(safeTenantId, safeId, 'delete', latencyMs, nowIso);
    return true;
  }

  async listLedgerEntries(
    tenantId: string,
    sessionId?: string,
  ): Promise<BridgeUsageLedgerRecord[]> {
    const safeTenantId = assertNonEmptyIdentifier(tenantId, 'tenantId');
    if (sessionId !== undefined) {
      const safeSessionId = assertNonEmptyIdentifier(sessionId, 'sessionId');
      const res = await this.db
        .prepare(
          `SELECT id, tenant_id, session_id, action, latency_ms, created_at
           FROM f08_jmap_usage_ledger
           WHERE tenant_id = ?1 AND session_id = ?2
           ORDER BY created_at ASC`,
        )
        .bind(safeTenantId, safeSessionId)
        .all<D1LedgerRow>();
      return (res.results ?? []).map(mapLedgerRow);
    }

    const res = await this.db
      .prepare(
        `SELECT id, tenant_id, session_id, action, latency_ms, created_at
         FROM f08_jmap_usage_ledger
         WHERE tenant_id = ?1
         ORDER BY created_at ASC`,
      )
      .bind(safeTenantId)
      .all<D1LedgerRow>();
    return (res.results ?? []).map(mapLedgerRow);
  }
}
