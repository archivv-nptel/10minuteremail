import {
  evaluateBreachMismatch,
  normalizeDomain,
  type BreachAlertRecord,
  type BreachAlertStatus,
  type BreachRadarUsageSummary,
  type BreachSeverity,
  type CreateBreachAlertInput,
  type UpdateBreachAlertInput,
} from './leak_attribution_alias_breach_radar_schema.ts';

export class BreachAlertNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BreachAlertNotFoundError';
  }
}

export class BreachAlertConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BreachAlertConflictError';
  }
}

interface BreachAlertRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  alias_address: string;
  bound_domain: string;
  observed_sender_domain: string;
  dkim_org_domain: string | null;
  mismatch_detected: number;
  severity: string;
  killed_at: string | null;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface UsageRow {
  tenant_id: string;
  total_scans: number;
  total_leaks_flagged: number;
  updated_at: string;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

function mapRow(row: BreachAlertRow): BreachAlertRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    aliasAddress: row.alias_address,
    boundDomain: row.bound_domain,
    observedSenderDomain: row.observed_sender_domain,
    dkimOrgDomain: row.dkim_org_domain,
    mismatchDetected: Number(row.mismatch_detected) === 1,
    severity: row.severity as BreachSeverity,
    killedAt: row.killed_at,
    status: row.status as BreachAlertStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class BreachRadarRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  private nowIso(): string {
    return new Date(this.now()).toISOString();
  }

  private async incrementUsage(
    tenantId: string,
    leaksFlaggedDelta: number,
    updatedAt: string,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f43_usage (tenant_id, total_scans, total_leaks_flagged, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_scans = total_scans + 1,
           total_leaks_flagged = total_leaks_flagged + excluded.total_leaks_flagged,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, leaksFlaggedDelta, updatedAt)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateBreachAlertInput,
  ): Promise<{ record: BreachAlertRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f43_breach_alerts
         WHERE tenant_id = ? AND idempotency_key = ?`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<BreachAlertRow>();

    if (existing) {
      return { record: mapRow(existing), replayed: true };
    }

    const id = crypto.randomUUID();
    const nowIso = this.nowIso();
    const aliasAddress = input.aliasAddress.trim().toLowerCase();
    const boundDomain = normalizeDomain(input.boundDomain);
    const observedSenderDomain = normalizeDomain(input.observedSenderDomain);
    const dkimOrgDomain =
      input.dkimOrgDomain === undefined || input.dkimOrgDomain === null
        ? null
        : normalizeDomain(input.dkimOrgDomain) || null;

    const evaluation = evaluateBreachMismatch(boundDomain, observedSenderDomain, dkimOrgDomain);

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        aliasAddress,
        boundDomain,
        observedSenderDomain,
        dkimOrgDomain,
        mismatchDetected: evaluation.mismatchDetected,
        severity: evaluation.severity,
        killedAt: null,
        status: evaluation.status,
        version: 1,
      }),
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f43_breach_alerts (
          id, tenant_id, idempotency_key, alias_address, bound_domain,
          observed_sender_domain, dkim_org_domain, mismatch_detected,
          severity, killed_at, status, version, audit_checksum,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 1, ?, ?, ?)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        aliasAddress,
        boundDomain,
        observedSenderDomain,
        dkimOrgDomain,
        evaluation.mismatchDetected ? 1 : 0,
        evaluation.severity,
        evaluation.status,
        auditChecksum,
        nowIso,
        nowIso,
      )
      .run();

    await this.incrementUsage(tenantId, evaluation.mismatchDetected ? 1 : 0, nowIso);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        aliasAddress,
        boundDomain,
        observedSenderDomain,
        dkimOrgDomain,
        mismatchDetected: evaluation.mismatchDetected,
        severity: evaluation.severity,
        killedAt: null,
        status: evaluation.status,
        version: 1,
        auditChecksum,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
    };
  }

  async list(tenantId: string, limit = 50): Promise<BreachAlertRecord[]> {
    const safeLimit = Math.max(1, Math.min(Math.floor(limit), 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f43_breach_alerts
         WHERE tenant_id = ?
         ORDER BY updated_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<BreachAlertRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<BreachAlertRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f43_breach_alerts
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .first<BreachAlertRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateBreachAlertInput,
  ): Promise<BreachAlertRecord> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new BreachAlertNotFoundError(`Breach alert ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new BreachAlertConflictError(
        `Version conflict for breach alert ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const domainChanged =
      input.observedSenderDomain !== undefined || input.dkimOrgDomain !== undefined;

    const nextObservedSenderDomain =
      input.observedSenderDomain !== undefined
        ? normalizeDomain(input.observedSenderDomain)
        : existing.observedSenderDomain;

    const nextDkimOrgDomain =
      input.dkimOrgDomain !== undefined
        ? input.dkimOrgDomain === null
          ? null
          : normalizeDomain(input.dkimOrgDomain) || null
        : existing.dkimOrgDomain;

    const evaluation = evaluateBreachMismatch(
      existing.boundDomain,
      nextObservedSenderDomain,
      nextDkimOrgDomain,
    );

    const nextMismatchDetected = domainChanged
      ? evaluation.mismatchDetected
      : existing.mismatchDetected;
    const nextSeverity: BreachSeverity =
      input.severity ?? (domainChanged ? evaluation.severity : existing.severity);
    const nextStatus: BreachAlertStatus =
      input.status ?? (domainChanged ? evaluation.status : existing.status);

    const nowIso = this.nowIso();
    const nextKilledAt =
      nextStatus === 'killed' && existing.killedAt === null ? nowIso : existing.killedAt;
    const nextVersion = existing.version + 1;

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: existing.idempotencyKey,
        aliasAddress: existing.aliasAddress,
        boundDomain: existing.boundDomain,
        observedSenderDomain: nextObservedSenderDomain,
        dkimOrgDomain: nextDkimOrgDomain,
        mismatchDetected: nextMismatchDetected,
        severity: nextSeverity,
        killedAt: nextKilledAt,
        status: nextStatus,
        version: nextVersion,
      }),
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f43_breach_alerts
         SET observed_sender_domain = ?, dkim_org_domain = ?, mismatch_detected = ?,
             severity = ?, killed_at = ?, status = ?, version = ?,
             audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`,
      )
      .bind(
        nextObservedSenderDomain,
        nextDkimOrgDomain,
        nextMismatchDetected ? 1 : 0,
        nextSeverity,
        nextKilledAt,
        nextStatus,
        nextVersion,
        auditChecksum,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BreachAlertConflictError(
        `Concurrent modification detected for breach alert ${id}.`,
      );
    }

    return {
      ...existing,
      observedSenderDomain: nextObservedSenderDomain,
      dkimOrgDomain: nextDkimOrgDomain,
      mismatchDetected: nextMismatchDetected,
      severity: nextSeverity,
      killedAt: nextKilledAt,
      status: nextStatus,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
    };
  }

  async killAlias(tenantId: string, id: string): Promise<BreachAlertRecord> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new BreachAlertNotFoundError(`Breach alert ${id} not found.`);
    }

    const nowIso = this.nowIso();
    const nextVersion = existing.version + 1;
    const nextKilledAt = nowIso;
    const nextStatus: BreachAlertStatus = 'killed';

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: existing.idempotencyKey,
        aliasAddress: existing.aliasAddress,
        boundDomain: existing.boundDomain,
        observedSenderDomain: existing.observedSenderDomain,
        dkimOrgDomain: existing.dkimOrgDomain,
        mismatchDetected: existing.mismatchDetected,
        severity: existing.severity,
        killedAt: nextKilledAt,
        status: nextStatus,
        version: nextVersion,
      }),
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f43_breach_alerts
         SET status = 'killed', killed_at = ?, version = ?,
             audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`,
      )
      .bind(nextKilledAt, nextVersion, auditChecksum, nowIso, tenantId, id, existing.version)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BreachAlertConflictError(
        `Concurrent modification detected while killing alias for breach alert ${id}.`,
      );
    }

    return {
      ...existing,
      status: nextStatus,
      killedAt: nextKilledAt,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(
        `DELETE FROM prod_r25_f43_breach_alerts
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BreachAlertNotFoundError(`Breach alert ${id} not found.`);
    }
  }

  async getUsage(tenantId: string): Promise<BreachRadarUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_scans, total_leaks_flagged, updated_at
         FROM prod_r25_f43_usage
         WHERE tenant_id = ?`,
      )
      .bind(tenantId)
      .first<UsageRow>();

    if (!row) {
      return {
        tenantId,
        totalScans: 0,
        totalLeaksFlagged: 0,
        updatedAt: this.nowIso(),
      };
    }

    return {
      tenantId: row.tenant_id,
      totalScans: Number(row.total_scans),
      totalLeaksFlagged: Number(row.total_leaks_flagged),
      updatedAt: row.updated_at,
    };
  }
}
