import {
  mapScimGroupsToRebacTuples,
  type CreateScimSyncInput,
  type IdpProtocol,
  type RebacTuple,
  type ScimSyncRecord,
  type ScimSyncStatus,
  type UpdateScimSyncInput,
} from './sso_saml_oidc_scim_immutable_audit_log_schema.ts';

export class ScimSyncConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScimSyncConflictError';
  }
}

export class ScimSyncNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScimSyncNotFoundError';
  }
}

interface ScimSyncRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  idp_protocol: string;
  idp_issuer: string;
  scim_external_id: string;
  scim_groups_json: string;
  mapped_rebac_tuples_json: string;
  previous_checksum: string;
  propagation_ms: number;
  status: string;
  audit_checksum: string;
  sync_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const GENESIS_CHECKSUM = '0'.repeat(64);

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function mapRow(row: ScimSyncRow): ScimSyncRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    idpProtocol: row.idp_protocol as IdpProtocol,
    idpIssuer: row.idp_issuer,
    scimExternalId: row.scim_external_id,
    scimGroups: JSON.parse(row.scim_groups_json) as string[],
    mappedRebacTuples: JSON.parse(row.mapped_rebac_tuples_json) as RebacTuple[],
    previousChecksum: row.previous_checksum,
    propagationMs: row.propagation_ms,
    status: row.status as ScimSyncStatus,
    auditChecksum: row.audit_checksum,
    syncHmac: row.sync_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'idp_protocol',
  'idp_issuer',
  'scim_external_id',
  'scim_groups_json',
  'mapped_rebac_tuples_json',
  'previous_checksum',
  'propagation_ms',
  'status',
  'audit_checksum',
  'sync_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class ScimSyncRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('ScimSyncRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    syncId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f27_sso_usage_ledger (id, tenant_id, sync_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        syncId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  private async getLatestChecksum(tenantId: string): Promise<string> {
    const latest = await this.db
      .prepare(
        `SELECT audit_checksum FROM f27_enterprise_scim_sync
         WHERE tenant_id = ?
         ORDER BY created_at DESC, rowid DESC LIMIT 1`,
      )
      .bind(tenantId)
      .first<{ audit_checksum: string }>();
    return latest?.audit_checksum ?? GENESIS_CHECKSUM;
  }

  async create(
    tenantId: string,
    input: CreateScimSyncInput,
    idempotencyKey?: string,
  ): Promise<{ record: ScimSyncRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;
    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f27_enterprise_scim_sync
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<ScimSyncRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const previousChecksum = await this.getLatestChecksum(tenantId);
    const mappedRebacTuples = mapScimGroupsToRebacTuples(
      tenantId,
      input.scimExternalId,
      input.scimGroups,
    );
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const status: ScimSyncStatus = 'synced';
    const propagationMs = Math.max(1, Date.now() - startedAt);
    const scimGroupsJson = JSON.stringify(input.scimGroups);
    const mappedRebacTuplesJson = JSON.stringify(mappedRebacTuples);

    const payload = `${tenantId}:${id}:${input.idpProtocol}:${input.idpIssuer}:${input.scimExternalId}:${scimGroupsJson}:${mappedRebacTuplesJson}:${previousChecksum}:${status}:1`;
    const auditChecksum = await sha256Hex(payload);
    const syncHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f27_enterprise_scim_sync (${SELECT_COLS})
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.idpProtocol,
        input.idpIssuer,
        input.scimExternalId,
        scimGroupsJson,
        mappedRebacTuplesJson,
        previousChecksum,
        propagationMs,
        status,
        auditChecksum,
        syncHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs);
    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created SCIM sync record.');
    }
    return { record: created, replayed: false, latencyMs };
  }

  async list(tenantId: string, limit = 50): Promise<ScimSyncRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f27_enterprise_scim_sync
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<ScimSyncRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<ScimSyncRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f27_enterprise_scim_sync
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<ScimSyncRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateScimSyncInput,
  ): Promise<ScimSyncRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new ScimSyncNotFoundError(`SCIM sync record ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new ScimSyncConflictError(
        `Version conflict on SCIM sync record ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextGroups = input.scimGroups ?? existing.scimGroups;
    const nextTuples = mapScimGroupsToRebacTuples(tenantId, existing.scimExternalId, nextGroups);
    const nextStatus = input.status ?? existing.status;
    const previousChecksum = existing.auditChecksum;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const propagationMs = Math.max(1, Date.now() - startedAt);
    const scimGroupsJson = JSON.stringify(nextGroups);
    const mappedRebacTuplesJson = JSON.stringify(nextTuples);

    const payload = `${tenantId}:${id}:${existing.idpProtocol}:${existing.idpIssuer}:${existing.scimExternalId}:${scimGroupsJson}:${mappedRebacTuplesJson}:${previousChecksum}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const syncHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f27_enterprise_scim_sync
         SET scim_groups_json = ?, mapped_rebac_tuples_json = ?, previous_checksum = ?,
             propagation_ms = ?, status = ?, audit_checksum = ?, sync_hmac = ?,
             version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        scimGroupsJson,
        mappedRebacTuplesJson,
        previousChecksum,
        propagationMs,
        nextStatus,
        auditChecksum,
        syncHmac,
        nextVersion,
        nowIso,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new ScimSyncConflictError(`Concurrent modification detected on SCIM sync record ${id}.`);
    }
    await this.appendLedger(tenantId, id, 'update', Date.now() - startedAt);
    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new ScimSyncNotFoundError(`SCIM sync record ${id} disappeared after update.`);
    }
    return updated;
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f27_enterprise_scim_sync
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new ScimSyncNotFoundError(`SCIM sync record ${id} not found for tenant ${tenantId}.`);
    }
    await this.appendLedger(tenantId, id, 'delete', Date.now() - startedAt);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f27_sso_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
