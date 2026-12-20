import {
  mergeOfflineMutations,
  type CreatePwaSyncCursorInput,
  type OfflineMutation,
  type PwaSyncCursorRecord,
  type SyncCursorStatus,
  type UpdatePwaSyncCursorInput,
} from './offline_first_responsive_pwa_push_alerts_schema.ts';

export class PwaSyncCursorConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PwaSyncCursorConflictError';
  }
}

export class PwaSyncCursorNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PwaSyncCursorNotFoundError';
  }
}

interface PwaSyncCursorRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  device_id: string;
  sync_cursor: number;
  pending_mutations_json: string;
  push_endpoint_hash: string;
  lighthouse_pwa_score: number;
  status: string;
  audit_checksum: string;
  cursor_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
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

function mapRow(row: PwaSyncCursorRow): PwaSyncCursorRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    deviceId: row.device_id,
    syncCursor: Number(row.sync_cursor),
    pendingMutations: JSON.parse(row.pending_mutations_json) as OfflineMutation[],
    pushEndpointHash: row.push_endpoint_hash,
    lighthousePwaScore: Number(row.lighthouse_pwa_score),
    status: row.status as SyncCursorStatus,
    auditChecksum: row.audit_checksum,
    cursorHmac: row.cursor_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class PwaSyncCursorRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(
    tenantId: string,
    resourceId: string,
    eventType: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f34_pwa_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        resourceId,
        eventType,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreatePwaSyncCursorInput,
    idempotencyKey?: string,
  ): Promise<{ record: PwaSyncCursorRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f34_mobile_sync_cursors
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<PwaSyncCursorRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const syncCursor = input.syncCursor ?? 0;
    const pendingMutations = mergeOfflineMutations([], input.pendingMutations);
    const pushEndpointHash = await sha256Hex(input.pushEndpointUrl);
    const lighthousePwaScore = input.lighthousePwaScore ?? 98;
    const status: SyncCursorStatus = pendingMutations.length > 0 ? 'offline_queued' : 'synced';
    const checksumPayload = JSON.stringify({
      id,
      tenantId,
      deviceId: input.deviceId,
      syncCursor,
      pendingMutations,
      pushEndpointHash,
      lighthousePwaScore,
      status,
      version: 1,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const cursorHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f34_mobile_sync_cursors (
          id, tenant_id, idempotency_key, device_id, sync_cursor, pending_mutations_json,
          push_endpoint_hash, lighthouse_pwa_score, status, audit_checksum, cursor_hmac,
          version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.deviceId,
        syncCursor,
        JSON.stringify(pendingMutations),
        pushEndpointHash,
        lighthousePwaScore,
        status,
        auditChecksum,
        cursorHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - started);
    await this.logUsage(tenantId, id, 'create', latencyMs);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: idempotencyKey ?? null,
        deviceId: input.deviceId,
        syncCursor,
        pendingMutations,
        pushEndpointHash,
        lighthousePwaScore,
        status,
        auditChecksum,
        cursorHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<PwaSyncCursorRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f34_mobile_sync_cursors
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<PwaSyncCursorRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<PwaSyncCursorRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f34_mobile_sync_cursors
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<PwaSyncCursorRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdatePwaSyncCursorInput,
  ): Promise<PwaSyncCursorRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new PwaSyncCursorNotFoundError(`Sync cursor ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new PwaSyncCursorConflictError(
        `Version conflict for sync cursor ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextSyncCursor = input.syncCursor ?? existing.syncCursor;
    const nextMutations = input.pendingMutations
      ? mergeOfflineMutations(existing.pendingMutations, input.pendingMutations)
      : existing.pendingMutations;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        deviceId: existing.deviceId,
        syncCursor: nextSyncCursor,
        pendingMutations: nextMutations,
        pushEndpointHash: existing.pushEndpointHash,
        lighthousePwaScore: existing.lighthousePwaScore,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const cursorHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f34_mobile_sync_cursors
         SET sync_cursor = ?, pending_mutations_json = ?, status = ?,
             audit_checksum = ?, cursor_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextSyncCursor,
        JSON.stringify(nextMutations),
        nextStatus,
        auditChecksum,
        cursorHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new PwaSyncCursorConflictError(`Concurrent modification detected for sync cursor ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      syncCursor: nextSyncCursor,
      pendingMutations: nextMutations,
      status: nextStatus,
      auditChecksum,
      cursorHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f34_mobile_sync_cursors
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new PwaSyncCursorNotFoundError(`Sync cursor ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f34_pwa_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
