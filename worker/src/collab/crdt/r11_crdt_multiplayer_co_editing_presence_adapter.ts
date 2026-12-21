import {
  mergeStateVectors,
  validateCreateCrdtSnapshotInput,
  validateUpdateCrdtSnapshotInput,
  type CrdtSnapshotRecord,
  type CrdtStatus,
  type CreateCrdtSnapshotInput,
  type PresenceEditor,
  type UpdateCrdtSnapshotInput,
} from './r11_crdt_multiplayer_co_editing_presence_schema.ts';

export class CrdtSnapshotConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CrdtSnapshotConflictError';
  }
}

export class CrdtSnapshotNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CrdtSnapshotNotFoundError';
  }
}

interface CrdtSnapshotRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  document_key: string;
  state_vector_json: string;
  snapshot_payload_json: string;
  presence_roster_json: string;
  active_editor_count: number;
  propagation_p95_ms: number;
  status: string;
  audit_checksum: string;
  snapshot_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface CountRow {
  cnt: number;
}

const DEFAULT_PROPAGATION_P95_MS = 12.0;

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'document_key',
  'state_vector_json',
  'snapshot_payload_json',
  'presence_roster_json',
  'active_editor_count',
  'propagation_p95_ms',
  'status',
  'audit_checksum',
  'snapshot_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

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

function mapRow(row: CrdtSnapshotRow): CrdtSnapshotRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    documentKey: row.document_key,
    stateVector: JSON.parse(row.state_vector_json) as Record<string, number>,
    snapshotPayload: JSON.parse(row.snapshot_payload_json) as Record<string, string>,
    presenceRoster: JSON.parse(row.presence_roster_json) as PresenceEditor[],
    activeEditorCount: row.active_editor_count,
    propagationP95Ms: row.propagation_p95_ms,
    status: row.status as CrdtStatus,
    auditChecksum: row.audit_checksum,
    snapshotHmac: row.snapshot_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class CrdtSnapshotRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    snapshotId: string | null,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    await this.db
      .prepare(
        'INSERT INTO f22_crdt_usage_ledger (id, tenant_id, snapshot_id, action, latency_ms, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      )
      .bind(crypto.randomUUID(), tenantId, snapshotId, action, latencyMs, createdAt)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateCrdtSnapshotInput,
    idempotencyKey?: string,
  ): Promise<{ record: CrdtSnapshotRecord; replayed: boolean; latencyMs: number }> {
    const checked = validateCreateCrdtSnapshotInput(input);
    if (!checked.ok) throw new TypeError(checked.message);
    input = checked.value;
    const startedAt = Date.now();
    const normKey =
      idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f22_collab_crdt_snapshots WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<CrdtSnapshotRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs, new Date().toISOString());
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const stateVector: Record<string, number> = input.stateVector ? { ...input.stateVector } : {};
    const snapshotPayload: Record<string, string> = input.snapshotPayload
      ? { ...input.snapshotPayload }
      : {};
    const presenceRoster: PresenceEditor[] = input.presenceRoster
      ? input.presenceRoster.map((editor) => ({ ...editor }))
      : [];
    const activeEditorCount = presenceRoster.length;
    const propagationP95Ms = input.propagationP95Ms ?? DEFAULT_PROPAGATION_P95_MS;
    const status: CrdtStatus = 'active';
    const stateVectorJson = JSON.stringify(stateVector);
    const snapshotPayloadJson = JSON.stringify(snapshotPayload);
    const presenceRosterJson = JSON.stringify(presenceRoster);

    const canonical = JSON.stringify({
      id,
      tenantId,
      documentKey: input.documentKey,
      stateVector,
      snapshotPayload,
      presenceRoster,
      activeEditorCount,
      propagationP95Ms,
      status,
      version: 1,
    });

    const [auditChecksum, snapshotHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:1:${canonical}`),
    ]);

    await this.db
      .prepare(
        `INSERT INTO f22_collab_crdt_snapshots (${SELECT_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.documentKey,
        stateVectorJson,
        snapshotPayloadJson,
        presenceRosterJson,
        activeEditorCount,
        propagationP95Ms,
        status,
        auditChecksum,
        snapshotHmac,
        1,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs, nowIso);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: normKey,
        documentKey: input.documentKey,
        stateVector,
        snapshotPayload,
        presenceRoster,
        activeEditorCount,
        propagationP95Ms,
        status,
        auditChecksum,
        snapshotHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<CrdtSnapshotRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f22_collab_crdt_snapshots WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<CrdtSnapshotRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<CrdtSnapshotRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f22_collab_crdt_snapshots WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<CrdtSnapshotRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateCrdtSnapshotInput,
  ): Promise<CrdtSnapshotRecord> {
    const checked = validateUpdateCrdtSnapshotInput(input);
    if (!checked.ok) throw new TypeError(checked.message);
    input = checked.value;
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new CrdtSnapshotNotFoundError(`CRDT snapshot '${id}' not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new CrdtSnapshotConflictError(
        `Version conflict for '${id}': expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextStateVector = input.deltaStateVector
      ? mergeStateVectors(existing.stateVector, input.deltaStateVector)
      : { ...existing.stateVector };
    const nextSnapshotPayload = input.deltaPayload
      ? { ...existing.snapshotPayload, ...input.deltaPayload }
      : { ...existing.snapshotPayload };
    const nextPresenceRoster = input.presenceRoster
      ? input.presenceRoster.map((editor) => ({ ...editor }))
      : existing.presenceRoster.map((editor) => ({ ...editor }));
    const nextActiveEditorCount = nextPresenceRoster.length;
    const nextPropagationP95Ms = input.propagationP95Ms ?? existing.propagationP95Ms;
    const nextStatus = input.status ?? existing.status;
    const snapshot = validateCreateCrdtSnapshotInput({
      documentKey: existing.documentKey,
      stateVector: nextStateVector,
      snapshotPayload: nextSnapshotPayload,
      presenceRoster: nextPresenceRoster,
      propagationP95Ms: nextPropagationP95Ms,
    });
    if (!snapshot.ok) throw new TypeError(snapshot.message);
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const canonical = JSON.stringify({
      id,
      tenantId,
      documentKey: existing.documentKey,
      stateVector: nextStateVector,
      snapshotPayload: nextSnapshotPayload,
      presenceRoster: nextPresenceRoster,
      activeEditorCount: nextActiveEditorCount,
      propagationP95Ms: nextPropagationP95Ms,
      status: nextStatus,
      version: nextVersion,
    });

    const [auditChecksum, snapshotHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${nextVersion}:${canonical}`),
    ]);

    const res = await this.db
      .prepare(
        `UPDATE f22_collab_crdt_snapshots
         SET state_vector_json = ?, snapshot_payload_json = ?, presence_roster_json = ?,
             active_editor_count = ?, propagation_p95_ms = ?, status = ?,
             audit_checksum = ?, snapshot_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextStateVector),
        JSON.stringify(nextSnapshotPayload),
        JSON.stringify(nextPresenceRoster),
        nextActiveEditorCount,
        nextPropagationP95Ms,
        nextStatus,
        auditChecksum,
        snapshotHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if (res.meta.changes === 0) {
      throw new CrdtSnapshotConflictError(`Concurrent modification detected for '${id}'.`);
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'update', latencyMs, nowIso);

    return {
      ...existing,
      stateVector: nextStateVector,
      snapshotPayload: nextSnapshotPayload,
      presenceRoster: nextPresenceRoster,
      activeEditorCount: nextActiveEditorCount,
      propagationP95Ms: nextPropagationP95Ms,
      status: nextStatus,
      auditChecksum,
      snapshotHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        'UPDATE f22_collab_crdt_snapshots SET deleted_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL',
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if (res.meta.changes === 0) {
      throw new CrdtSnapshotNotFoundError(`CRDT snapshot '${id}' not found.`);
    }
    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'soft_delete', latencyMs, nowIso);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f22_crdt_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<CountRow>();
    return Number(row?.cnt ?? 0);
  }
}
