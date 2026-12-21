import type {
  BackupManifest,
  CreatePartitionInput,
  PartitionStatus,
  StoragePartitionRecord,
  StorageTier,
  UpdatePartitionInput,
} from './postgres_object_store_partitioning_backup_schema.ts';
import {
  buildPartitionKey,
  computeTenantShardBucket,
  DEFAULT_RETENTION_DAYS,
  DEFAULT_SHARD_COUNT,
  DEFAULT_STORAGE_TIER,
} from './postgres_object_store_partitioning_backup_schema.ts';

interface StoragePartitionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  partition_key: string;
  shard_bucket: number;
  time_window_start: string;
  time_window_end: string;
  storage_tier: string;
  retention_days: number;
  backup_manifest_json: string;
  backup_checksum_sha256: string;
  status: string;
  audit_checksum: string;
  partition_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;

export class StoragePartitionConflictError extends Error {
  readonly statusCode: number = 409;

  constructor(message: string) {
    super(message);
    this.name = 'StoragePartitionConflictError';
  }
}

export class StoragePartitionNotFoundError extends Error {
  readonly statusCode: number = 404;

  constructor(message: string) {
    super(message);
    this.name = 'StoragePartitionNotFoundError';
  }
}

function bytesToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function sha256Hex(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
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
  return bytesToHex(signature);
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function mapRowToRecord(row: StoragePartitionRow): StoragePartitionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    partitionKey: row.partition_key,
    shardBucket: Number(row.shard_bucket),
    timeWindowStart: row.time_window_start,
    timeWindowEnd: row.time_window_end,
    storageTier: row.storage_tier as StorageTier,
    retentionDays: Number(row.retention_days),
    backupManifestJson: row.backup_manifest_json,
    backupChecksumSha256: row.backup_checksum_sha256,
    status: row.status as PartitionStatus,
    auditChecksum: row.audit_checksum,
    partitionHmac: row.partition_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function buildHmacCanonicalPayload(fields: {
  id: string;
  tenantId: string;
  partitionKey: string;
  shardBucket: number;
  timeWindowStart: string;
  timeWindowEnd: string;
  storageTier: StorageTier;
  retentionDays: number;
  backupChecksumSha256: string;
  status: PartitionStatus;
  auditChecksum: string;
  version: number;
  updatedAt: string;
  deletedAt: string | null;
}): string {
  return [
    fields.id,
    fields.tenantId,
    fields.partitionKey,
    String(fields.shardBucket),
    fields.timeWindowStart,
    fields.timeWindowEnd,
    fields.storageTier,
    String(fields.retentionDays),
    fields.backupChecksumSha256,
    fields.status,
    fields.auditChecksum,
    String(fields.version),
    fields.updatedAt,
    fields.deletedAt ?? '',
  ].join('|');
}

function assertNonEmptyString(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return trimmed;
}

export class StoragePartitionRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = assertNonEmptyString(signingSecret, 'signingSecret');
  }

  private async appendUsageLedger(
    tenantId: string,
    partitionId: string | null,
    action: string,
    startedAtMs: number,
    createdAt: string,
  ): Promise<void> {
    const latencyMs = Math.max(0, Date.now() - startedAtMs);
    await this.db
      .prepare(
        `INSERT INTO f17_storage_usage_ledger (
          id, tenant_id, partition_id, action, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        partitionId,
        action,
        latencyMs,
        createdAt,
      )
      .run();
  }

  private async mutateWithUsage(
    mutation: D1PreparedStatement,
    tenantId: string,
    partitionId: string,
    action: string,
    startedAtMs: number,
    createdAt: string,
  ): Promise<number> {
    const ledger = this.db.prepare(
      `INSERT INTO f17_storage_usage_ledger (id, tenant_id, partition_id, action, latency_ms, created_at)
       SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
    ).bind(crypto.randomUUID(), tenantId, partitionId, action, Math.max(0, Date.now() - startedAtMs), createdAt);
    const result = await this.db.batch([mutation, ledger]);
    const changed = result[0]?.meta?.changes;
    if (result.length !== 2 || result.some(row => !row.success) ||
        (changed !== 0 && changed !== 1) || changed !== result[1]?.meta?.changes) {
      throw new Error('Storage catalog write and usage ledger were not confirmed.');
    }
    return changed;
  }

  async verifyPartitionHmac(record: StoragePartitionRecord): Promise<boolean> {
    const payload = buildHmacCanonicalPayload({
      id: record.id,
      tenantId: record.tenantId,
      partitionKey: record.partitionKey,
      shardBucket: record.shardBucket,
      timeWindowStart: record.timeWindowStart,
      timeWindowEnd: record.timeWindowEnd,
      storageTier: record.storageTier,
      retentionDays: record.retentionDays,
      backupChecksumSha256: record.backupChecksumSha256,
      status: record.status,
      auditChecksum: record.auditChecksum,
      version: record.version,
      updatedAt: record.updatedAt,
      deletedAt: record.deletedAt,
    });
    const expectedHmac = await hmacSha256Hex(this.signingSecret, payload);
    return constantTimeHexEqual(expectedHmac, record.partitionHmac);
  }

  async createPartition(
    tenantId: string,
    actorId: string,
    input: CreatePartitionInput,
    idempotencyKey?: string,
  ): Promise<StoragePartitionRecord> {
    const startedAtMs = Date.now();
    const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = assertNonEmptyString(actorId, 'actorId');
    const normalizedIdempotencyKey =
      idempotencyKey !== undefined && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdempotencyKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f17_storage_partition_catalog
           WHERE tenant_id = ? AND idempotency_key = ?
           LIMIT 1`,
        )
        .bind(normalizedTenantId, normalizedIdempotencyKey)
        .first<StoragePartitionRow>();

      if (existing) {
        const record = mapRowToRecord(existing);
        await this.appendUsageLedger(
          normalizedTenantId,
          record.id,
          'create_idempotent_replay',
          startedAtMs,
          new Date().toISOString(),
        );
        return record;
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const storageTier: StorageTier = input.storageTier ?? DEFAULT_STORAGE_TIER;
    const retentionDays = input.retentionDays ?? DEFAULT_RETENTION_DAYS;
    const shardCount = input.shardCount ?? DEFAULT_SHARD_COUNT;
    const objectKeys = input.objectKeys ? [...input.objectKeys] : [];
    const status: PartitionStatus = 'active';
    const version = 1;

    const shardBucket = await computeTenantShardBucket(
      normalizedTenantId,
      shardCount,
    );
    const partitionKey = buildPartitionKey(shardBucket, input.timeWindowStart);

    const backupManifest: BackupManifest = {
      schemaVersion: '1.0',
      tenantId: normalizedTenantId,
      partitionKey,
      shardBucket,
      timeWindowStart: input.timeWindowStart,
      timeWindowEnd: input.timeWindowEnd,
      storageTier,
      retentionDays,
      objectKeys,
      objectCount: objectKeys.length,
      generatedAt: now,
    };

    const backupManifestJson = JSON.stringify(backupManifest);
    const backupChecksumSha256 = await sha256Hex(backupManifestJson);

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'create',
        actorId: normalizedActorId,
        id,
        tenantId: normalizedTenantId,
        partitionKey,
        shardBucket,
        timeWindowStart: input.timeWindowStart,
        timeWindowEnd: input.timeWindowEnd,
        storageTier,
        retentionDays,
        backupChecksumSha256,
        status,
        version,
        timestamp: now,
      }),
    );

    const partitionHmac = await hmacSha256Hex(
      this.signingSecret,
      buildHmacCanonicalPayload({
        id,
        tenantId: normalizedTenantId,
        partitionKey,
        shardBucket,
        timeWindowStart: input.timeWindowStart,
        timeWindowEnd: input.timeWindowEnd,
        storageTier,
        retentionDays,
        backupChecksumSha256,
        status,
        auditChecksum,
        version,
        updatedAt: now,
        deletedAt: null,
      }),
    );

    try {
      const insert = this.db
        .prepare(
          `INSERT INTO f17_storage_partition_catalog (
            id,
            tenant_id,
            idempotency_key,
            partition_key,
            shard_bucket,
            time_window_start,
            time_window_end,
            storage_tier,
            retention_days,
            backup_manifest_json,
            backup_checksum_sha256,
            status,
            audit_checksum,
            partition_hmac,
            version,
            created_at,
            updated_at,
            deleted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        )
        .bind(
          id,
          normalizedTenantId,
          normalizedIdempotencyKey,
          partitionKey,
          shardBucket,
          input.timeWindowStart,
          input.timeWindowEnd,
          storageTier,
          retentionDays,
          backupManifestJson,
          backupChecksumSha256,
          status,
          auditChecksum,
          partitionHmac,
          version,
          now,
          now,
        );
      if (await this.mutateWithUsage(insert, normalizedTenantId, id, 'create', startedAtMs, now) !== 1) {
        throw new Error('Storage catalog insert did not write a partition.');
      }
    } catch (error) {
      if (normalizedIdempotencyKey !== null) {
        const raced = await this.db
          .prepare(
            `SELECT * FROM f17_storage_partition_catalog
             WHERE tenant_id = ? AND idempotency_key = ?
             LIMIT 1`,
          )
          .bind(normalizedTenantId, normalizedIdempotencyKey)
          .first<StoragePartitionRow>();
        if (raced) {
          const record = mapRowToRecord(raced);
          await this.appendUsageLedger(
            normalizedTenantId,
            record.id,
            'create_idempotent_replay',
            startedAtMs,
            new Date().toISOString(),
          );
          return record;
        }
      }
      throw error;
    }

    return {
      id,
      tenantId: normalizedTenantId,
      idempotencyKey: normalizedIdempotencyKey,
      partitionKey,
      shardBucket,
      timeWindowStart: input.timeWindowStart,
      timeWindowEnd: input.timeWindowEnd,
      storageTier,
      retentionDays,
      backupManifestJson,
      backupChecksumSha256,
      status,
      auditChecksum,
      partitionHmac,
      version,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    };
  }

  async listPartitions(
    tenantId: string,
    limit: number = DEFAULT_LIST_LIMIT,
  ): Promise<StoragePartitionRecord[]> {
    const startedAtMs = Date.now();
    const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId');
    const safeLimit = Math.min(
      MAX_LIST_LIMIT,
      Math.max(1, Math.trunc(Number.isFinite(limit) ? limit : DEFAULT_LIST_LIMIT)),
    );

    const result = await this.db
      .prepare(
        `SELECT * FROM f17_storage_partition_catalog
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(normalizedTenantId, safeLimit)
      .all<StoragePartitionRow>();

    await this.appendUsageLedger(
      normalizedTenantId,
      null,
      'list',
      startedAtMs,
      new Date().toISOString(),
    );

    return (result.results ?? []).map(mapRowToRecord);
  }

  async getPartition(
    tenantId: string,
    id: string,
  ): Promise<StoragePartitionRecord | null> {
    const startedAtMs = Date.now();
    const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId');
    const normalizedId = assertNonEmptyString(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT * FROM f17_storage_partition_catalog
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedTenantId, normalizedId)
      .first<StoragePartitionRow>();

    await this.appendUsageLedger(
      normalizedTenantId,
      row ? normalizedId : null,
      'get',
      startedAtMs,
      new Date().toISOString(),
    );

    return row ? mapRowToRecord(row) : null;
  }

  async updatePartition(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdatePartitionInput,
  ): Promise<StoragePartitionRecord> {
    const startedAtMs = Date.now();
    const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = assertNonEmptyString(actorId, 'actorId');
    const normalizedId = assertNonEmptyString(id, 'id');

    const existingRow = await this.db
      .prepare(
        `SELECT * FROM f17_storage_partition_catalog
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedTenantId, normalizedId)
      .first<StoragePartitionRow>();

    if (!existingRow) {
      throw new StoragePartitionNotFoundError(
        `storage partition ${normalizedId} not found for tenant ${normalizedTenantId}`,
      );
    }

    const existing = mapRowToRecord(existingRow);
    if (existing.version !== input.expectedVersion) {
      throw new StoragePartitionConflictError(
        `version conflict for partition ${normalizedId}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const now = new Date().toISOString();
    const nextStorageTier: StorageTier =
      input.storageTier ?? existing.storageTier;
    const nextRetentionDays = input.retentionDays ?? existing.retentionDays;
    const nextStatus: PartitionStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;

    const nextAuditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'update',
        actorId: normalizedActorId,
        previousAuditChecksum: existing.auditChecksum,
        id: existing.id,
        tenantId: existing.tenantId,
        storageTier: nextStorageTier,
        retentionDays: nextRetentionDays,
        status: nextStatus,
        version: nextVersion,
        timestamp: now,
      }),
    );

    const nextPartitionHmac = await hmacSha256Hex(
      this.signingSecret,
      buildHmacCanonicalPayload({
        id: existing.id,
        tenantId: existing.tenantId,
        partitionKey: existing.partitionKey,
        shardBucket: existing.shardBucket,
        timeWindowStart: existing.timeWindowStart,
        timeWindowEnd: existing.timeWindowEnd,
        storageTier: nextStorageTier,
        retentionDays: nextRetentionDays,
        backupChecksumSha256: existing.backupChecksumSha256,
        status: nextStatus,
        auditChecksum: nextAuditChecksum,
        version: nextVersion,
        updatedAt: now,
        deletedAt: null,
      }),
    );

    const update = this.db
      .prepare(
        `UPDATE f17_storage_partition_catalog
         SET storage_tier = ?,
             retention_days = ?,
             status = ?,
             audit_checksum = ?,
             partition_hmac = ?,
             version = ?,
             updated_at = ?
         WHERE tenant_id = ?
           AND id = ?
           AND version = ?
           AND deleted_at IS NULL`,
      )
      .bind(
        nextStorageTier,
        nextRetentionDays,
        nextStatus,
        nextAuditChecksum,
        nextPartitionHmac,
        nextVersion,
        now,
        normalizedTenantId,
        normalizedId,
        input.expectedVersion,
      );

    const changedRows = await this.mutateWithUsage(update, normalizedTenantId, normalizedId, 'update', startedAtMs, now);
    if (changedRows === 0) {
      throw new StoragePartitionConflictError(
        `concurrent modification detected for partition ${normalizedId}`,
      );
    }

    return {
      ...existing,
      storageTier: nextStorageTier,
      retentionDays: nextRetentionDays,
      status: nextStatus,
      auditChecksum: nextAuditChecksum,
      partitionHmac: nextPartitionHmac,
      version: nextVersion,
      updatedAt: now,
    };
  }

  async deletePartition(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<StoragePartitionRecord> {
    const startedAtMs = Date.now();
    const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = assertNonEmptyString(actorId, 'actorId');
    const normalizedId = assertNonEmptyString(id, 'id');

    const existingRow = await this.db
      .prepare(
        `SELECT * FROM f17_storage_partition_catalog
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedTenantId, normalizedId)
      .first<StoragePartitionRow>();

    if (!existingRow) {
      throw new StoragePartitionNotFoundError(
        `storage partition ${normalizedId} not found for tenant ${normalizedTenantId}`,
      );
    }

    const existing = mapRowToRecord(existingRow);
    const now = new Date().toISOString();
    const nextStatus: PartitionStatus = 'archived';
    const nextVersion = existing.version + 1;

    const nextAuditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'delete',
        actorId: normalizedActorId,
        previousAuditChecksum: existing.auditChecksum,
        id: existing.id,
        tenantId: existing.tenantId,
        status: nextStatus,
        version: nextVersion,
        deletedAt: now,
      }),
    );

    const nextPartitionHmac = await hmacSha256Hex(
      this.signingSecret,
      buildHmacCanonicalPayload({
        id: existing.id,
        tenantId: existing.tenantId,
        partitionKey: existing.partitionKey,
        shardBucket: existing.shardBucket,
        timeWindowStart: existing.timeWindowStart,
        timeWindowEnd: existing.timeWindowEnd,
        storageTier: existing.storageTier,
        retentionDays: existing.retentionDays,
        backupChecksumSha256: existing.backupChecksumSha256,
        status: nextStatus,
        auditChecksum: nextAuditChecksum,
        version: nextVersion,
        updatedAt: now,
        deletedAt: now,
      }),
    );

    const archive = this.db
      .prepare(
        `UPDATE f17_storage_partition_catalog
         SET status = ?,
             audit_checksum = ?,
             partition_hmac = ?,
             version = ?,
             updated_at = ?,
             deleted_at = ?
         WHERE tenant_id = ?
           AND id = ?
           AND version = ?
           AND deleted_at IS NULL`,
      )
      .bind(
        nextStatus,
        nextAuditChecksum,
        nextPartitionHmac,
        nextVersion,
        now,
        now,
        normalizedTenantId,
        normalizedId,
        existing.version,
      );

    const changedRows = await this.mutateWithUsage(archive, normalizedTenantId, normalizedId, 'delete', startedAtMs, now);
    if (changedRows === 0) {
      throw new StoragePartitionConflictError(
        `concurrent modification detected while deleting partition ${normalizedId}`,
      );
    }

    return {
      ...existing,
      status: nextStatus,
      auditChecksum: nextAuditChecksum,
      partitionHmac: nextPartitionHmac,
      version: nextVersion,
      updatedAt: now,
      deletedAt: now,
    };
  }
}
