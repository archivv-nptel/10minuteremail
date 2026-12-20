import {
  type CreateWormArchiveInput,
  type UpdateWormArchiveInput,
  type WormArchiveRecord,
  type WormArchiveStatus,
  type WormArchiveUsageSummary,
  type WormLockMode,
} from './worm_compliance_archival_finra_journal_schema.ts';

export class WormArchiveNotFoundError extends Error {
  constructor(id: string) {
    super(`WORM archive record not found: ${id}`);
    this.name = 'WormArchiveNotFoundError';
  }
}

export class WormArchiveConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WormArchiveConflictError';
  }
}

interface WormArchiveRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  message_id: string;
  s3_bucket: string;
  object_lock_mode: string;
  retention_years: number;
  retain_until: string;
  kms_key_id: string;
  chain_prev_hash: string;
  chain_entry_hash: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: WormArchiveRow): WormArchiveRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    messageId: row.message_id,
    s3Bucket: row.s3_bucket,
    objectLockMode: row.object_lock_mode as WormLockMode,
    retentionYears: Number(row.retention_years),
    retainUntil: row.retain_until,
    kmsKeyId: row.kms_key_id,
    chainPrevHash: row.chain_prev_hash,
    chainEntryHash: row.chain_entry_hash,
    status: row.status as WormArchiveStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class WormComplianceRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateWormArchiveInput): Promise<{ record: WormArchiveRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f75_worm_archives WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<WormArchiveRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const latest = await this.db
      .prepare('SELECT chain_entry_hash FROM prod_r25_f75_worm_archives WHERE tenant_id = ? ORDER BY created_at DESC, id DESC LIMIT 1')
      .bind(tenantId)
      .first<{ chain_entry_hash: string }>();
    const chainPrevHash = latest?.chain_entry_hash ?? '0'.repeat(64);

    const nowDate = new Date();
    const now = nowDate.toISOString();
    const retentionYears = input.retentionYears ?? 7;
    const retainUntilDate = new Date(nowDate);
    retainUntilDate.setUTCFullYear(retainUntilDate.getUTCFullYear() + retentionYears);
    const retainUntil = retainUntilDate.toISOString();

    const id = `worm_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const chainEntryHash = await sha256Hex(`${chainPrevHash}|${tenantId}|${input.messageId}|${input.rawPayloadDigest}|${retainUntil}`);
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${chainEntryHash}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f75_worm_archives (
          id, tenant_id, idempotency_key, message_id, s3_bucket, object_lock_mode,
          retention_years, retain_until, kms_key_id, chain_prev_hash, chain_entry_hash,
          status, version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'locked', 1, ?, ?, ?)`
      )
      .bind(
        id, tenantId, input.idempotencyKey, input.messageId, input.s3Bucket,
        input.objectLockMode ?? 'COMPLIANCE', retentionYears, retainUntil,
        input.kmsKeyId ?? 'kms-r08-finra-worm', chainPrevHash, chainEntryHash,
        auditChecksum, now, now
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f75_usage (tenant_id, total_worm_entries, total_siem_exports, updated_at)
         VALUES (?, 1, 0, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_worm_entries = total_worm_entries + 1,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new WormArchiveNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<WormArchiveRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f75_worm_archives WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<WormArchiveRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<WormArchiveRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f75_worm_archives WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<WormArchiveRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateWormArchiveInput): Promise<WormArchiveRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new WormArchiveNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new WormArchiveConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.status}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f75_worm_archives
         SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(input.status, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new WormArchiveConflictError('Concurrent modification detected');

    if (input.status === 'siem_exported' && current.status !== 'siem_exported') {
      await this.db
        .prepare('UPDATE prod_r25_f75_usage SET total_siem_exports = total_siem_exports + 1, updated_at = ? WHERE tenant_id = ?')
        .bind(now, tenantId)
        .run();
    }

    const updated = await this.getById(tenantId, id);
    if (!updated) throw new WormArchiveNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const current = await this.getById(tenantId, id);
    if (!current) return false;
    if (current.objectLockMode === 'COMPLIANCE' && Date.now() < Date.parse(current.retainUntil)) {
      throw new WormArchiveConflictError('SEC 17a-4 WORM COMPLIANCE lock prevents deletion before retainUntil');
    }
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f75_worm_archives WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<WormArchiveUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f75_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_worm_entries: number; total_siem_exports: number; updated_at: string }>();
    if (!row) return { tenantId, totalWormEntries: 0, totalSiemExports: 0, updatedAt: new Date(0).toISOString() };
    return {
      tenantId: row.tenant_id,
      totalWormEntries: Number(row.total_worm_entries),
      totalSiemExports: Number(row.total_siem_exports),
      updatedAt: row.updated_at,
    };
  }
}
