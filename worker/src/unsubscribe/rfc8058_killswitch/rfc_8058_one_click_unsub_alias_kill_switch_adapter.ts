import {
  type CreateUnsubKillInput,
  type UnsubKillRecord,
  type UnsubKillStatus,
  type UnsubKillUsageSummary,
  type UpdateUnsubKillInput,
} from './rfc_8058_one_click_unsub_alias_kill_switch_schema.ts';

export class UnsubKillNotFoundError extends Error {
  constructor(id: string) {
    super(`Unsubscribe kill-switch record not found: ${id}`);
    this.name = 'UnsubKillNotFoundError';
  }
}

export class UnsubKillConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsubKillConflictError';
  }
}

interface UnsubKillRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  alias_address: string;
  list_unsubscribe_url: string;
  rfc8058_post_status: string;
  smtp_reject_code: number;
  soft_restore_until: string;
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

function rowToRecord(row: UnsubKillRow): UnsubKillRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    aliasAddress: row.alias_address,
    listUnsubscribeUrl: row.list_unsubscribe_url,
    rfc8058PostStatus: row.rfc8058_post_status,
    smtpRejectCode: Number(row.smtp_reject_code),
    softRestoreUntil: row.soft_restore_until,
    status: row.status as UnsubKillStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class UnsubKillRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreateUnsubKillInput): Promise<{ record: UnsubKillRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f72_unsub_kills WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<UnsubKillRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const nowDate = new Date();
    const now = nowDate.toISOString();
    const softRestoreUntil = new Date(nowDate.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
    const id = `unsub_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const smtpCode = input.smtpRejectCode ?? 550;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.aliasAddress}|${smtpCode}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f72_unsub_kills (
          id, tenant_id, idempotency_key, alias_address, list_unsubscribe_url,
          rfc8058_post_status, smtp_reject_code, soft_restore_until, status,
          version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'dispatched', ?, ?, 'killed', 1, ?, ?, ?)`
      )
      .bind(id, tenantId, input.idempotencyKey, input.aliasAddress, input.listUnsubscribeUrl, smtpCode, softRestoreUntil, auditChecksum, now, now)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f72_usage (tenant_id, total_aliases_killed, total_aliases_restored, updated_at)
         VALUES (?, 1, 0, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_aliases_killed = total_aliases_killed + 1,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new UnsubKillNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<UnsubKillRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f72_unsub_kills WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<UnsubKillRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<UnsubKillRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f72_unsub_kills WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<UnsubKillRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateUnsubKillInput): Promise<UnsubKillRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new UnsubKillNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new UnsubKillConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextStatus = input.status ?? current.status;
    if (nextStatus === 'restored' && Date.now() > Date.parse(current.softRestoreUntil)) {
      throw new UnsubKillConflictError('30-day soft-restore window has expired');
    }
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${nextStatus}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f72_unsub_kills
         SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(nextStatus, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new UnsubKillConflictError('Concurrent modification detected');

    if (nextStatus === 'restored' && current.status !== 'restored') {
      await this.db
        .prepare(
          `UPDATE prod_r25_f72_usage SET total_aliases_restored = total_aliases_restored + 1, updated_at = ? WHERE tenant_id = ?`
        )
        .bind(now, tenantId)
        .run();
    }

    const updated = await this.getById(tenantId, id);
    if (!updated) throw new UnsubKillNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f72_unsub_kills WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<UnsubKillUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f72_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_aliases_killed: number; total_aliases_restored: number; updated_at: string }>();
    if (!row) return { tenantId, totalAliasesKilled: 0, totalAliasesRestored: 0, updatedAt: new Date(0).toISOString() };
    return {
      tenantId: row.tenant_id,
      totalAliasesKilled: Number(row.total_aliases_killed),
      totalAliasesRestored: Number(row.total_aliases_restored),
      updatedAt: row.updated_at,
    };
  }
}
