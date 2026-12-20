import type {
  CiFramework,
  CiInboxRecord,
  CiInboxStatus,
  CiInboxUsageSummary,
  CreateCiInboxInput,
  UpdateCiInboxInput,
} from './playwright_cypress_ci_ephemeral_inbox_schema.ts';

export class CiInboxNotFoundError extends Error {
  constructor(id: string) {
    super(`CI ephemeral inbox not found: ${id}`);
    this.name = 'CiInboxNotFoundError';
  }
}

export class CiInboxConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CiInboxConflictError';
  }
}

interface CiInboxRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  run_id: string;
  framework: string;
  inbox_address: string;
  filter_subject: string | null;
  wait_timeout_ms: number;
  auto_purge: number;
  matched_count: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: CiInboxRow): CiInboxRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    runId: row.run_id,
    framework: row.framework as CiFramework,
    inboxAddress: row.inbox_address,
    filterSubject: row.filter_subject,
    waitTimeoutMs: Number(row.wait_timeout_ms),
    autoPurge: Boolean(row.auto_purge),
    matchedCount: Number(row.matched_count),
    status: row.status as CiInboxStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function generateCollisionFreeAddress(tenantId: string, runId: string, suffix: string): string {
  const clean = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 14) || 'ci';
  return `${clean(tenantId)}.${clean(runId)}.${suffix.slice(0, 8)}@ci.10minuteremail.local`;
}

export class CiInboxRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateCiInboxInput,
  ): Promise<{ record: CiInboxRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f45_ci_inboxes
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<CiInboxRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `ci_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const framework: CiFramework = input.framework ?? 'playwright';
    const inboxAddress =
      input.inboxAddress ?? generateCollisionFreeAddress(tenantId, input.runId, id.replace('ci_', ''));
    const filterSubject = input.filterSubject ?? null;
    const waitTimeoutMs = input.waitTimeoutMs ?? 15000;
    const autoPurge = input.autoPurge === undefined ? 1 : input.autoPurge ? 1 : 0;
    const status: CiInboxStatus = 'ready';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.runId}|${inboxAddress}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f45_ci_inboxes
           (id, tenant_id, idempotency_key, run_id, framework, inbox_address,
            filter_subject, wait_timeout_ms, auto_purge, matched_count, status,
            version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.runId,
        framework,
        inboxAddress,
        filterSubject,
        waitTimeoutMs,
        autoPurge,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f45_usage (tenant_id, total_inboxes_created, total_messages_matched, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_inboxes_created = total_inboxes_created + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const created = await this.getById(tenantId, id);
    return { record: created, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<CiInboxRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f45_ci_inboxes
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<CiInboxRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<CiInboxRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f45_ci_inboxes
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<CiInboxRow>();
    if (!row) throw new CiInboxNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdateCiInboxInput): Promise<CiInboxRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new CiInboxConflictError(
        `Version conflict for CI inbox ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextFilter = input.filterSubject !== undefined ? input.filterSubject : existing.filterSubject;
    const nextTimeout = input.waitTimeoutMs !== undefined ? input.waitTimeoutMs : existing.waitTimeoutMs;
    const nextAutoPurge = input.autoPurge !== undefined ? input.autoPurge : existing.autoPurge;
    const nextStatus = input.status !== undefined ? input.status : existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.runId}|${existing.inboxAddress}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f45_ci_inboxes
            SET filter_subject = ?1,
                wait_timeout_ms = ?2,
                auto_purge = ?3,
                status = ?4,
                version = ?5,
                audit_checksum = ?6,
                updated_at = ?7
          WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
      )
      .bind(
        nextFilter,
        nextTimeout,
        nextAutoPurge ? 1 : 0,
        nextStatus,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new CiInboxConflictError(`Concurrent modification detected for CI inbox ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async simulateWaitMatch(
    tenantId: string,
    id: string,
    subject: string,
  ): Promise<{ record: CiInboxRecord; matched: boolean }> {
    const existing = await this.getById(tenantId, id);
    const matchesFilter =
      !existing.filterSubject ||
      subject.toLowerCase().includes(existing.filterSubject.toLowerCase());
    if (!matchesFilter) {
      return { record: existing, matched: false };
    }

    const nextCount = existing.matchedCount + 1;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.runId}|${existing.inboxAddress}|matched|${nextVersion}`,
    );

    await this.db
      .prepare(
        `UPDATE prod_r25_f45_ci_inboxes
            SET matched_count = ?1,
                status = 'matched',
                version = ?2,
                audit_checksum = ?3,
                updated_at = ?4
          WHERE tenant_id = ?5 AND id = ?6`,
      )
      .bind(nextCount, nextVersion, checksum, ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f45_usage (tenant_id, total_inboxes_created, total_messages_matched, updated_at)
         VALUES (?1, 0, 1, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_messages_matched = total_messages_matched + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), matched: true };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f45_ci_inboxes WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new CiInboxNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<CiInboxUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_inboxes_created, total_messages_matched, updated_at
           FROM prod_r25_f45_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_inboxes_created: number;
        total_messages_matched: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalInboxesCreated: Number(row?.total_inboxes_created ?? 0),
      totalMessagesMatched: Number(row?.total_messages_matched ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
