import type {
  CreateVirtualSmtpBoxInput,
  UpdateVirtualSmtpBoxInput,
  VirtualSmtpBoxRecord,
  VirtualSmtpBoxStatus,
  VirtualSmtpUsageSummary,
} from './local_dev_cli_docker_virtual_smtp_box_schema.ts';

export class VirtualSmtpNotFoundError extends Error {
  constructor(id: string) {
    super(`Virtual SMTP box not found: ${id}`);
    this.name = 'VirtualSmtpNotFoundError';
  }
}

export class VirtualSmtpConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VirtualSmtpConflictError';
  }
}

interface VirtualSmtpRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  box_name: string;
  smtp_port: number;
  web_ui_port: number;
  offline_only: number;
  port_fallback_applied: number;
  captured_messages_count: number;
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

function rowToRecord(row: VirtualSmtpRow): VirtualSmtpBoxRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    boxName: row.box_name,
    smtpPort: Number(row.smtp_port),
    webUiPort: Number(row.web_ui_port),
    offlineOnly: Boolean(row.offline_only),
    portFallbackApplied: Boolean(row.port_fallback_applied),
    capturedMessagesCount: Number(row.captured_messages_count),
    status: row.status as VirtualSmtpBoxStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class VirtualSmtpBoxRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateVirtualSmtpBoxInput,
  ): Promise<{ record: VirtualSmtpBoxRecord; replayed: boolean; dockerSnippet: string }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f65_virtual_smtp_boxes
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<VirtualSmtpRow>();
    if (existing) {
      const rec = rowToRecord(existing);
      return { record: rec, replayed: true, dockerSnippet: this.buildDockerSnippet(rec) };
    }

    const id = `vsmtp_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.boxName}|${input.smtpPort}|${input.webUiPort}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f65_virtual_smtp_boxes
           (id, tenant_id, idempotency_key, box_name, smtp_port, web_ui_port,
            offline_only, port_fallback_applied, captured_messages_count, status,
            version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 'ready', 1, ?9, ?10, ?10)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.boxName,
        input.smtpPort,
        input.webUiPort,
        input.offlineOnly ? 1 : 0,
        input.portFallbackApplied ? 1 : 0,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f65_usage (tenant_id, total_boxes_created, total_captured_messages, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_boxes_created = total_boxes_created + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false, dockerSnippet: this.buildDockerSnippet(record) };
  }

  buildDockerSnippet(record: VirtualSmtpBoxRecord): string {
    return `docker run --rm --name ${record.boxName} -p 127.0.0.1:${record.smtpPort}:1025 -p 127.0.0.1:${record.webUiPort}:8025 ghcr.io/10minuteremail/virtual-smtp:latest`;
  }

  async list(tenantId: string, limit = 50): Promise<VirtualSmtpBoxRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f65_virtual_smtp_boxes
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<VirtualSmtpRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<VirtualSmtpBoxRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f65_virtual_smtp_boxes
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<VirtualSmtpRow>();
    if (!row) throw new VirtualSmtpNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateVirtualSmtpBoxInput,
  ): Promise<VirtualSmtpBoxRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new VirtualSmtpConflictError(
        `Version conflict for virtual SMTP box ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const delta = input.capturedMessagesDelta ?? 0;
    const nextCaptured = existing.capturedMessagesCount + delta;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${nextStatus}|${nextCaptured}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f65_virtual_smtp_boxes
            SET status = ?1,
                captured_messages_count = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextStatus, nextCaptured, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new VirtualSmtpConflictError(`Concurrent modification detected for virtual SMTP box ${id}.`);
    }

    if (delta > 0) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f65_usage (tenant_id, total_boxes_created, total_captured_messages, updated_at)
           VALUES (?1, 0, ?2, ?3)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_captured_messages = total_captured_messages + excluded.total_captured_messages,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, delta, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f65_virtual_smtp_boxes WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new VirtualSmtpNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<VirtualSmtpUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_boxes_created, total_captured_messages, updated_at
           FROM prod_r25_f65_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_boxes_created: number;
        total_captured_messages: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalBoxesCreated: Number(row?.total_boxes_created ?? 0),
      totalCapturedMessages: Number(row?.total_captured_messages ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
