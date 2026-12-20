import type {
  ApiDispatchStatus,
  CreateEmailApiDispatchInput,
  EmailApiDispatchRecord,
  EmailApiDispatchUsageSummary,
  ProviderDialect,
  UpdateEmailApiDispatchInput,
} from './drop_in_resend_postmark_api_adapter_schema.ts';

export class ApiDispatchNotFoundError extends Error {
  constructor(id: string) {
    super(`Email API dispatch not found: ${id}`);
    this.name = 'ApiDispatchNotFoundError';
  }
}

export class ApiDispatchConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApiDispatchConflictError';
  }
}

interface DispatchRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  provider_dialect: string;
  from_address: string;
  to_addresses_json: string;
  subject: string;
  compat_warnings_json: string;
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

function rowToRecord(row: DispatchRow): EmailApiDispatchRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    providerDialect: row.provider_dialect as ProviderDialect,
    fromAddress: row.from_address,
    toAddresses: JSON.parse(row.to_addresses_json) as string[],
    subject: row.subject,
    compatWarnings: JSON.parse(row.compat_warnings_json) as string[],
    status: row.status as ApiDispatchStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class EmailApiShimRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateEmailApiDispatchInput,
  ): Promise<{ record: EmailApiDispatchRecord; replayed: boolean; wireResponse: Record<string, unknown> }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f60_api_dispatches
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<DispatchRow>();
    if (existing) {
      const rec = rowToRecord(existing);
      return { record: rec, replayed: true, wireResponse: this.toWireResponse(rec) };
    }

    const id = `msg_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const toJson = JSON.stringify(input.toAddresses);
    const warningsJson = JSON.stringify(input.compatWarnings);
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.providerDialect}|${input.fromAddress}|${toJson}|${input.subject}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f60_api_dispatches
           (id, tenant_id, idempotency_key, provider_dialect, from_address, to_addresses_json,
            subject, compat_warnings_json, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'accepted', 1, ?9, ?10, ?10)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.providerDialect,
        input.fromAddress,
        toJson,
        input.subject,
        warningsJson,
        checksum,
        ts,
      )
      .run();

    const resendDelta = input.providerDialect === 'resend' ? 1 : 0;
    const postmarkDelta = input.providerDialect === 'postmark' ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f60_usage (tenant_id, total_dispatches, total_resend_calls, total_postmark_calls, updated_at)
         VALUES (?1, 1, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_dispatches = total_dispatches + 1,
           total_resend_calls = total_resend_calls + excluded.total_resend_calls,
           total_postmark_calls = total_postmark_calls + excluded.total_postmark_calls,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, resendDelta, postmarkDelta, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false, wireResponse: this.toWireResponse(record) };
  }

  toWireResponse(record: EmailApiDispatchRecord): Record<string, unknown> {
    if (record.providerDialect === 'postmark') {
      return {
        To: record.toAddresses.join(', '),
        SubmittedAt: record.createdAt,
        MessageID: record.id,
        ErrorCode: 0,
        Message: 'OK',
      };
    }
    return { id: record.id };
  }

  async list(tenantId: string, limit = 50): Promise<EmailApiDispatchRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f60_api_dispatches
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<DispatchRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<EmailApiDispatchRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f60_api_dispatches
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<DispatchRow>();
    if (!row) throw new ApiDispatchNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateEmailApiDispatchInput,
  ): Promise<EmailApiDispatchRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new ApiDispatchConflictError(
        `Version conflict for API dispatch ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.providerDialect}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f60_api_dispatches
            SET status = ?1,
                version = ?2,
                audit_checksum = ?3,
                updated_at = ?4
          WHERE tenant_id = ?5 AND id = ?6 AND version = ?7`,
      )
      .bind(nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new ApiDispatchConflictError(`Concurrent modification detected for API dispatch ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f60_api_dispatches WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new ApiDispatchNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<EmailApiDispatchUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_dispatches, total_resend_calls, total_postmark_calls, updated_at
           FROM prod_r25_f60_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_dispatches: number;
        total_resend_calls: number;
        total_postmark_calls: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalDispatches: Number(row?.total_dispatches ?? 0),
      totalResendCalls: Number(row?.total_resend_calls ?? 0),
      totalPostmarkCalls: Number(row?.total_postmark_calls ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
