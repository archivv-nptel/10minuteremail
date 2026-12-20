import type {
  CreateNewsletterDigestInput,
  NewsletterDigestRecord,
  NewsletterDigestStatus,
  NewsletterDigestUsageSummary,
  UpdateNewsletterDigestInput,
} from './ai_newsletter_digest_noise_quarantine_schema.ts';

export class NewsletterDigestNotFoundError extends Error {
  constructor(id: string) {
    super(`Newsletter digest not found: ${id}`);
    this.name = 'NewsletterDigestNotFoundError';
  }
}

export class NewsletterDigestConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NewsletterDigestConflictError';
  }
}

interface NewsletterDigestRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  digest_title: string;
  source_alias: string;
  opt_in_enabled: number;
  urgent_receipt_bypass: number;
  item_count: number;
  noise_reduction_pct: number;
  summary_bullets_json: string;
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

function summarizeToFiveBullets(items: string[]): string[] {
  if (items.length === 0) return ['No newsletter items queued for this roll-up window.'];
  return items.slice(0, 5).map((item) => (item.length > 140 ? `${item.slice(0, 137)}...` : item));
}

function rowToRecord(row: NewsletterDigestRow): NewsletterDigestRecord {
  let summaryBullets: string[] = [];
  try {
    const parsed = JSON.parse(row.summary_bullets_json);
    if (Array.isArray(parsed)) summaryBullets = parsed.map(String);
  } catch {
    summaryBullets = [];
  }
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    digestTitle: row.digest_title,
    sourceAlias: row.source_alias,
    optInEnabled: Boolean(row.opt_in_enabled),
    urgentReceiptBypass: Boolean(row.urgent_receipt_bypass),
    itemCount: Number(row.item_count),
    noiseReductionPct: Number(row.noise_reduction_pct),
    summaryBullets,
    status: row.status as NewsletterDigestStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class NewsletterDigestRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateNewsletterDigestInput,
  ): Promise<{ record: NewsletterDigestRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f70_newsletter_digests
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<NewsletterDigestRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `ndig_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const itemCount = input.items.length;
    const summaryBullets = summarizeToFiveBullets(input.items);
    const noiseReductionPct = itemCount > 1 ? Math.min(95, Math.round(((itemCount - 1) / itemCount) * 100)) : 80;
    const status: NewsletterDigestStatus = input.containsUrgentReceipt ? 'bypassed_urgent' : 'quarantined';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.sourceAlias}|${itemCount}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f70_newsletter_digests
           (id, tenant_id, idempotency_key, digest_title, source_alias,
            opt_in_enabled, urgent_receipt_bypass, item_count, noise_reduction_pct,
            summary_bullets_json, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.digestTitle,
        input.sourceAlias,
        input.containsUrgentReceipt ? 1 : 0,
        itemCount,
        noiseReductionPct,
        JSON.stringify(summaryBullets),
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f70_usage (tenant_id, total_digests_created, total_items_rolled_up, total_urgent_bypasses, updated_at)
         VALUES (?1, 1, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_digests_created = total_digests_created + 1,
           total_items_rolled_up = total_items_rolled_up + excluded.total_items_rolled_up,
           total_urgent_bypasses = total_urgent_bypasses + excluded.total_urgent_bypasses,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, itemCount, input.containsUrgentReceipt ? 1 : 0, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<NewsletterDigestRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f70_newsletter_digests
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<NewsletterDigestRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<NewsletterDigestRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f70_newsletter_digests
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<NewsletterDigestRow>();
    if (!row) throw new NewsletterDigestNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateNewsletterDigestInput,
  ): Promise<NewsletterDigestRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new NewsletterDigestConflictError(
        `Version conflict for newsletter digest ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextBypass = input.urgentReceiptBypass ?? existing.urgentReceiptBypass;
    const nextStatus: NewsletterDigestStatus =
      input.status ?? (nextBypass ? 'bypassed_urgent' : existing.status);
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${nextStatus}|${nextBypass}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f70_newsletter_digests
            SET urgent_receipt_bypass = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextBypass ? 1 : 0, nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new NewsletterDigestConflictError(`Concurrent modification detected for newsletter digest ${id}.`);
    }

    if (nextBypass && !existing.urgentReceiptBypass) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f70_usage (tenant_id, total_digests_created, total_items_rolled_up, total_urgent_bypasses, updated_at)
           VALUES (?1, 0, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_urgent_bypasses = total_urgent_bypasses + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f70_newsletter_digests WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new NewsletterDigestNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<NewsletterDigestUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_digests_created, total_items_rolled_up, total_urgent_bypasses, updated_at
           FROM prod_r25_f70_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_digests_created: number;
        total_items_rolled_up: number;
        total_urgent_bypasses: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalDigestsCreated: Number(row?.total_digests_created ?? 0),
      totalItemsRolledUp: Number(row?.total_items_rolled_up ?? 0),
      totalUrgentBypasses: Number(row?.total_urgent_bypasses ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
