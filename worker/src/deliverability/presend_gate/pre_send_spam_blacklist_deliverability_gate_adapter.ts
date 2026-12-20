import type {
  CreatePreSendGateInput,
  PreSendGateRecord,
  PreSendGateUsageSummary,
  PreSendVerdict,
  UpdatePreSendGateInput,
} from './pre_send_spam_blacklist_deliverability_gate_schema.ts';

export class PreSendGateNotFoundError extends Error {
  constructor(id: string) {
    super(`Pre-send gate record not found: ${id}`);
    this.name = 'PreSendGateNotFoundError';
  }
}

export class PreSendGateConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PreSendGateConflictError';
  }
}

interface PreSendGateRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  template_name: string;
  sender_domain: string;
  spam_score: number;
  block_threshold: number;
  triggered_rules_json: string;
  allowlist_override: number;
  verdict: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const SPAMMY_KEYWORDS = [
  'free money',
  'act now',
  '100% free',
  'click here immediately',
  'wire now',
] as const;

const URL_SHORTENERS = ['bit.ly/', 'tinyurl.com/'] as const;

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function scorePreSendContent(
  subject: string,
  bodyText: string,
  blockThreshold: number,
): { spamScore: number; triggeredRules: string[]; verdict: PreSendVerdict } {
  let rawScore = 0;
  const triggeredRules: string[] = [];

  const hasLetters = /[A-Za-z]/.test(subject);
  if (hasLetters && subject === subject.toUpperCase()) {
    rawScore += 25;
    triggeredRules.push('ALL_CAPS_SUBJECT');
  }

  const combinedLower = `${subject}\n${bodyText}`.toLowerCase();

  for (const kw of SPAMMY_KEYWORDS) {
    if (combinedLower.includes(kw)) {
      rawScore += 25;
      triggeredRules.push(`SPAM_KEYWORD:${kw.replace(/\s+/g, '_').toUpperCase()}`);
    }
  }

  for (const shortener of URL_SHORTENERS) {
    if (combinedLower.includes(shortener)) {
      rawScore += 30;
      triggeredRules.push(`URL_SHORTENER:${shortener.replace('/', '').toUpperCase()}`);
    }
  }

  if (!/unsubscribe/i.test(bodyText)) {
    rawScore += 10;
    triggeredRules.push('MISSING_UNSUBSCRIBE_HINT');
  }

  const spamScore = Math.min(100, Math.max(0, rawScore));
  const verdict: PreSendVerdict =
    spamScore >= blockThreshold ? 'block' : spamScore >= 30 ? 'warn' : 'pass';

  return { spamScore, triggeredRules, verdict };
}

function rowToRecord(row: PreSendGateRow): PreSendGateRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    templateName: row.template_name,
    senderDomain: row.sender_domain,
    spamScore: Number(row.spam_score),
    blockThreshold: Number(row.block_threshold),
    triggeredRules: JSON.parse(row.triggered_rules_json) as string[],
    allowlistOverride: Boolean(row.allowlist_override),
    verdict: row.verdict as PreSendVerdict,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class PreSendGateRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreatePreSendGateInput,
  ): Promise<{ record: PreSendGateRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f62_presend_gates
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<PreSendGateRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const { spamScore, triggeredRules, verdict } = scorePreSendContent(
      input.subject,
      input.bodyText,
      input.blockThreshold,
    );

    const id = `psg_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const rulesJson = JSON.stringify(triggeredRules);
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.templateName}|${input.senderDomain}|${spamScore}|${input.blockThreshold}|${rulesJson}|0|${verdict}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f62_presend_gates
           (id, tenant_id, idempotency_key, template_name, sender_domain, spam_score,
            block_threshold, triggered_rules_json, allowlist_override, verdict,
            version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, 1, ?10, ?11, ?11)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.templateName,
        input.senderDomain,
        spamScore,
        input.blockThreshold,
        rulesJson,
        verdict,
        checksum,
        ts,
      )
      .run();

    const blockedDelta = verdict === 'block' ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f62_usage
           (tenant_id, total_checks_run, total_blocked, total_overrides, updated_at)
         VALUES (?1, 1, ?2, 0, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_checks_run = total_checks_run + 1,
           total_blocked = total_blocked + excluded.total_blocked,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, blockedDelta, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<PreSendGateRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f62_presend_gates
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<PreSendGateRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<PreSendGateRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f62_presend_gates
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<PreSendGateRow>();
    if (!row) throw new PreSendGateNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdatePreSendGateInput,
  ): Promise<PreSendGateRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new PreSendGateConflictError(
        `Version conflict for pre-send gate ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextAllowlistOverride = input.allowlistOverride ?? existing.allowlistOverride;
    const nextVerdict: PreSendVerdict =
      input.allowlistOverride === true ? 'override_allow' : (input.verdict ?? existing.verdict);
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const overrideInt = nextAllowlistOverride ? 1 : 0;

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.templateName}|${existing.senderDomain}|${existing.spamScore}|${existing.blockThreshold}|${JSON.stringify(existing.triggeredRules)}|${overrideInt}|${nextVerdict}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f62_presend_gates
            SET allowlist_override = ?1,
                verdict = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(
        overrideInt,
        nextVerdict,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new PreSendGateConflictError(
        `Concurrent modification detected for pre-send gate ${id}.`,
      );
    }

    if (input.allowlistOverride === true && !existing.allowlistOverride) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f62_usage
             (tenant_id, total_checks_run, total_blocked, total_overrides, updated_at)
           VALUES (?1, 0, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_overrides = total_overrides + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f62_presend_gates WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new PreSendGateNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<PreSendGateUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_checks_run, total_blocked, total_overrides, updated_at
           FROM prod_r25_f62_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_checks_run: number;
        total_blocked: number;
        total_overrides: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalChecksRun: Number(row?.total_checks_run ?? 0),
      totalBlocked: Number(row?.total_blocked ?? 0),
      totalOverrides: Number(row?.total_overrides ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
