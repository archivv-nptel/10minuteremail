import type {
  BecQuarantineRecord,
  BecQuarantineUsageSummary,
  BecScanStatus,
  CreateBecScanInput,
  QuarantineAction,
  UpdateBecScanInput,
} from './edge_phishing_bec_homoglyph_quarantine_schema.ts';

export class BecScanNotFoundError extends Error {
  constructor(id: string) {
    super(`BEC quarantine scan not found: ${id}`);
    this.name = 'BecScanNotFoundError';
  }
}

export class BecScanConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BecScanConflictError';
  }
}

interface BecRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  sender_domain: string;
  protected_brand_domain: string;
  homoglyph_detected: number;
  levenshtein_distance: number;
  bec_intent_score_bps: number;
  dmarc_aligned: number;
  quarantine_action: string;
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

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

function normalizeConfusables(domain: string): string {
  return domain
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm');
}

function scoreBecIntentBps(subjectHint: string, dmarcAligned: boolean, homoglyph: boolean): number {
  const lower = subjectHint.toLowerCase();
  let score = 0;
  if (/(wire transfer|urgent invoice|bank details|gift cards|ceo request|overdue payment)/i.test(lower)) {
    score += 5500;
  }
  if (/(urgent|immediately|confidential|action required)/i.test(lower)) {
    score += 1500;
  }
  if (!dmarcAligned) score += 2000;
  if (homoglyph) score += 4500;
  return Math.min(score, 10000);
}

function rowToRecord(row: BecRow): BecQuarantineRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    senderDomain: row.sender_domain,
    protectedBrandDomain: row.protected_brand_domain,
    homoglyphDetected: Boolean(row.homoglyph_detected),
    levenshteinDistance: Number(row.levenshtein_distance),
    becIntentScoreBps: Number(row.bec_intent_score_bps),
    dmarcAligned: Boolean(row.dmarc_aligned),
    quarantineAction: row.quarantine_action as QuarantineAction,
    status: row.status as BecScanStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class BecQuarantineRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateBecScanInput,
  ): Promise<{ record: BecQuarantineRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f55_bec_quarantine
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<BecRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `bec_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const sender = input.senderDomain.toLowerCase();
    const brand = input.protectedBrandDomain.toLowerCase();
    const exactMatch = sender === brand || sender.endsWith(`.${brand}`);
    const dist = exactMatch ? 0 : levenshteinDistance(sender, brand);
    const normEqual = !exactMatch && normalizeConfusables(sender) === normalizeConfusables(brand);
    const punycodeLookalike = sender.includes('xn--');
    const homoglyphDetected = !exactMatch && (punycodeLookalike || normEqual || (dist > 0 && dist <= 2));
    const dmarcAligned = input.dmarcAligned ?? true;
    const becScore = scoreBecIntentBps(input.subjectHint ?? '', dmarcAligned, homoglyphDetected);

    let quarantineAction: QuarantineAction = 'allow';
    let status: BecScanStatus = 'clean';
    if (becScore >= 6000 || (homoglyphDetected && !dmarcAligned)) {
      quarantineAction = 'quarantine';
      status = 'quarantined';
    } else if (becScore >= 3000 || homoglyphDetected) {
      quarantineAction = 'soft_tag';
      status = 'soft_tagged';
    }

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${sender}|${brand}|${homoglyphDetected}|${becScore}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f55_bec_quarantine
           (id, tenant_id, idempotency_key, sender_domain, protected_brand_domain,
            homoglyph_detected, levenshtein_distance, bec_intent_score_bps, dmarc_aligned,
            quarantine_action, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?13)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        sender,
        brand,
        homoglyphDetected ? 1 : 0,
        dist,
        becScore,
        dmarcAligned ? 1 : 0,
        quarantineAction,
        status,
        checksum,
        ts,
      )
      .run();

    const quarantinedDelta = status === 'quarantined' ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f55_usage (tenant_id, total_scans, total_quarantined, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_scans = total_scans + 1,
           total_quarantined = total_quarantined + excluded.total_quarantined,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, quarantinedDelta, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<BecQuarantineRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f55_bec_quarantine
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<BecRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<BecQuarantineRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f55_bec_quarantine
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<BecRow>();
    if (!row) throw new BecScanNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdateBecScanInput): Promise<BecQuarantineRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new BecScanConflictError(
        `Version conflict for BEC scan ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextAction = input.quarantineAction ?? existing.quarantineAction;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.senderDomain}|${existing.protectedBrandDomain}|${nextAction}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f55_bec_quarantine
            SET quarantine_action = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextAction, nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BecScanConflictError(`Concurrent modification detected for BEC scan ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f55_bec_quarantine WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new BecScanNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<BecQuarantineUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_scans, total_quarantined, updated_at
           FROM prod_r25_f55_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_scans: number;
        total_quarantined: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalScans: Number(row?.total_scans ?? 0),
      totalQuarantined: Number(row?.total_quarantined ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
