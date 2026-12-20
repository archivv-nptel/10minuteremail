import type {
  CreateDmarcReportInput,
  DmarcHubUsageSummary,
  DmarcReportRecord,
  DmarcReportStatus,
  DmarcReportType,
  UpdateDmarcReportInput,
} from './realtime_dmarc_rua_ruf_forensic_hub_schema.ts';

export class DmarcReportNotFoundError extends Error {
  constructor(id: string) {
    super(`DMARC report not found: ${id}`);
    this.name = 'DmarcReportNotFoundError';
  }
}

export class DmarcReportConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DmarcReportConflictError';
  }
}

interface DmarcReportRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain: string;
  report_type: string;
  reporter_org: string;
  total_messages: number;
  pass_count: number;
  fail_count: number;
  spf_pass_rate_bps: number;
  dkim_pass_rate_bps: number;
  dns_fix_suggestion: string | null;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface ParsedDmarcMetrics {
  totalMessages: number;
  passCount: number;
  failCount: number;
  spfPassRateBps: number;
  dkimPassRateBps: number;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: DmarcReportRow): DmarcReportRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    domain: row.domain,
    reportType: row.report_type as DmarcReportType,
    reporterOrg: row.reporter_org,
    totalMessages: Number(row.total_messages),
    passCount: Number(row.pass_count),
    failCount: Number(row.fail_count),
    spfPassRateBps: Number(row.spf_pass_rate_bps),
    dkimPassRateBps: Number(row.dkim_pass_rate_bps),
    dnsFixSuggestion: row.dns_fix_suggestion,
    status: row.status as DmarcReportStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseDmarcXml(rawXml: string): ParsedDmarcMetrics {
  try {
    const recordRe = /<record\b[^>]*>([\s\S]*?)<\/record>/gi;
    const countRe = /<count\b[^>]*>\s*(\d+)\s*<\/count>/i;
    const policyEvalRe = /<policy_evaluated\b[^>]*>([\s\S]*?)<\/policy_evaluated>/i;
    const dkimRe = /<dkim\b[^>]*>\s*(pass|fail)\s*<\/dkim>/i;
    const spfRe = /<spf\b[^>]*>\s*(pass|fail)\s*<\/spf>/i;

    let totalMessages = 0;
    let passCount = 0;
    let failCount = 0;
    let dkimPassMessages = 0;
    let spfPassMessages = 0;

    let match: RegExpExecArray | null;
    while ((match = recordRe.exec(rawXml)) !== null) {
      const block = match[1] ?? '';
      const countMatch = countRe.exec(block);
      const count = countMatch ? Math.max(0, Number.parseInt(countMatch[1], 10) || 0) : 1;

      const evalMatch = policyEvalRe.exec(block);
      const evalScope = evalMatch ? (evalMatch[1] ?? '') : block;

      const dkimMatch = dkimRe.exec(evalScope) ?? dkimRe.exec(block);
      const spfMatch = spfRe.exec(evalScope) ?? spfRe.exec(block);

      const dkimResult = dkimMatch ? dkimMatch[1].toLowerCase() : null;
      const spfResult = spfMatch ? spfMatch[1].toLowerCase() : null;

      totalMessages += count;
      if (dkimResult === 'pass') {
        dkimPassMessages += count;
      }
      if (spfResult === 'pass') {
        spfPassMessages += count;
      }

      if (dkimResult === 'pass' || spfResult === 'pass') {
        passCount += count;
      } else if (dkimResult === 'fail' || spfResult === 'fail') {
        failCount += count;
      }
    }

    const spfPassRateBps =
      totalMessages > 0 ? Math.round((spfPassMessages * 10000) / totalMessages) : 0;
    const dkimPassRateBps =
      totalMessages > 0 ? Math.round((dkimPassMessages * 10000) / totalMessages) : 0;

    return {
      totalMessages,
      passCount,
      failCount,
      spfPassRateBps,
      dkimPassRateBps,
    };
  } catch {
    return {
      totalMessages: 0,
      passCount: 0,
      failCount: 0,
      spfPassRateBps: 0,
      dkimPassRateBps: 0,
    };
  }
}

function buildDnsFixSuggestion(domain: string, failCount: number): string | null {
  if (failCount <= 0) {
    return null;
  }
  return `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; adkim=s; aspf=s`;
}

export class DmarcForensicHubRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateDmarcReportInput,
  ): Promise<{ record: DmarcReportRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f47_dmarc_reports
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<DmarcReportRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `dmarc_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const reportType: DmarcReportType = input.reportType ?? 'rua';
    const domain = input.domain.toLowerCase();
    const metrics = parseDmarcXml(input.rawXml);
    const status: DmarcReportStatus = metrics.failCount > 0 ? 'alerted' : 'ingested';
    const dnsFixSuggestion = buildDnsFixSuggestion(domain, metrics.failCount);
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${domain}|${reportType}|${metrics.totalMessages}|${metrics.passCount}|${metrics.failCount}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f47_dmarc_reports
           (id, tenant_id, idempotency_key, domain, report_type, reporter_org,
            total_messages, pass_count, fail_count, spf_pass_rate_bps, dkim_pass_rate_bps,
            dns_fix_suggestion, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, ?15, ?15)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        domain,
        reportType,
        input.reporterOrg,
        metrics.totalMessages,
        metrics.passCount,
        metrics.failCount,
        metrics.spfPassRateBps,
        metrics.dkimPassRateBps,
        dnsFixSuggestion,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f47_usage (tenant_id, total_reports_ingested, total_failed_messages, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_reports_ingested = total_reports_ingested + 1,
           total_failed_messages = total_failed_messages + excluded.total_failed_messages,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, metrics.failCount, ts)
      .run();

    const created = await this.getById(tenantId, id);
    return { record: created, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<DmarcReportRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f47_dmarc_reports
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<DmarcReportRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<DmarcReportRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f47_dmarc_reports
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<DmarcReportRow>();
    if (!row) throw new DmarcReportNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateDmarcReportInput,
  ): Promise<DmarcReportRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new DmarcReportConflictError(
        `Version conflict for DMARC report ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextStatus = input.status !== undefined ? input.status : existing.status;
    const nextSuggestion =
      input.dnsFixSuggestion !== undefined ? input.dnsFixSuggestion : existing.dnsFixSuggestion;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.domain}|${existing.reportType}|${existing.totalMessages}|${existing.passCount}|${existing.failCount}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f47_dmarc_reports
            SET status = ?1,
                dns_fix_suggestion = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(
        nextStatus,
        nextSuggestion,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new DmarcReportConflictError(`Concurrent modification detected for DMARC report ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f47_dmarc_reports WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new DmarcReportNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<DmarcHubUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_reports_ingested, total_failed_messages, updated_at
           FROM prod_r25_f47_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_reports_ingested: number;
        total_failed_messages: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalReportsIngested: Number(row?.total_reports_ingested ?? 0),
      totalFailedMessages: Number(row?.total_failed_messages ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
