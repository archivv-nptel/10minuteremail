import type {
  CreateEmailLintInput,
  EmailLinterUsageSummary,
  EmailLintIssue,
  EmailLintReportRecord,
  EmailLintStatus,
  TargetClient,
  UpdateEmailLintInput,
} from './html_dark_mode_wcag_email_qa_linter_schema.ts';

export class EmailLintNotFoundError extends Error {
  constructor(id: string) {
    super(`Email lint report not found: ${id}`);
    this.name = 'EmailLintNotFoundError';
  }
}

export class EmailLintConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EmailLintConflictError';
  }
}

interface EmailLintReportRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  template_name: string;
  target_clients_json: string;
  outlook_bug_count: number;
  dark_mode_issues: number;
  wcag_violations: number;
  score_pct: number;
  issues_json: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface LintAnalysis {
  outlookBugCount: number;
  darkModeIssues: number;
  wcagViolations: number;
  scorePct: number;
  issues: EmailLintIssue[];
  status: EmailLintStatus;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: EmailLintReportRow): EmailLintReportRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    templateName: row.template_name,
    targetClients: JSON.parse(row.target_clients_json) as TargetClient[],
    outlookBugCount: Number(row.outlook_bug_count),
    darkModeIssues: Number(row.dark_mode_issues),
    wcagViolations: Number(row.wcag_violations),
    scorePct: Number(row.score_pct),
    issues: JSON.parse(row.issues_json) as EmailLintIssue[],
    status: row.status as EmailLintStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function analyzeEmailHtml(
  htmlSource: string,
  targetClients: TargetClient[],
  enforceDarkMode: boolean,
  enforceWcagAa: boolean,
): LintAnalysis {
  const issues: EmailLintIssue[] = [];
  let outlookBugCount = 0;
  let darkModeIssues = 0;
  let wcagViolations = 0;

  const checkOutlook = targetClients.includes('outlook_win') || targetClients.includes('all');

  if (checkOutlook) {
    if (/display\s*:\s*flex\b/i.test(htmlSource)) {
      outlookBugCount += 1;
      issues.push({
        ruleId: 'OUTLOOK_FLEX_UNSUPPORTED',
        severity: 'error',
        client: 'outlook_win',
        message: 'Outlook for Windows (Word engine) does not support CSS `display: flex`.',
        autoFixHint: 'Replace flex container with a layout `<table role="presentation">` using `<td>` columns.',
      });
    }
    if (/display\s*:\s*grid\b/i.test(htmlSource)) {
      outlookBugCount += 1;
      issues.push({
        ruleId: 'OUTLOOK_GRID_UNSUPPORTED',
        severity: 'error',
        client: 'outlook_win',
        message: 'Outlook for Windows (Word engine) does not support CSS `display: grid`.',
        autoFixHint: 'Convert CSS grid layout into nested `<table role="presentation">` rows and cells.',
      });
    }
    if (/position\s*:\s*fixed\b/i.test(htmlSource)) {
      outlookBugCount += 1;
      issues.push({
        ruleId: 'OUTLOOK_POSITION_FIXED',
        severity: 'error',
        client: 'outlook_win',
        message: 'Outlook for Windows does not support CSS `position: fixed`.',
        autoFixHint: 'Remove `position: fixed` and use normal document flow with table alignment.',
      });
    }
    if (/border-radius\s*:/i.test(htmlSource) && !/v:roundrect|vml/i.test(htmlSource)) {
      outlookBugCount += 1;
      issues.push({
        ruleId: 'OUTLOOK_BORDER_RADIUS_NO_VML',
        severity: 'warning',
        client: 'outlook_win',
        message: '`border-radius` is ignored in Outlook for Windows without a VML `<v:roundrect>` fallback.',
        autoFixHint: 'Wrap rounded buttons/containers in an MSO conditional `<v:roundrect>` VML block.',
      });
    }
  }

  if (enforceDarkMode) {
    if (!/<meta[^>]+name=["']color-scheme["']/i.test(htmlSource)) {
      darkModeIssues += 1;
      issues.push({
        ruleId: 'DARK_MODE_META_MISSING',
        severity: 'warning',
        client: 'apple_mail',
        message: 'Missing `<meta name="color-scheme" content="light dark">` declaration for dark-mode clients.',
        autoFixHint: 'Add `<meta name="color-scheme" content="light dark">` inside `<head>`.',
      });
    }
    if (!/@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)/i.test(htmlSource)) {
      darkModeIssues += 1;
      issues.push({
        ruleId: 'DARK_MODE_MEDIA_QUERY_MISSING',
        severity: 'warning',
        client: 'ios_mail',
        message: 'Missing `@media (prefers-color-scheme: dark)` stylesheet override.',
        autoFixHint: 'Add a `@media (prefers-color-scheme: dark)` block in `<style>` with accessible contrast.',
      });
    }
  }

  if (enforceWcagAa) {
    if (!/<html\b[^>]*\blang\s*=\s*["']?[a-zA-Z-]+/i.test(htmlSource)) {
      wcagViolations += 1;
      issues.push({
        ruleId: 'WCAG_HTML_LANG_MISSING',
        severity: 'error',
        client: 'all',
        message: 'Missing `lang` attribute on `<html>` element (WCAG 3.1.1).',
        autoFixHint: 'Set `<html lang="en">` (or the template locale) on the root element.',
      });
    }

    const imgTags = htmlSource.match(/<img\b[^>]*>/gi) ?? [];
    for (const tag of imgTags) {
      if (!/\balt\s*=/i.test(tag)) {
        wcagViolations += 1;
        issues.push({
          ruleId: 'WCAG_IMG_ALT_MISSING',
          severity: 'error',
          client: 'all',
          message: 'Image element `<img>` is missing an `alt` attribute (WCAG 1.1.1).',
          autoFixHint: 'Add descriptive `alt="..."` text, or `alt=""` for purely decorative images.',
        });
      }
    }

    const tableTags = htmlSource.match(/<table\b[^>]*>/gi) ?? [];
    for (const tag of tableTags) {
      if (!/\brole\s*=\s*["'](?:presentation|none)["']/i.test(tag)) {
        wcagViolations += 1;
        issues.push({
          ruleId: 'WCAG_TABLE_ROLE_MISSING',
          severity: 'warning',
          client: 'all',
          message: 'Layout `<table>` is missing `role="presentation"` (WCAG 1.3.1).',
          autoFixHint: 'Add `role="presentation"` to layout tables so screen readers skip table announcements.',
        });
      }
    }
  }

  const errorCount = issues.filter((issue) => issue.severity === 'error').length;
  const warningCount = issues.filter((issue) => issue.severity === 'warning').length;
  const scorePct = Math.max(0, Math.min(100, 100 - errorCount * 15 - warningCount * 5));
  const status: EmailLintStatus =
    errorCount > 0 ? 'failed' : warningCount > 0 ? 'warnings' : 'passed';

  return {
    outlookBugCount,
    darkModeIssues,
    wcagViolations,
    scorePct,
    issues,
    status,
  };
}

export class EmailQaLinterRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateEmailLintInput,
  ): Promise<{ record: EmailLintReportRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f46_lint_reports
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<EmailLintReportRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `elint_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const targetClients: TargetClient[] = input.targetClients ?? [
      'outlook_win',
      'gmail_web',
      'apple_mail',
    ];
    const enforceDarkMode = input.enforceDarkMode ?? true;
    const enforceWcagAa = input.enforceWcagAa ?? true;

    const analysis = analyzeEmailHtml(
      input.htmlSource,
      targetClients,
      enforceDarkMode,
      enforceWcagAa,
    );

    const targetClientsJson = JSON.stringify(targetClients);
    const issuesJson = JSON.stringify(analysis.issues);
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.templateName}|${analysis.scorePct}|${analysis.status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f46_lint_reports
           (id, tenant_id, idempotency_key, template_name, target_clients_json,
            outlook_bug_count, dark_mode_issues, wcag_violations, score_pct,
            issues_json, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?13)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.templateName,
        targetClientsJson,
        analysis.outlookBugCount,
        analysis.darkModeIssues,
        analysis.wcagViolations,
        analysis.scorePct,
        issuesJson,
        analysis.status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f46_usage (tenant_id, total_lint_runs, total_issues_found, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_lint_runs = total_lint_runs + 1,
           total_issues_found = total_issues_found + excluded.total_issues_found,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, analysis.issues.length, ts)
      .run();

    const created = await this.getById(tenantId, id);
    return { record: created, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<EmailLintReportRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f46_lint_reports
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<EmailLintReportRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<EmailLintReportRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f46_lint_reports
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<EmailLintReportRow>();
    if (!row) throw new EmailLintNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateEmailLintInput,
  ): Promise<EmailLintReportRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new EmailLintConflictError(
        `Version conflict for email lint report ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextTemplateName =
      input.templateName !== undefined ? input.templateName : existing.templateName;
    const nextStatus = input.status !== undefined ? input.status : existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${nextTemplateName}|${existing.scorePct}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f46_lint_reports
            SET template_name = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(
        nextTemplateName,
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
      throw new EmailLintConflictError(`Concurrent modification detected for email lint report ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f46_lint_reports WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new EmailLintNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<EmailLinterUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_lint_runs, total_issues_found, updated_at
           FROM prod_r25_f46_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_lint_runs: number;
        total_issues_found: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalLintRuns: Number(row?.total_lint_runs ?? 0),
      totalIssuesFound: Number(row?.total_issues_found ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
