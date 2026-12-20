import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  EmailLintConflictError,
  EmailLintNotFoundError,
  EmailQaLinterRepository,
} from './html_dark_mode_wcag_email_qa_linter_adapter.ts';
import {
  validateCreateEmailLintInput,
  validateUpdateEmailLintInput,
} from './html_dark_mode_wcag_email_qa_linter_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f46_lint_reports (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      template_name TEXT NOT NULL,
      target_clients_json TEXT NOT NULL,
      outlook_bug_count INTEGER NOT NULL DEFAULT 0,
      dark_mode_issues INTEGER NOT NULL DEFAULT 0,
      wcag_violations INTEGER NOT NULL DEFAULT 0,
      score_pct INTEGER NOT NULL DEFAULT 100,
      issues_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'passed',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f46_usage (
      tenant_id TEXT PRIMARY KEY,
      total_lint_runs INTEGER NOT NULL DEFAULT 0,
      total_issues_found INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );
  `);
  return {
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          return sqlite.prepare(sql).get(...this._params) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...this._params), success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}

const CLEAN_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta name="color-scheme" content="light dark">
  <style>
    @media (prefers-color-scheme: dark) {
      body { background-color: #111111; color: #f5f5f5; }
    }
  </style>
</head>
<body>
  <table role="presentation" width="100%">
    <tr>
      <td>
        <img src="https://example.com/logo.png" alt="Company Logo">
      </td>
    </tr>
  </table>
</body>
</html>`;

const BUGGY_HTML = `<!doctype html>
<html>
<head>
  <style>
    .wrap { display: flex; display: grid; position: fixed; border-radius: 8px; }
  </style>
</head>
<body>
  <table width="100%">
    <tr>
      <td>
        <img src="https://example.com/banner.png">
      </td>
    </tr>
  </table>
</body>
</html>`;

describe('R25-F46 HTML, Dark-Mode & WCAG Email QA Linter', () => {
  it('validates create and update payloads strictly', () => {
    assert.equal(validateCreateEmailLintInput(null).ok, false);
    assert.equal(
      validateCreateEmailLintInput({ idempotencyKey: 'ab', templateName: 'Welcome', htmlSource: '<p>hi</p>' }).ok,
      false,
    );
    assert.equal(
      validateCreateEmailLintInput({ idempotencyKey: 'idem-f46-1', templateName: 'A', htmlSource: '<p>hi</p>' }).ok,
      false,
    );
    assert.equal(
      validateCreateEmailLintInput({ idempotencyKey: 'idem-f46-1', templateName: 'Welcome', htmlSource: '   ' }).ok,
      false,
    );
    assert.equal(
      validateCreateEmailLintInput({
        idempotencyKey: 'idem-f46-1',
        templateName: 'Welcome',
        htmlSource: '<p>hi</p>',
        targetClients: ['unsupported_client'],
      }).ok,
      false,
    );
    const valid = validateCreateEmailLintInput({
      idempotencyKey: 'idem-f46-1',
      templateName: 'Welcome Email',
      htmlSource: CLEAN_HTML,
    });
    assert.equal(valid.ok, true);
    assert.deepEqual(valid.value.targetClients, ['outlook_win', 'gmail_web', 'apple_mail']);
    assert.equal(valid.value.enforceDarkMode, true);
    assert.equal(valid.value.enforceWcagAa, true);

    assert.equal(validateUpdateEmailLintInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateEmailLintInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
    assert.equal(validateUpdateEmailLintInput({ expectedVersion: 1, status: 'passed' }).ok, true);
  });

  it('passes clean accessible HTML with dark-mode support', async () => {
    const repo = new EmailQaLinterRepository(createTestD1());
    const result = await repo.create('tenant-a', {
      idempotencyKey: 'idem-clean-1',
      templateName: 'Clean Transactional',
      htmlSource: CLEAN_HTML,
    });
    assert.equal(result.replayed, false);
    assert.equal(result.record.status, 'passed');
    assert.equal(result.record.scorePct, 100);
    assert.equal(result.record.outlookBugCount, 0);
    assert.equal(result.record.darkModeIssues, 0);
    assert.equal(result.record.wcagViolations, 0);
    assert.equal(result.record.issues.length, 0);
    assert.match(result.record.auditChecksum, /^[a-f0-9]{64}$/);
  });

  it('flags exact Outlook, dark-mode, and WCAG issues on buggy HTML', async () => {
    const repo = new EmailQaLinterRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-buggy-1',
      templateName: 'Broken Promo',
      htmlSource: BUGGY_HTML,
    });
    assert.equal(record.status, 'failed');
    assert.equal(record.outlookBugCount, 4);
    assert.equal(record.darkModeIssues, 2);
    assert.equal(record.wcagViolations, 3);
    assert.equal(record.issues.length, 9);
    const ruleIds = new Set(record.issues.map((i) => i.ruleId));
    assert.deepEqual(
      ruleIds,
      new Set([
        'OUTLOOK_FLEX_UNSUPPORTED',
        'OUTLOOK_GRID_UNSUPPORTED',
        'OUTLOOK_POSITION_FIXED',
        'OUTLOOK_BORDER_RADIUS_NO_VML',
        'DARK_MODE_META_MISSING',
        'DARK_MODE_MEDIA_QUERY_MISSING',
        'WCAG_HTML_LANG_MISSING',
        'WCAG_IMG_ALT_MISSING',
        'WCAG_TABLE_ROLE_MISSING',
      ]),
    );
    assert.equal(record.scorePct, 5);
  });

  it('replays idempotently, isolates tenants, enforces optimistic locking, and keeps usage immutable on delete', async () => {
    const repo = new EmailQaLinterRepository(createTestD1());
    const first = await repo.create('tenant-a', {
      idempotencyKey: 'idem-replay-1',
      templateName: 'Onboarding V1',
      htmlSource: BUGGY_HTML,
    });
    assert.equal(first.replayed, false);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-replay-1',
      templateName: 'Onboarding V1',
      htmlSource: CLEAN_HTML,
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    const otherList = await repo.list('tenant-b');
    assert.equal(otherList.length, 0);
    await assert.rejects(() => repo.getById('tenant-b', first.record.id), EmailLintNotFoundError);

    const updated = await repo.update('tenant-a', first.record.id, {
      templateName: 'Onboarding V2',
      status: 'warnings',
      expectedVersion: 1,
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.templateName, 'Onboarding V2');
    assert.equal(updated.status, 'warnings');

    await assert.rejects(
      () =>
        repo.update('tenant-a', first.record.id, {
          status: 'passed',
          expectedVersion: 1,
        }),
      EmailLintConflictError,
    );

    await repo.delete('tenant-a', first.record.id);
    await assert.rejects(() => repo.getById('tenant-a', first.record.id), EmailLintNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalLintRuns, 1);
    assert.equal(usage.totalIssuesFound, 9);
  });
});
