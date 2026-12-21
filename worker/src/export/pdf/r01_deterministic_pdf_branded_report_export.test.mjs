import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
  validateCreateDocumentExportInput,
  validateUpdateDocumentExportInput,
} from './r01_deterministic_pdf_branded_report_export_schema.ts';
import {
  DocumentExportConflictError,
  DocumentExportNotFoundError,
  DocumentExportRepository,
  escapeHtml,
  serializeBrandedHtmlAndAst,
} from './r01_deterministic_pdf_branded_report_export_adapter.ts';

const SCHEMA_SQL = readFileSync(
  new URL('../../../../db/migrations/r25-f24_r01_deterministic_pdf_branded_report_export.sql', import.meta.url),
  'utf8',
);

function createDb() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);
  return {
    sqlite,
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          const row = sqlite.prepare(sql).get(...params);
          return row === undefined ? null : row;
        },
        async all() {
          return {
            results: sqlite.prepare(sql).all(...params),
            success: true,
            meta: { changes: 0 },
          };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...params);
          return {
            results: [],
            success: true,
            meta: { changes: Number(info.changes ?? 0) },
          };
        },
      };
      return stmt;
    },
  };
}

describe('R25-F24 R01 Deterministic PDF & Branded Report Export', () => {
  it('validates create and update inputs (positive and negative cases)', () => {
    const validCreate = validateCreateDocumentExportInput({
      templateName: 'quarterly_exec-v1.0',
      brandTitle: 'Acme Executive Report',
      pdfProfile: 'PDF/A-2b',
      sections: [{ heading: 'Summary', body: 'All KPIs are green.' }],
    });
    assert.equal(validCreate.ok, true);

    const defaultProfile = validateCreateDocumentExportInput({
      templateName: 'summary_report',
      brandTitle: 'Acme Default Profile',
      sections: [{ heading: 'Overview', body: 'Content body.' }],
    });
    assert.equal(defaultProfile.ok, true);
    if (defaultProfile.ok) {
      assert.equal(defaultProfile.value.pdfProfile, 'PDF/A-1b');
    }

    assert.equal(validateCreateDocumentExportInput(null).ok, false);
    assert.equal(validateCreateDocumentExportInput([]).ok, false);
    assert.equal(
      validateCreateDocumentExportInput({
        templateName: '../bad template',
        brandTitle: 'Acme',
        pdfProfile: 'PDF/A-1b',
        sections: [{ heading: 'H', body: 'B' }],
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDocumentExportInput({
        templateName: 'valid-template',
        brandTitle: 'Acme',
        pdfProfile: 'PDF/X-9',
        sections: [{ heading: 'H', body: 'B' }],
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDocumentExportInput({
        templateName: 'valid-template',
        brandTitle: 'Acme',
        pdfProfile: 'PDF/UA-1',
        sections: [],
      }).ok,
      false,
    );

    assert.equal(
      validateUpdateDocumentExportInput({ expectedVersion: 1, status: 'archived' }).ok,
      true,
    );
    assert.equal(validateUpdateDocumentExportInput({ expectedVersion: 0, status: 'archived' }).ok, false);
    assert.equal(validateUpdateDocumentExportInput({ expectedVersion: 1 }).ok, false);
    assert.equal(
      validateUpdateDocumentExportInput({ expectedVersion: 1, status: 'deleted' }).ok,
      false,
    );
  });

  it('escapes HTML safely and prevents XSS in serialized branded output', () => {
    const raw = `<script>alert("xss")</script> & 'single'`;
    assert.equal(
      escapeHtml(raw),
      '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#39;single&#39;',
    );

    const { serializedHtml, astManifestJson } = serializeBrandedHtmlAndAst({
      templateName: 'exec_summary',
      brandTitle: '<img src=x onerror=alert(1)> Brand',
      pdfProfile: 'PDF/UA-1',
      sections: [
        {
          heading: '<b>Security</b>',
          body: '<script>steal()</script> & "quotes" \'apos\'',
        },
      ],
    });

    assert.equal(serializedHtml.includes('<script>'), false);
    assert.equal(serializedHtml.includes('<img src=x'), false);
    assert.equal(serializedHtml.includes('&lt;script&gt;steal()&lt;/script&gt;'), true);
    assert.equal(serializedHtml.includes('&lt;img src=x onerror=alert(1)&gt; Brand'), true);

    const ast = JSON.parse(astManifestJson);
    assert.equal(ast.schemaVersion, '1.0');
    assert.equal(ast.sectionCount, 1);
    assert.equal(ast.nodes[0].type, 'header');
    assert.equal(ast.nodes[1].type, 'section');
  });

  it('produces deterministic output_sha256 across identical inputs', async () => {
    const db = createDb();
    const repo = new DocumentExportRepository(db, 'export-signing-secret-test');
    const payload = {
      templateName: 'board_deck_v2',
      brandTitle: 'Northstar Quarterly',
      pdfProfile: 'PDF/A-2b',
      sections: [
        { heading: 'Revenue', body: 'Line 1\r\nLine 2' },
        { heading: 'Outlook', body: 'Stable growth.' },
      ],
    };

    const first = await repo.create('tenant-a', payload);
    const second = await repo.create('tenant-b', {
      ...payload,
      sections: [
        { heading: 'Revenue', body: 'Line 1\nLine 2' },
        { heading: 'Outlook', body: 'Stable growth.' },
      ],
    });

    assert.equal(first.record.outputSha256, second.record.outputSha256);
    assert.equal(first.record.serializedHtml, second.record.serializedHtml);
    assert.equal(first.record.astManifestJson, second.record.astManifestJson);
    assert.notEqual(first.record.id, second.record.id);
    assert.notEqual(first.record.exportHmac, second.record.exportHmac);
  });

  it('enforces idempotency, tenant isolation, optimistic locking, and immutable usage ledger on soft delete', async () => {
    const db = createDb();
    const repo = new DocumentExportRepository(db, 'export-signing-secret-test');

    const c1 = await repo.create(
      'tenant-a',
      {
        templateName: 'audit_pack',
        brandTitle: 'Acme Audit 2026',
        pdfProfile: 'PDF/A-1b',
        sections: [{ heading: 'Controls', body: 'SOC 2 passed.' }],
      },
      'idem-export-1',
    );
    assert.equal(c1.replayed, false);
    assert.equal(c1.record.version, 1);
    assert.equal(c1.record.status, 'queued');

    const c2 = await repo.create(
      'tenant-a',
      {
        templateName: 'audit_pack',
        brandTitle: 'Acme Audit 2026',
        pdfProfile: 'PDF/A-1b',
        sections: [{ heading: 'Controls', body: 'SOC 2 passed.' }],
      },
      'idem-export-1',
    );
    assert.equal(c2.replayed, true);
    assert.equal(c2.record.id, c1.record.id);

    const listed = await repo.list('tenant-a');
    assert.equal(listed.length, 1);
    assert.equal((await repo.list('tenant-b')).length, 0);

    // Cross-tenant isolation
    assert.equal(await repo.getById('tenant-b', c1.record.id), null);
    await assert.rejects(
      () => repo.update('tenant-b', c1.record.id, { expectedVersion: 1, status: 'archived' }),
      DocumentExportNotFoundError,
    );
    await assert.rejects(() => repo.softDelete('tenant-b', c1.record.id), DocumentExportNotFoundError);

    // Optimistic locking update
    const updated = await repo.update('tenant-a', c1.record.id, {
      expectedVersion: 1,
      status: 'archived',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'archived');
    assert.equal(updated.outputSha256, c1.record.outputSha256);

    await assert.rejects(
      () => repo.update('tenant-a', c1.record.id, { expectedVersion: 1, status: 'queued' }),
      DocumentExportConflictError,
    );

    // Soft delete preserves immutable usage ledger
    await repo.softDelete('tenant-a', c1.record.id);
    assert.equal(await repo.getById('tenant-a', c1.record.id), null);
    assert.equal((await repo.list('tenant-a')).length, 0);

    // Ledger events for tenant-a: create, create_replay, update, delete
    assert.equal(await repo.countUsageEvents('tenant-a'), 4);
    assert.equal(await repo.countUsageEvents('tenant-b'), 0);
  });
});

it('exposes only source artifacts and refuses to claim that a PDF was rendered', async () => {
  const db = createDb();
  const repo = new DocumentExportRepository(db, 'fixture-key');
  const input = {
    templateName: 'synthetic', brandTitle: 'Example', pdfProfile: 'PDF/A-2b',
    sections: [{ heading: 'A', body: 'Source only' }],
  };
  const { record } = await repo.create('tenant', input);
  assert.equal(record.status, 'queued');
  assert.equal(record.artifactKind, 'html+ast');
  assert.equal(record.pdfReady, false);
  assert.equal(validateUpdateDocumentExportInput({ expectedVersion: 1, status: 'rendered' }).ok, false);
  await assert.rejects(() => repo.update('tenant', record.id, {
    expectedVersion: 1, status: 'rendered',
  }), /queued or archived/);
  // Legacy metadata says rendered, but no PDF bytes have ever been stored by this adapter.
  await db.prepare("UPDATE f24_document_export_jobs SET status = 'rendered' WHERE id = ?").bind(record.id).run();
  assert.equal((await repo.getById('tenant', record.id)).status, 'queued');
  const revised = await repo.update('tenant', record.id, { expectedVersion: 1, brandTitle: 'Revised' });
  assert.equal(revised.status, 'queued');
  assert.equal(revised.pdfReady, false);
  assert.equal((await repo.list('tenant'))[0].pdfReady, false);
  await assert.rejects(() => repo.create('tenant', { ...input, sections: Array.from({ length: 5 }, () => ({
    heading: 'B', body: 'বাংলা'.repeat(3800),
  })) }), /256 KiB/);
  assert.equal((await repo.list('tenant')).length, 1);
  assert.equal(await repo.countUsageEvents('tenant'), 2);
});
