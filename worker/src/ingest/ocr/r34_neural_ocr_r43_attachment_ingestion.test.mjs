import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  OcrExtractionConflictError,
  OcrExtractionNotFoundError,
  OcrExtractionRepository,
  extractWordBoxesAndMarkdownTables,
} from './r34_neural_ocr_r43_attachment_ingestion_adapter.ts';
import {
  selectConfidenceRoutedEngine,
  validateCreateOcrExtractionInput,
  validateUpdateOcrExtractionInput,
} from './r34_neural_ocr_r43_attachment_ingestion_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = fs.readFileSync(new URL('../../../../db/migrations/r25-f30_r34_neural_ocr_r43_attachment_ingestion.sql', import.meta.url), 'utf8');
  sqlite.exec(ddl);
  return {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(sql).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(sql).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(sql).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F30 schema validation & confidence-routed engine tiers', () => {
  assert.equal(selectConfidenceRoutedEngine(0.95), 'tesseract_fast');
  assert.equal(selectConfidenceRoutedEngine(0.82), 'surya_layout');
  assert.equal(selectConfidenceRoutedEngine(0.65), 'paddle_ocr');
  assert.equal(selectConfidenceRoutedEngine(0.45), 'minicpm_v_fallback');

  assert.equal(
    validateCreateOcrExtractionInput({
      filename: '../etc/passwd',
      mimeType: 'application/pdf',
      pageCount: 1,
      rawTextLines: ['hello'],
      estimatedConfidence: 0.9,
    }).ok,
    false,
  );
  assert.equal(
    validateCreateOcrExtractionInput({
      filename: 'invoice.pdf',
      mimeType: 'text/plain',
      pageCount: 1,
      rawTextLines: ['hello'],
      estimatedConfidence: 0.9,
    }).ok,
    false,
  );
  assert.equal(validateUpdateOcrExtractionInput({ expectedVersion: 1 }).ok, false);
});

test('R25-F30 extracts word bounding boxes, Markdown tables, and enforces idempotency/isolation/locking/ledger', async () => {
  const extracted = extractWordBoxesAndMarkdownTables(
    ['Invoice | Amount', 'Domain | $12.00', 'Relay | $29.00'],
    0.93,
  );
  assert.ok(extracted.wordBoxes.length >= 6);
  assert.ok(extracted.markdownTables.includes('| Invoice | Amount |'));
  assert.ok(extracted.markdownTables.includes('| --- | --- |'));

  const db = createSqliteD1();
  const repo = new OcrExtractionRepository(db, 'test-f30-signing-secret-123456');

  const created = await repo.create(
    'tenant-a',
    {
      filename: 'statement.pdf',
      mimeType: 'application/pdf',
      pageCount: 2,
      rawTextLines: ['Item | Cost', 'Plan | $29'],
      estimatedConfidence: 0.94,
    },
    'idem-f30-1',
  );
  assert.equal(created.replayed, false);
  assert.equal(created.record.routedEngine, 'tesseract_fast');
  assert.equal(created.record.status, 'completed');

  const replayed = await repo.create(
    'tenant-a',
    {
      filename: 'statement.pdf',
      mimeType: 'application/pdf',
      pageCount: 2,
      rawTextLines: ['Item | Cost'],
      estimatedConfidence: 0.5,
    },
    'idem-f30-1',
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.record.id, created.record.id);

  assert.equal(await repo.getById('tenant-b', created.record.id), null);

  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    estimatedConfidence: 0.55,
    status: 'needs_review',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.routedEngine, 'minicpm_v_fallback');

  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'archived' }),
    OcrExtractionConflictError,
  );

  const usageBefore = await repo.countUsageEvents('tenant-a');
  await repo.softDelete('tenant-a', created.record.id);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBefore + 1);
  await assert.rejects(() => repo.softDelete('tenant-a', created.record.id), OcrExtractionNotFoundError);
});
