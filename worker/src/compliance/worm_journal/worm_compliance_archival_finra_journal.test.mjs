import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../../core/test_d1_helper.mjs';
import { WormArchiveConflictError, WormComplianceRepository } from './worm_compliance_archival_finra_journal_adapter.ts';

function setupDb() {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f75_worm_compliance_archival_finra_journal.sql', import.meta.url), 'utf8'));
  return db;
}

test('R25-F75: chains SHA-256 WORM entries and blocks deletion under COMPLIANCE lock', async () => {
  const db = setupDb();
  const repo = new WormComplianceRepository(db);
  const first = await repo.create('t1', {
    idempotencyKey: 'idem-75-1',
    messageId: '<trade-1@finra.test>',
    s3Bucket: 'finra-worm-archive-us',
    objectLockMode: 'COMPLIANCE',
    retentionYears: 7,
    rawPayloadDigest: 'abcdef1234567890',
  });
  assert.equal(first.record.chainPrevHash, '0'.repeat(64));
  assert.equal(first.record.chainEntryHash.length, 64);

  const second = await repo.create('t1', {
    idempotencyKey: 'idem-75-2',
    messageId: '<trade-2@finra.test>',
    s3Bucket: 'finra-worm-archive-us',
    objectLockMode: 'GOVERNANCE',
    retentionYears: 7,
    rawPayloadDigest: '1234567890abcdef',
  });
  assert.equal(second.record.chainPrevHash, first.record.chainEntryHash);

  await assert.rejects(() => repo.delete('t1', first.record.id), WormArchiveConflictError);
  assert.equal(await repo.delete('t1', second.record.id), true);

  const exported = await repo.update('t1', first.record.id, { expectedVersion: 1, status: 'siem_exported' });
  assert.equal(exported.status, 'siem_exported');
  assert.equal((await repo.getUsage('t1')).totalSiemExports, 1);
});
