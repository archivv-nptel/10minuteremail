import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../test_d1_helper.mjs';

import {
  validateScanEmailInput,
  validateUpdateVerdictInput,
} from './phishing_abuse_edge_sandbox_schema.ts';
import {
  buildAuditChecksumPayload,
  buildQuarantineHmacPayload,
  evaluatePhishingRisk,
  sha256Hex,
  verifyHmacSha256Hex,
} from './phishing_abuse_edge_sandbox_service.ts';
import {
  PhishingSandboxConflictError,
  PhishingSandboxNotFoundError,
  PhishingSandboxRepository,
} from './phishing_abuse_edge_sandbox_adapter.ts';

/**
 * Realistic in-memory Cloudflare D1 mock supporting `f06_phishing_sandbox_runs`
 * and immutable `f06_phishing_usage_ledger` with tenant isolation, idempotency,
 * optimistic locking, and soft-delete semantics.
 */
function createMockD1Database() {
  const runs = [];
  const ledger = [];

  function normalizeSql(sql) {
    return sql.replace(/\s+/g, ' ').trim();
  }

  return {
    runs,
    ledger,
    prepare(rawSql) {
      const sql = normalizeSql(rawSql);
      let bound = [];

      const statement = {
        bind(...args) {
          bound = args;
          return statement;
        },
        async first() {
          if (
            sql.startsWith('SELECT') &&
            sql.includes('FROM f06_phishing_sandbox_runs') &&
            sql.includes('idempotency_key = ?2')
          ) {
            const [tenantId, idemKey] = bound;
            const found = runs.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.idempotency_key === idemKey &&
                r.deleted_at === null,
            );
            return found ? { ...found } : null;
          }

          if (
            sql.startsWith('SELECT') &&
            sql.includes('FROM f06_phishing_sandbox_runs') &&
            sql.includes('id = ?2')
          ) {
            const [tenantId, id] = bound;
            const found = runs.find(
              (r) =>
                r.tenant_id === tenantId &&
                r.id === id &&
                r.deleted_at === null,
            );
            return found ? { ...found } : null;
          }

          throw new Error(`Unsupported mock D1 first() SQL: ${sql}`);
        },
        async all() {
          if (
            sql.startsWith('SELECT') &&
            sql.includes('FROM f06_phishing_sandbox_runs')
          ) {
            const [tenantId, limit] = bound;
            const results = runs
              .filter((r) => r.tenant_id === tenantId && r.deleted_at === null)
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .slice(0, Number(limit))
              .map((r) => ({ ...r }));
            return { success: true, results, meta: { changes: 0 } };
          }

          if (
            sql.startsWith('SELECT') &&
            sql.includes('FROM f06_phishing_usage_ledger')
          ) {
            const [tenantId, limit] = bound;
            const results = ledger
              .filter((r) => r.tenant_id === tenantId)
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .slice(0, Number(limit))
              .map((r) => ({ ...r }));
            return { success: true, results, meta: { changes: 0 } };
          }

          throw new Error(`Unsupported mock D1 all() SQL: ${sql}`);
        },
        async run() {
          if (sql.startsWith('INSERT INTO f06_phishing_sandbox_runs')) {
            const [
              id,
              tenant_id,
              idempotency_key,
              sender_email,
              subject,
              urls_json,
              risk_score,
              verdict,
              signals_json,
              audit_checksum,
              quarantine_hmac,
              status,
              version,
              created_at,
              updated_at,
            ] = bound;

            runs.push({
              id,
              tenant_id,
              idempotency_key,
              sender_email,
              subject,
              urls_json,
              risk_score,
              verdict,
              signals_json,
              audit_checksum,
              quarantine_hmac,
              status,
              version,
              created_at,
              updated_at,
              deleted_at: null,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (sql.startsWith('INSERT INTO f06_phishing_usage_ledger')) {
            const [id, tenant_id, run_id, action, latency_ms, created_at] =
              bound;
            ledger.push({
              id,
              tenant_id,
              run_id,
              action,
              latency_ms,
              created_at,
            });
            return { success: true, meta: { changes: 1 } };
          }

          if (
            sql.startsWith('UPDATE f06_phishing_sandbox_runs') &&
            sql.includes('SET verdict = ?1')
          ) {
            const [
              verdict,
              audit_checksum,
              quarantine_hmac,
              status,
              version,
              updated_at,
              tenant_id,
              id,
              expectedVersion,
            ] = bound;
            const target = runs.find(
              (r) =>
                r.tenant_id === tenant_id &&
                r.id === id &&
                r.version === expectedVersion &&
                r.deleted_at === null,
            );
            if (!target) {
              return { success: true, meta: { changes: 0 } };
            }
            target.verdict = verdict;
            target.audit_checksum = audit_checksum;
            target.quarantine_hmac = quarantine_hmac;
            target.status = status;
            target.version = version;
            target.updated_at = updated_at;
            return { success: true, meta: { changes: 1 } };
          }

          if (
            sql.startsWith('UPDATE f06_phishing_sandbox_runs') &&
            sql.includes('SET deleted_at = ?1')
          ) {
            const [deleted_at, tenant_id, id] = bound;
            const target = runs.find(
              (r) =>
                r.tenant_id === tenant_id &&
                r.id === id &&
                r.deleted_at === null,
            );
            if (!target) {
              return { success: true, meta: { changes: 0 } };
            }
            target.deleted_at = deleted_at;
            target.status = 'deleted';
            target.updated_at = deleted_at;
            return { success: true, meta: { changes: 1 } };
          }

          throw new Error(`Unsupported mock D1 run() SQL: ${sql}`);
        },
      };

      return statement;
    },
  };
}

const TEST_SIGNING_SECRET = 'r25-f06-test-hmac-signing-secret-v1';

describe('R25-F06 Phishing & Abuse Edge Sandbox — Layer 2', () => {
  it('validates scan and verdict update inputs strictly', () => {
    const validScan = validateScanEmailInput({
      senderEmail: 'alice@example.com',
      subject: 'Weekly newsletter',
      bodyText: 'Hello team, here are the weekly product notes.',
    });
    assert.equal(validScan.ok, true);
    if (validScan.ok) {
      assert.deepEqual(validScan.value.urls, []);
      assert.deepEqual(validScan.value.attachments, []);
    }

    const badEmail = validateScanEmailInput({
      senderEmail: 'not-an-email',
      subject: 'Hi',
      bodyText: 'Body',
    });
    assert.equal(badEmail.ok, false);

    const badAttachment = validateScanEmailInput({
      senderEmail: 'bob@example.com',
      subject: 'Invoice',
      bodyText: 'See attached',
      attachments: [{ filename: 'a.pdf', contentType: 'application/pdf', sizeBytes: -5 }],
    });
    assert.equal(badAttachment.ok, false);

    const validUpdate = validateUpdateVerdictInput({
      verdict: 'quarantine',
      expectedVersion: 1,
      analystNote: 'Escalated for manual review.',
    });
    assert.equal(validUpdate.ok, true);

    const badUpdate = validateUpdateVerdictInput({
      verdict: 'ignore',
      expectedVersion: 0,
    });
    assert.equal(badUpdate.ok, false);
  });

  it('scores clean email as allow and phishing email (homoglyph + dangerous attachment) as block', async () => {
    const clean = await evaluatePhishingRisk(
      {
        senderEmail: 'updates@example.com',
        subject: 'Sprint 42 Demo Notes',
        bodyText: 'Thanks everyone for joining the demo today.',
        urls: ['https://example.com/notes/42'],
        attachments: [
          { filename: 'notes.pdf', contentType: 'application/pdf', sizeBytes: 12040 },
        ],
      },
      { signingSecret: TEST_SIGNING_SECRET, tenantId: 'tenant-a', runId: 'run-clean' },
    );

    assert.equal(clean.verdict, 'allow');
    assert.equal(clean.riskScore, 0);
    assert.equal(clean.signals.length, 0);

    // Cyrillic 'а' (U+0430) in "pаypal.com" + punycode URL + IP-literal + credential text + .exe & .html attachments
    const phishing = await evaluatePhishingRisk(
      {
        senderEmail: 'security@p\u0430ypal-support.com',
        subject: 'Urgent action required: verify your account now',
        bodyText:
          'Your account has been suspended. Click here to verify and confirm your password at http://198.51.100.23/login',
        urls: ['https://xn--pypal-4ve.xyz/verify'],
        attachments: [
          {
            filename: 'invoice.pdf.exe',
            contentType: 'application/octet-stream',
            sizeBytes: 84210,
          },
          {
            filename: 'login-portal.html',
            contentType: 'text/html',
            sizeBytes: 4096,
          },
        ],
      },
      { signingSecret: TEST_SIGNING_SECRET, tenantId: 'tenant-a', runId: 'run-phish' },
    );

    assert.equal(phishing.verdict, 'block');
    assert.ok(phishing.riskScore >= 75, `Expected riskScore >= 75, got ${phishing.riskScore}`);
    const categories = new Set(phishing.signals.map((s) => s.category));
    assert.ok(categories.has('homoglyph'));
    assert.ok(categories.has('url'));
    assert.ok(categories.has('credential'));
    assert.ok(categories.has('attachment'));
  });

  it('produces verifiable WebCrypto SHA-256 audit checksums and HMAC-SHA256 quarantine seals', async () => {
    const input = {
      senderEmail: 'billing@xn--micrsoft-0za.com',
      subject: 'Invoice archive',
      bodyText: 'Please review the attached ISO image.',
      urls: [],
      attachments: [
        { filename: 'statement.iso', contentType: 'application/x-iso9660-image', sizeBytes: 512000 },
      ],
    };

    const result = await evaluatePhishingRisk(input, {
      signingSecret: TEST_SIGNING_SECRET,
      tenantId: 'tenant-crypto',
      runId: 'run-crypto-1',
      version: 1,
    });

    assert.match(result.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(result.quarantineHmac, /^[0-9a-f]{64}$/);

    const signalsHash = await sha256Hex(JSON.stringify(result.signals));
    const expectedAudit = await sha256Hex(
      buildAuditChecksumPayload({
        tenantId: 'tenant-crypto',
        runId: 'run-crypto-1',
        senderEmail: input.senderEmail,
        subject: input.subject,
        riskScore: result.riskScore,
        verdict: result.verdict,
        version: 1,
        signalsHash,
      }),
    );
    assert.equal(result.auditChecksum, expectedAudit);

    const hmacPayload = buildQuarantineHmacPayload({
      tenantId: 'tenant-crypto',
      runId: 'run-crypto-1',
      senderEmail: input.senderEmail,
      riskScore: result.riskScore,
      verdict: result.verdict,
    });
    assert.equal(
      await verifyHmacSha256Hex(TEST_SIGNING_SECRET, hmacPayload, result.quarantineHmac),
      true,
    );
    assert.equal(
      await verifyHmacSha256Hex('wrong-secret', hmacPayload, result.quarantineHmac),
      false,
    );
  });

  it('supports idempotency replay without duplicating runs or usage ledger entries', async () => {
    const db = createMockD1Database();
    const repo = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);

    const input = {
      senderEmail: 'alerts@xn--bank-login-99a.xyz',
      subject: 'Verify your account',
      bodyText: 'Please verify your account immediately.',
      urls: ['https://xn--bank-login-99a.xyz/auth'],
      attachments: [],
    };

    const first = await repo.createScan('tenant-idem', 'actor-1', input, 'idem-key-001');
    const second = await repo.createScan('tenant-idem', 'actor-1', input, 'idem-key-001');

    assert.equal(first.replayed, false);
    assert.equal(second.replayed, true);
    assert.equal(second.run.id, first.run.id);
    assert.equal(second.run.auditChecksum, first.run.auditChecksum);
    assert.equal(db.runs.length, 1);
    assert.equal(db.ledger.length, 1);
    assert.equal(db.ledger[0].action, 'scan');
  });

  it('enforces optimistic locking (409 Conflict) and recalculates SHA-256 audit checksum on updateVerdict', async () => {
    const db = createMockD1Database();
    const repo = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);

    const { run } = await repo.createScan('tenant-opt', 'actor-1', {
      senderEmail: 'notice@example.xyz',
      subject: 'Confirm your password',
      bodyText: 'Please confirm your password for your account.',
      urls: ['https://example.xyz/reset'],
      attachments: [
        { filename: 'script.js', contentType: 'application/javascript', sizeBytes: 1024 },
      ],
    });

    const updated = await repo.updateVerdict('tenant-opt', 'analyst-7', run.id, {
      verdict: 'allow',
      expectedVersion: 1,
      analystNote: 'Verified benign internal test.',
    });

    assert.equal(updated.version, 2);
    assert.equal(updated.verdict, 'allow');
    assert.equal(updated.status, 'reviewed');
    assert.notEqual(updated.auditChecksum, run.auditChecksum);
    assert.notEqual(updated.quarantineHmac, run.quarantineHmac);

    await assert.rejects(
      () =>
        repo.updateVerdict('tenant-opt', 'analyst-8', run.id, {
          verdict: 'block',
          expectedVersion: 1,
        }),
      (err) => {
        assert.ok(err instanceof PhishingSandboxConflictError);
        assert.equal(err.status, 409);
        assert.equal(err.expectedVersion, 1);
        assert.equal(err.actualVersion, 2);
        return true;
      },
    );
  });

  it('soft-deletes runs while preserving immutable usage ledger rows', async () => {
    const db = createMockD1Database();
    const repo = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);

    const { run } = await repo.createScan('tenant-del', 'actor-1', {
      senderEmail: 'sender@example.com',
      subject: 'Attachment check',
      bodyText: 'Check this screensaver file.',
      urls: [],
      attachments: [
        { filename: 'promo.scr', contentType: 'application/octet-stream', sizeBytes: 2048 },
      ],
    });

    await repo.updateVerdict('tenant-del', 'analyst-1', run.id, {
      verdict: 'block',
      expectedVersion: 1,
    });

    const delResult = await repo.deleteScan('tenant-del', 'admin-1', run.id);
    assert.equal(delResult.deleted, true);
    assert.equal(delResult.id, run.id);

    const fetched = await repo.getScan('tenant-del', run.id);
    assert.equal(fetched, null);

    const listed = await repo.listScans('tenant-del');
    assert.equal(listed.length, 0);

    await assert.rejects(
      () => repo.deleteScan('tenant-del', 'admin-1', run.id),
      (err) => {
        assert.ok(err instanceof PhishingSandboxNotFoundError);
        assert.equal(err.status, 404);
        return true;
      },
    );

    // Immutable usage ledger retains all 3 lifecycle events
    const ledgerRows = await repo.listUsageLedger('tenant-del');
    assert.equal(ledgerRows.length, 3);
    const actions = ledgerRows.map((row) => row.action).sort();
    assert.deepEqual(actions, ['scan', 'soft_delete', 'verdict_update']);
  });

  it('enforces strict tenant isolation across read, list, update, delete, and idempotency', async () => {
    const db = createMockD1Database();
    const repo = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);

    const sharedInput = {
      senderEmail: 'info@example.com',
      subject: 'Hello',
      bodyText: 'Routine message.',
      urls: [],
      attachments: [],
    };

    const tenantARun = await repo.createScan(
      'tenant-alpha',
      'actor-a',
      sharedInput,
      'shared-idem-key',
    );
    const tenantBRun = await repo.createScan(
      'tenant-beta',
      'actor-b',
      sharedInput,
      'shared-idem-key',
    );

    // Same idempotency key in different tenants must NOT replay across tenants
    assert.equal(tenantBRun.replayed, false);
    assert.notEqual(tenantBRun.run.id, tenantARun.run.id);

    assert.equal(await repo.getScan('tenant-beta', tenantARun.run.id), null);
    assert.equal((await repo.listScans('tenant-alpha')).length, 1);
    assert.equal((await repo.listScans('tenant-beta')).length, 1);

    await assert.rejects(
      () =>
        repo.updateVerdict('tenant-beta', 'actor-b', tenantARun.run.id, {
          verdict: 'block',
          expectedVersion: 1,
        }),
      PhishingSandboxNotFoundError,
    );

    await assert.rejects(
      () => repo.deleteScan('tenant-beta', 'actor-b', tenantARun.run.id),
      PhishingSandboxNotFoundError,
    );
  });
});

it('retains only HTTP(S) origins in storage, replay and listing', async () => {
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/migrations/r25-f06_phishing_abuse_edge_sandbox.sql', import.meta.url), 'utf8'));
  const input = {
    senderEmail: 'sender@example.test', subject: 'Synthetic scan', bodyText: 'Synthetic message.',
    urls: [
      'https://fixture-user:example-value@example.test/private-path?fixture=example-value#private-fragment',
      'https://example.test/duplicate',
      'mailto:hidden@example.test',
      'not a URL',
    ],
    attachments: [],
  };
  const fresh = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);
  const { run } = await fresh.createScan('tenant-fixture', 'tester', input, 'report-1');
  assert.deepEqual(run.urls, ['https://example.test']);
  assert.ok(run.signals.some(signal => signal.code === 'URL_USERINFO_OBFUSCATION'));
  const persisted = await db.prepare('SELECT urls_json FROM f06_phishing_sandbox_runs WHERE id = ?')
    .bind(run.id).first('urls_json');
  assert.deepEqual(JSON.parse(persisted), ['https://example.test']);
  assert.doesNotMatch(JSON.stringify(run), /private-path|private-fragment|example-value|fixture-user/);

  // Older rows may contain complete URLs. Do not return them on subsequent reads.
  await db.prepare('UPDATE f06_phishing_sandbox_runs SET urls_json = ? WHERE id = ?')
    .bind(JSON.stringify(input.urls), run.id).run();
  const reloaded = new PhishingSandboxRepository(db, TEST_SIGNING_SECRET);
  const replay = await reloaded.createScan('tenant-fixture', 'tester', input, 'report-1');
  assert.equal(replay.replayed, true);
  assert.deepEqual(replay.run.urls, ['https://example.test']);
  assert.equal(replay.run.auditChecksum, run.auditChecksum);
  const list = await reloaded.listScans('tenant-fixture');
  assert.deepEqual(list[0].urls, ['https://example.test']);
  assert.deepEqual(await reloaded.listScans('other-tenant'), []);
});
