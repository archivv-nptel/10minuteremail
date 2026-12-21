import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import {
  JmapBridgeConflictError,
  JmapBridgeNotFoundError,
  JmapImapBridgeRepository,
} from './jmap_imap_edge_bridge_protocol_adapter.ts';
import {
  DEFAULT_CPU_QUOTA_MS,
  DEFAULT_RAM_QUOTA_MB,
  validateCreateBridgeSessionInput,
  validateUpdateBridgeSessionInput,
} from './jmap_imap_edge_bridge_protocol_schema.ts';
import {
  enforceIsolateQuotas,
  signBridgeSession,
  translateImapToJmapState,
  translateJmapToImapState,
} from './jmap_imap_edge_bridge_protocol_service.ts';

const SIGNING_SECRET = 'r25-f08-edge-bridge-test-hmac-secret-2026';

// Run the repository SQL against SQLite, with D1-style ordered transactional batches.
function createTestD1(context) {
  const db = new DatabaseSync(':memory:');
  context.after(() => db.close());
  db.exec(readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8'));
  return {
    exec: (sql) => db.exec(sql),
    count: (table) => db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n,
    prepare(sql) {
      const stmt = db.prepare(sql);
      let args = {};
      return {
        bind(...values) {
          args = Object.fromEntries(values.map((value, index) => [`?${index + 1}`, value]));
          return this;
        },
        async first() { return stmt.get(args) ?? null; },
        async all() { return { success: true, results: stmt.all(args) }; },
        run() { return { success: true, meta: { changes: Number(stmt.run(args).changes) } }; },
      };
    },
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((stmt) => stmt.run());
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

describe('R25-F08 JMAP/IMAP Edge Bridge Protocol (Layer 2 Unit Suite)', () => {
  it('persists one session and one usage for concurrent retries; a deleted key cannot reopen it', async (t) => {
    const db = createTestD1(t);
    const repo = new JmapImapBridgeRepository(db, SIGNING_SECRET);
    const input = { protocol: 'imap', accountId: 'fixture', capabilities: ['imap4rev2'], cpuQuotaMs: 50, ramQuotaMb: 64 };
    const results = await Promise.all(Array.from({ length: 8 }, () => repo.createSession('a', 'fixture', input, 'retry')));
    const id = results[0].session.id;
    assert.ok(results.every((r) => r.session.id === id));
    assert.equal(results.filter((r) => !r.replayed).length, 1);
    assert.equal(db.count('f08_jmap_usage_ledger'), 1);
    await repo.deleteSession('a', 'fixture', id);
    await assert.rejects(repo.createSession('a', 'fixture', input, 'retry'), JmapBridgeConflictError);
    assert.equal(db.count('f08_jmap_usage_ledger'), 2);
  });

  it('rolls back all mutations if usage persistence fails and rejects cursor regression', async (t) => {
    const db = createTestD1(t);
    const repo = new JmapImapBridgeRepository(db, SIGNING_SECRET);
    const input = { protocol: 'imap', accountId: 'fixture', capabilities: ['imap4rev2'], cpuQuotaMs: 50, ramQuotaMb: 64 };
    const failUsage = () => db.exec(`CREATE TRIGGER fail_usage BEFORE INSERT ON f08_jmap_usage_ledger
      BEGIN SELECT RAISE(ABORT, 'fixture usage failure'); END;`);
    failUsage();
    await assert.rejects(repo.createSession('a', 'fixture', input, 'retry'), /fixture usage failure/);
    assert.equal(db.count('f08_jmap_imap_sessions'), 0);
    db.exec('DROP TRIGGER fail_usage');
    const { session: { id } } = await repo.createSession('a', 'fixture', input, 'retry');
    await assert.rejects(repo.updateSession('a', 'fixture', id, { expectedVersion: 1, highestModseq: 0 }), /cannot move backwards/);
    failUsage();
    await assert.rejects(repo.updateSession('a', 'fixture', id, { expectedVersion: 1, status: 'suspended' }), /fixture usage failure/);
    await assert.rejects(repo.deleteSession('a', 'fixture', id), /fixture usage failure/);
    assert.equal((await repo.getSession('a', id)).version, 1);
    assert.equal(db.count('f08_jmap_usage_ledger'), 1);
  });

  it('validates allowed JMAP/IMAP capabilities with default quotas and rejects invalid capabilities', () => {
    const valid = validateCreateBridgeSessionInput({
      protocol: 'dual',
      accountId: 'acct-mail-01',
      capabilities: [
        'urn:ietf:params:jmap:core',
        'urn:ietf:params:jmap:mail',
        'imap4rev2',
        'condstore',
        'imap4rev2',
      ],
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.protocol, 'dual');
      assert.equal(valid.value.cpuQuotaMs, DEFAULT_CPU_QUOTA_MS);
      assert.equal(valid.value.ramQuotaMb, DEFAULT_RAM_QUOTA_MB);
      assert.deepEqual(valid.value.capabilities, [
        'urn:ietf:params:jmap:core',
        'urn:ietf:params:jmap:mail',
        'imap4rev2',
        'condstore',
      ]);
    }

    const invalidCap = validateCreateBridgeSessionInput({
      protocol: 'jmap',
      accountId: 'acct-mail-01',
      capabilities: ['urn:ietf:params:jmap:core', 'urn:evil:unknown:cap'],
    });
    assert.equal(invalidCap.ok, false);
    if (!invalidCap.ok) {
      assert.equal(invalidCap.code, 'F08_UNSUPPORTED_CAPABILITY');
    }

    const invalidProto = validateCreateBridgeSessionInput({
      protocol: 'pop3',
      accountId: 'acct-mail-01',
      capabilities: ['imap4rev2'],
    });
    assert.equal(invalidProto.ok, false);
  });

  it('deterministically translates JMAP state tokens <-> IMAP UIDVALIDITY/HIGHESTMODSEQ cursors', () => {
    const fromImap = translateImapToJmapState(1700000123, 98765);
    assert.equal(fromImap.jmapStateToken, 'jmap:u1700000123:m98765');
    assert.equal(fromImap.imapCursor, 'UIDVALIDITY=1700000123;HIGHESTMODSEQ=98765');

    const roundTrip = translateJmapToImapState(fromImap.jmapStateToken);
    assert.deepEqual(roundTrip, fromImap);

    assert.deepEqual(translateJmapToImapState(fromImap.imapCursor), fromImap);
    assert.throws(() => translateJmapToImapState('opaque-jmap-state-xyz'), /Unsupported bridge cursor/);
    assert.throws(() => translateJmapToImapState('jmap:u1:m9007199254740992'), RangeError);
  });

  it('validates requested CPU (5-500ms) and RAM (16-512MB) quota bounds', () => {
    assert.equal(enforceIsolateQuotas(5, 16).ok, true);
    assert.equal(enforceIsolateQuotas(500, 512).ok, true);
    assert.equal(enforceIsolateQuotas(4, 64).ok, false);
    assert.equal(enforceIsolateQuotas(501, 64).ok, false);
    assert.equal(enforceIsolateQuotas(50, 15).ok, false);
    assert.equal(enforceIsolateQuotas(50, 513).ok, false);

    const badCreateQuota = validateCreateBridgeSessionInput({
      protocol: 'imap',
      accountId: 'acct-q',
      capabilities: ['imap4rev2', 'idle'],
      cpuQuotaMs: 501,
      ramQuotaMb: 64,
    });
    assert.equal(badCreateQuota.ok, false);

    const badUpdateQuota = validateUpdateBridgeSessionInput({
      expectedVersion: 1,
      ramQuotaMb: 1024,
    });
    assert.equal(badUpdateQuota.ok, false);
  });

  it('produces real WebCrypto SHA-256 checksums and HMAC-SHA256 signatures', async () => {
    const payload = {
      id: 'f08_sess_001',
      tenantId: 'tenant-crypto',
      protocol: 'jmap',
      accountId: 'acct-1',
      capabilities: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
      imapUidValidity: 12345,
      highestModseq: 7,
      cpuQuotaMs: 50,
      ramQuotaMb: 64,
      status: 'active',
      version: 1,
    };
    const sig1 = await signBridgeSession(payload, SIGNING_SECRET);
    const sig2 = await signBridgeSession(payload, SIGNING_SECRET);
    const sigOtherSecret = await signBridgeSession(payload, 'different-secret');

    assert.match(sig1.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(sig1.sessionHmac, /^[0-9a-f]{64}$/);
    assert.equal(sig1.auditChecksum, sig2.auditChecksum);
    assert.equal(sig1.sessionHmac, sig2.sessionHmac);
    assert.equal(sig1.auditChecksum, sigOtherSecret.auditChecksum);
    assert.notEqual(sig1.sessionHmac, sigOtherSecret.sessionHmac);
  });

  it('supports idempotency replay, optimistic lock 409, soft-delete + immutable ledger, and tenant isolation', async (t) => {
    const db = createTestD1(t);
    const repo = new JmapImapBridgeRepository(db, SIGNING_SECRET);

    const parsedCreate = validateCreateBridgeSessionInput({
      protocol: 'dual',
      accountId: 'acct-alpha',
      capabilities: [
        'urn:ietf:params:jmap:core',
        'urn:ietf:params:jmap:submission',
        'imap4rev2',
        'idle',
      ],
      cpuQuotaMs: 120,
      ramQuotaMb: 128,
    });
    assert.equal(parsedCreate.ok, true);
    if (!parsedCreate.ok) return;

    // Create + idempotency replay
    const first = await repo.createSession(
      'tenant-a',
      'actor-1',
      parsedCreate.value,
      'idem-f08-001',
    );
    assert.equal(first.replayed, false);
    assert.equal(first.session.version, 1);
    assert.equal(first.session.status, 'active');

    const replay = await repo.createSession(
      'tenant-a',
      'actor-1',
      parsedCreate.value,
      'idem-f08-001',
    );
    assert.equal(replay.replayed, true);
    assert.equal(replay.session.id, first.session.id);

    // Tenant isolation: tenant-b cannot see or mutate tenant-a's session, and same idemKey creates its own session
    assert.equal(await repo.getSession('tenant-b', first.session.id), null);
    assert.equal((await repo.listSessions('tenant-b')).length, 0);
    await assert.rejects(
      () =>
        repo.updateSession('tenant-b', 'actor-2', first.session.id, {
          expectedVersion: 1,
          status: 'suspended',
        }),
      (err) => err instanceof JmapBridgeNotFoundError && err.status === 404,
    );
    assert.equal(
      await repo.deleteSession('tenant-b', 'actor-2', first.session.id),
      false,
    );

    const tenantBSession = await repo.createSession(
      'tenant-b',
      'actor-2',
      parsedCreate.value,
      'idem-f08-001',
    );
    assert.equal(tenantBSession.replayed, false);
    assert.notEqual(tenantBSession.session.id, first.session.id);

    // Optimistic locking update: version 1 -> 2
    const parsedUpdate = validateUpdateBridgeSessionInput({
      expectedVersion: 1,
      status: 'draining',
      highestModseq: 42,
      cpuQuotaMs: 200,
    });
    assert.equal(parsedUpdate.ok, true);
    if (!parsedUpdate.ok) return;

    const updated = await repo.updateSession(
      'tenant-a',
      'actor-1',
      first.session.id,
      parsedUpdate.value,
    );
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'draining');
    assert.equal(updated.highestModseq, 42);
    assert.equal(updated.cpuQuotaMs, 200);
    assert.notEqual(updated.sessionHmac, first.session.sessionHmac);

    // Stale expectedVersion -> 409 JmapBridgeConflictError
    await assert.rejects(
      () =>
        repo.updateSession('tenant-a', 'actor-1', first.session.id, {
          expectedVersion: 1,
          status: 'suspended',
        }),
      (err) => err instanceof JmapBridgeConflictError && err.status === 409,
    );

    // Soft-delete preserves immutable usage ledger
    const deleted = await repo.deleteSession(
      'tenant-a',
      'actor-1',
      first.session.id,
    );
    assert.equal(deleted, true);
    assert.equal(await repo.getSession('tenant-a', first.session.id), null);
    assert.equal((await repo.listSessions('tenant-a')).length, 0);

    // Deleting again returns false
    assert.equal(
      await repo.deleteSession('tenant-a', 'actor-1', first.session.id),
      false,
    );

    // Verify immutable ledger kept only the three persisted mutations
    const ledgerA = await repo.listLedgerEntries('tenant-a', first.session.id);
    assert.deepEqual(
      ledgerA.map((entry) => entry.action).sort(),
      ['create', 'delete', 'update'],
    );
    assert.equal((await repo.listSessions('tenant-b')).length, 1);
  });
});
