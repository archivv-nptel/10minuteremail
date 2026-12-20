import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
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

function createMockD1Database() {
  const sessions = new Map();
  const ledger = [];

  return {
    sessions,
    ledger,
    prepare(sql) {
      const normalizedSql = sql.replace(/\s+/g, ' ').trim();
      let boundArgs = [];

      const statement = {
        bind(...args) {
          boundArgs = args;
          return statement;
        },

        async first() {
          if (
            normalizedSql.includes('FROM f08_jmap_imap_sessions') &&
            normalizedSql.includes('idempotency_key = ?2')
          ) {
            const [tenantId, idemKey] = boundArgs;
            for (const row of sessions.values()) {
              if (
                row.tenant_id === tenantId &&
                row.idempotency_key === idemKey &&
                row.deleted_at === null
              ) {
                return { ...row };
              }
            }
            return null;
          }

          if (
            normalizedSql.includes('FROM f08_jmap_imap_sessions') &&
            normalizedSql.includes('id = ?2')
          ) {
            const [tenantId, id] = boundArgs;
            const row = sessions.get(`${tenantId}::${id}`);
            if (!row || row.deleted_at !== null) {
              return null;
            }
            return { ...row };
          }

          return null;
        },

        async all() {
          if (normalizedSql.includes('FROM f08_jmap_imap_sessions')) {
            const [tenantId, limit] = boundArgs;
            const rows = [];
            for (const row of sessions.values()) {
              if (row.tenant_id === tenantId && row.deleted_at === null) {
                rows.push({ ...row });
              }
            }
            rows.sort((a, b) => b.created_at.localeCompare(a.created_at));
            return {
              success: true,
              results: rows.slice(0, limit ?? rows.length),
              meta: { changes: 0 },
            };
          }

          if (normalizedSql.includes('FROM f08_jmap_usage_ledger')) {
            const [tenantId, sessionId] = boundArgs;
            const rows = ledger
              .filter(
                (entry) =>
                  entry.tenant_id === tenantId &&
                  (sessionId === undefined || entry.session_id === sessionId),
              )
              .map((entry) => ({ ...entry }));
            return {
              success: true,
              results: rows,
              meta: { changes: 0 },
            };
          }

          return { success: true, results: [], meta: { changes: 0 } };
        },

        async run() {
          if (normalizedSql.startsWith('INSERT INTO f08_jmap_imap_sessions')) {
            const [
              id,
              tenant_id,
              idempotency_key,
              protocol,
              account_id,
              capabilities_json,
              imap_uid_validity,
              highest_modseq,
              cpu_quota_ms,
              ram_quota_mb,
              status,
              audit_checksum,
              session_hmac,
              version,
              created_at,
              updated_at,
            ] = boundArgs;
            sessions.set(`${tenant_id}::${id}`, {
              id,
              tenant_id,
              idempotency_key,
              protocol,
              account_id,
              capabilities_json,
              imap_uid_validity,
              highest_modseq,
              cpu_quota_ms,
              ram_quota_mb,
              status,
              audit_checksum,
              session_hmac,
              version,
              created_at,
              updated_at,
              deleted_at: null,
            });
            return { success: true, results: [], meta: { changes: 1 } };
          }

          if (normalizedSql.startsWith('INSERT INTO f08_jmap_usage_ledger')) {
            const [
              id,
              tenant_id,
              session_id,
              action,
              latency_ms,
              created_at,
            ] = boundArgs;
            ledger.push({
              id,
              tenant_id,
              session_id,
              action,
              latency_ms,
              created_at,
            });
            return { success: true, results: [], meta: { changes: 1 } };
          }

          if (
            normalizedSql.startsWith('UPDATE f08_jmap_imap_sessions') &&
            normalizedSql.includes('SET deleted_at = ?1')
          ) {
            const [deleted_at, updated_at, tenant_id, id] = boundArgs;
            const key = `${tenant_id}::${id}`;
            const row = sessions.get(key);
            if (!row || row.deleted_at !== null) {
              return { success: true, results: [], meta: { changes: 0 } };
            }
            sessions.set(key, { ...row, deleted_at, updated_at });
            return { success: true, results: [], meta: { changes: 1 } };
          }

          if (
            normalizedSql.startsWith('UPDATE f08_jmap_imap_sessions') &&
            normalizedSql.includes('version = ?11')
          ) {
            const [
              status,
              highest_modseq,
              cpu_quota_ms,
              ram_quota_mb,
              audit_checksum,
              session_hmac,
              version,
              updated_at,
              tenant_id,
              id,
              expectedVersion,
            ] = boundArgs;
            const key = `${tenant_id}::${id}`;
            const row = sessions.get(key);
            if (
              !row ||
              row.deleted_at !== null ||
              row.version !== expectedVersion
            ) {
              return { success: true, results: [], meta: { changes: 0 } };
            }
            sessions.set(key, {
              ...row,
              status,
              highest_modseq,
              cpu_quota_ms,
              ram_quota_mb,
              audit_checksum,
              session_hmac,
              version,
              updated_at,
            });
            return { success: true, results: [], meta: { changes: 1 } };
          }

          return { success: true, results: [], meta: { changes: 0 } };
        },
      };

      return statement;
    },
  };
}

describe('R25-F08 JMAP/IMAP Edge Bridge Protocol (Layer 2 Unit Suite)', () => {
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

    const opaqueA = translateJmapToImapState('opaque-jmap-state-xyz', 554433);
    const opaqueB = translateJmapToImapState('opaque-jmap-state-xyz', 554433);
    assert.deepEqual(opaqueA, opaqueB);
    assert.equal(opaqueA.uidValidity, 554433);
    assert.ok(opaqueA.highestModseq >= 0);
  });

  it('enforces strict isolate CPU (5-500ms) and RAM (16-512MB) quota bounds', () => {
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

  it('supports idempotency replay, optimistic lock 409, soft-delete + immutable ledger, and tenant isolation', async () => {
    const db = createMockD1Database();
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

    // Verify immutable ledger kept all 4 events for tenant-a (create, replay, update, delete)
    const ledgerA = await repo.listLedgerEntries('tenant-a', first.session.id);
    assert.deepEqual(
      ledgerA.map((entry) => entry.action),
      ['create', 'replay', 'update', 'delete'],
    );
    assert.equal((await repo.listSessions('tenant-b')).length, 1);
  });
});
