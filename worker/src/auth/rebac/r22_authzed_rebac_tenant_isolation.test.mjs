import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  RebacConflictError,
  RebacNotFoundError,
  RebacTenantIsolationRepository,
  evaluateRebacPermission,
  validateCheckPermissionInput,
  validateCreateTupleInput,
  validateUpdateTupleInput,
} from './r22_authzed_rebac_tenant_isolation_adapter.ts';

const SIGNING_SECRET = 'r25-f09-rebac-test-hmac-signing-secret-2026';
const HEX_64_PATTERN = /^[0-9a-f]{64}$/;

/**
 * In-memory D1Database test double backing `f09_rebac_tuples`,
 * `f09_reliability_incidents`, and `f09_rebac_usage_ledger`.
 */
function createMockD1() {
  const tuples = [];
  const incidents = [];
  const usageLedger = [];

  function normalizeSql(sql) {
    return sql.replace(/\s+/g, ' ').trim();
  }

  function prepare(rawSql) {
    const sql = normalizeSql(rawSql);
    let params = [];

    const stmt = {
      bind(...args) {
        params = args;
        return stmt;
      },

      async run() {
        if (sql.startsWith('INSERT INTO f09_rebac_tuples')) {
          tuples.push({
            id: params[0],
            tenant_id: params[1],
            idempotency_key: params[2],
            object_type: params[3],
            object_id: params[4],
            relation: params[5],
            subject_type: params[6],
            subject_id: params[7],
            effect: params[8],
            status: params[9],
            audit_checksum: params[10],
            tuple_hmac: params[11],
            version: params[12],
            created_at: params[13],
            updated_at: params[14],
            deleted_at: params[15],
          });
          return { success: true, meta: { changes: 1 } };
        }

        if (sql.startsWith('INSERT INTO f09_rebac_usage_ledger')) {
          usageLedger.push({
            id: params[0],
            tenant_id: params[1],
            tuple_id: params[2],
            action: params[3],
            latency_ms: params[4],
            created_at: params[5],
          });
          return { success: true, meta: { changes: 1 } };
        }

        if (sql.startsWith('INSERT INTO f09_reliability_incidents')) {
          incidents.push({
            id: params[0],
            tenant_id: params[1],
            incident_type: params[2],
            severity: params[3],
            details_json: params[4],
            resolved_at: params[5],
            created_at: params[6],
          });
          return { success: true, meta: { changes: 1 } };
        }

        if (
          sql.startsWith(
            'UPDATE f09_rebac_tuples SET relation = ?1, effect = ?2, status = ?3',
          )
        ) {
          const [
            relation,
            effect,
            status,
            auditChecksum,
            tupleHmac,
            version,
            updatedAt,
            tenantId,
            id,
            expectedVersion,
          ] = params;
          const row = tuples.find(
            (t) =>
              t.tenant_id === tenantId &&
              t.id === id &&
              t.version === expectedVersion &&
              t.deleted_at === null,
          );
          if (!row) {
            return { success: true, meta: { changes: 0 } };
          }
          row.relation = relation;
          row.effect = effect;
          row.status = status;
          row.audit_checksum = auditChecksum;
          row.tuple_hmac = tupleHmac;
          row.version = version;
          row.updated_at = updatedAt;
          return { success: true, meta: { changes: 1 } };
        }

        if (
          sql.startsWith(
            'UPDATE f09_rebac_tuples SET status = ?1, deleted_at = ?2',
          )
        ) {
          const [
            status,
            deletedAt,
            updatedAt,
            version,
            auditChecksum,
            tupleHmac,
            tenantId,
            id,
          ] = params;
          const row = tuples.find(
            (t) =>
              t.tenant_id === tenantId && t.id === id && t.deleted_at === null,
          );
          if (!row) {
            return { success: true, meta: { changes: 0 } };
          }
          row.status = status;
          row.deleted_at = deletedAt;
          row.updated_at = updatedAt;
          row.version = version;
          row.audit_checksum = auditChecksum;
          row.tuple_hmac = tupleHmac;
          return { success: true, meta: { changes: 1 } };
        }

        throw new Error(`Unhandled run SQL in mock D1: ${sql}`);
      },

      async first() {
        if (
          sql.includes('FROM f09_rebac_tuples') &&
          sql.includes('WHERE tenant_id = ?1 AND idempotency_key = ?2')
        ) {
          const [tenantId, idemKey] = params;
          const row = tuples.find(
            (t) => t.tenant_id === tenantId && t.idempotency_key === idemKey,
          );
          return row ? { ...row } : null;
        }

        if (
          sql.includes('FROM f09_rebac_tuples') &&
          sql.includes('WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL')
        ) {
          const [tenantId, id] = params;
          const row = tuples.find(
            (t) =>
              t.tenant_id === tenantId && t.id === id && t.deleted_at === null,
          );
          return row ? { ...row } : null;
        }

        if (
          sql.includes('FROM f09_rebac_tuples') &&
          sql.includes('WHERE tenant_id != ?1 AND object_type = ?2')
        ) {
          const [tenantId, objectType, objectId, subjectType, subjectId] =
            params;
          const row = tuples.find(
            (t) =>
              t.tenant_id !== tenantId &&
              t.object_type === objectType &&
              t.object_id === objectId &&
              t.subject_type === subjectType &&
              t.subject_id === subjectId &&
              t.deleted_at === null,
          );
          return row ? { id: row.id } : null;
        }

        throw new Error(`Unhandled first SQL in mock D1: ${sql}`);
      },

      async all() {
        if (
          sql.includes('FROM f09_rebac_tuples') &&
          sql.includes('WHERE tenant_id = ?1 AND deleted_at IS NULL') &&
          sql.includes('LIMIT ?2')
        ) {
          const [tenantId, limit] = params;
          const results = tuples
            .filter((t) => t.tenant_id === tenantId && t.deleted_at === null)
            .sort((a, b) => b.created_at.localeCompare(a.created_at))
            .slice(0, limit)
            .map((t) => ({ ...t }));
          return { success: true, results };
        }

        if (
          sql.includes('FROM f09_rebac_tuples') &&
          sql.includes(
            "WHERE tenant_id = ?1 AND status = 'active' AND deleted_at IS NULL",
          )
        ) {
          const [tenantId] = params;
          const results = tuples
            .filter(
              (t) =>
                t.tenant_id === tenantId &&
                t.status === 'active' &&
                t.deleted_at === null,
            )
            .map((t) => ({ ...t }));
          return { success: true, results };
        }

        throw new Error(`Unhandled all SQL in mock D1: ${sql}`);
      },
    };

    return stmt;
  }

  return {
    db: { prepare },
    tables: { tuples, incidents, usageLedger },
  };
}

describe('R25-F09 R22 Authzed ReBAC & Tenant Isolation (Layer 2)', () => {
  it('validates create, update, and checkPermission inputs strictly', () => {
    const validCreate = validateCreateTupleInput({
      objectType: 'mailbox',
      objectId: 'mbx-01',
      relation: 'viewer',
      subjectType: 'user',
      subjectId: 'u-1',
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.effect, 'allow');
    }

    const badCreate = validateCreateTupleInput({
      objectType: 'INVALID TYPE',
      objectId: 'mbx-01',
      relation: 'superadmin',
      subjectType: 'user',
      subjectId: 'u-1',
    });
    assert.equal(badCreate.ok, false);

    const emptyUpdate = validateUpdateTupleInput({ expectedVersion: 1 });
    assert.equal(emptyUpdate.ok, false);

    const validUpdate = validateUpdateTupleInput({
      expectedVersion: 1,
      relation: 'editor',
      effect: 'allow',
    });
    assert.equal(validUpdate.ok, true);

    const badCheck = validateCheckPermissionInput({
      objectType: 'vault',
      objectId: 'v-1',
      permission: 'delete',
      subjectType: 'user',
      subjectId: 'u-1',
    });
    assert.equal(badCheck.ok, false);
  });

  it('grants direct permissions and computes real WebCrypto SHA-256 & HMAC-SHA256', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    const { tuple, replayed } = await repo.createTuple('tenant-a', 'actor-1', {
      objectType: 'mailbox',
      objectId: 'mbx-100',
      relation: 'viewer',
      subjectType: 'user',
      subjectId: 'user-alice',
      effect: 'allow',
    });

    assert.equal(replayed, false);
    assert.equal(tuple.version, 1);
    assert.equal(tuple.status, 'active');
    assert.match(tuple.auditChecksum, HEX_64_PATTERN);
    assert.match(tuple.tupleHmac, HEX_64_PATTERN);
    assert.notEqual(tuple.auditChecksum, tuple.tupleHmac);

    const readRes = await repo.checkPermission('tenant-a', {
      objectType: 'mailbox',
      objectId: 'mbx-100',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'user-alice',
    });
    assert.equal(readRes.allowed, true);
    assert.equal(readRes.effect, 'allow');
    assert.deepEqual(readRes.matchedTupleIds, [tuple.id]);

    const writeRes = await repo.checkPermission('tenant-a', {
      objectType: 'mailbox',
      objectId: 'mbx-100',
      permission: 'write',
      subjectType: 'user',
      subjectId: 'user-alice',
    });
    assert.equal(writeRes.allowed, false);
    assert.equal(writeRes.effect, 'none');
  });

  it('enforces role hierarchy (owner > editor > viewer)', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    await repo.createTuple('tenant-h', 'actor-1', {
      objectType: 'vault',
      objectId: 'v-1',
      relation: 'owner',
      subjectType: 'user',
      subjectId: 'u-owner',
      effect: 'allow',
    });
    await repo.createTuple('tenant-h', 'actor-1', {
      objectType: 'vault',
      objectId: 'v-1',
      relation: 'editor',
      subjectType: 'user',
      subjectId: 'u-editor',
      effect: 'allow',
    });
    await repo.createTuple('tenant-h', 'actor-1', {
      objectType: 'vault',
      objectId: 'v-1',
      relation: 'viewer',
      subjectType: 'user',
      subjectId: 'u-viewer',
      effect: 'allow',
    });

    for (const perm of ['admin', 'write', 'read']) {
      const r = await repo.checkPermission('tenant-h', {
        objectType: 'vault',
        objectId: 'v-1',
        permission: perm,
        subjectType: 'user',
        subjectId: 'u-owner',
      });
      assert.equal(r.allowed, true, `owner should have ${perm}`);
    }

    assert.equal(
      (
        await repo.checkPermission('tenant-h', {
          objectType: 'vault',
          objectId: 'v-1',
          permission: 'admin',
          subjectType: 'user',
          subjectId: 'u-editor',
        })
      ).allowed,
      false,
    );
    assert.equal(
      (
        await repo.checkPermission('tenant-h', {
          objectType: 'vault',
          objectId: 'v-1',
          permission: 'write',
          subjectType: 'user',
          subjectId: 'u-editor',
        })
      ).allowed,
      true,
    );
    assert.equal(
      (
        await repo.checkPermission('tenant-h', {
          objectType: 'vault',
          objectId: 'v-1',
          permission: 'read',
          subjectType: 'user',
          subjectId: 'u-editor',
        })
      ).allowed,
      true,
    );

    assert.equal(
      (
        await repo.checkPermission('tenant-h', {
          objectType: 'vault',
          objectId: 'v-1',
          permission: 'write',
          subjectType: 'user',
          subjectId: 'u-viewer',
        })
      ).allowed,
      false,
    );
    assert.equal(
      (
        await repo.checkPermission('tenant-h', {
          objectType: 'vault',
          objectId: 'v-1',
          permission: 'read',
          subjectType: 'user',
          subjectId: 'u-viewer',
        })
      ).allowed,
      true,
    );
  });

  it('resolves transitive group membership with cycle guard and bounded max depth 5', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    // Build cycle: user-1 -> g1 -> g2 -> g1, plus g2 -> domain:d-1 as editor
    await repo.createTuple('tenant-g', 'actor-1', {
      objectType: 'group',
      objectId: 'g1',
      relation: 'member',
      subjectType: 'user',
      subjectId: 'user-1',
      effect: 'allow',
    });
    await repo.createTuple('tenant-g', 'actor-1', {
      objectType: 'group',
      objectId: 'g2',
      relation: 'member',
      subjectType: 'group',
      subjectId: 'g1',
      effect: 'allow',
    });
    await repo.createTuple('tenant-g', 'actor-1', {
      objectType: 'group',
      objectId: 'g1',
      relation: 'member',
      subjectType: 'group',
      subjectId: 'g2',
      effect: 'allow',
    });
    await repo.createTuple('tenant-g', 'actor-1', {
      objectType: 'domain',
      objectId: 'd-1',
      relation: 'editor',
      subjectType: 'group',
      subjectId: 'g2',
      effect: 'allow',
    });

    const cycleResult = await repo.checkPermission('tenant-g', {
      objectType: 'domain',
      objectId: 'd-1',
      permission: 'write',
      subjectType: 'user',
      subjectId: 'user-1',
    });
    assert.equal(cycleResult.allowed, true);
    assert.equal(cycleResult.cycleDetected, true);
    assert.equal(cycleResult.depthReached, 2);

    // Build 6-hop chain: u-deep -> c1 -> c2 -> c3 -> c4 -> c5 -> c6 -> mailbox:m-deep
    const chainTuples = [
      { objectType: 'group', objectId: 'c1', relation: 'member', subjectType: 'user', subjectId: 'u-deep' },
      { objectType: 'group', objectId: 'c2', relation: 'member', subjectType: 'group', subjectId: 'c1' },
      { objectType: 'group', objectId: 'c3', relation: 'member', subjectType: 'group', subjectId: 'c2' },
      { objectType: 'group', objectId: 'c4', relation: 'member', subjectType: 'group', subjectId: 'c3' },
      { objectType: 'group', objectId: 'c5', relation: 'member', subjectType: 'group', subjectId: 'c4' },
      { objectType: 'group', objectId: 'c6', relation: 'member', subjectType: 'group', subjectId: 'c5' },
      { objectType: 'mailbox', objectId: 'm-depth5', relation: 'viewer', subjectType: 'group', subjectId: 'c5' },
      { objectType: 'mailbox', objectId: 'm-depth6', relation: 'viewer', subjectType: 'group', subjectId: 'c6' },
    ].map((t, idx) => ({
      id: `tup-chain-${String(idx)}`,
      tenantId: 'tenant-depth',
      idempotencyKey: null,
      ...t,
      effect: 'allow',
      status: 'active',
      auditChecksum: '0'.repeat(64),
      tupleHmac: '1'.repeat(64),
      version: 1,
      createdAt: '2026-12-19T00:00:00.000Z',
      updatedAt: '2026-12-19T00:00:00.000Z',
      deletedAt: null,
    }));

    const depth5 = evaluateRebacPermission('tenant-depth', chainTuples, {
      objectType: 'mailbox',
      objectId: 'm-depth5',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'u-deep',
    });
    assert.equal(depth5.allowed, true);
    assert.equal(depth5.depthReached, 5);

    const depth6 = evaluateRebacPermission('tenant-depth', chainTuples, {
      objectType: 'mailbox',
      objectId: 'm-depth6',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'u-deep',
    });
    assert.equal(depth6.allowed, false);
    assert.equal(depth6.depthReached, 5);
  });

  it('enforces explicit deny override and records a reliability incident', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    await repo.createTuple('tenant-d', 'actor-1', {
      objectType: 'mailbox',
      objectId: 'mbx-secret',
      relation: 'owner',
      subjectType: 'user',
      subjectId: 'user-bob',
      effect: 'allow',
    });
    const denyCreated = await repo.createTuple('tenant-d', 'actor-1', {
      objectType: 'mailbox',
      objectId: 'mbx-secret',
      relation: 'viewer',
      subjectType: 'user',
      subjectId: 'user-bob',
      effect: 'deny',
    });

    const result = await repo.checkPermission('tenant-d', {
      objectType: 'mailbox',
      objectId: 'mbx-secret',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'user-bob',
    });
    assert.equal(result.allowed, false);
    assert.equal(result.effect, 'deny');
    assert.equal(result.reason, 'EXPLICIT_DENY_OVERRIDE');
    assert.deepEqual(result.matchedTupleIds, [denyCreated.tuple.id]);

    assert.equal(mock.tables.incidents.length, 1);
    assert.equal(mock.tables.incidents[0].tenant_id, 'tenant-d');
    assert.equal(mock.tables.incidents[0].incident_type, 'EXPLICIT_DENY');
    assert.equal(mock.tables.incidents[0].severity, 'high');
  });

  it('enforces strict cross-tenant isolation and logs cross-boundary attempts', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    const { tuple } = await repo.createTuple('tenant-alpha', 'actor-a', {
      objectType: 'vault',
      objectId: 'vault-99',
      relation: 'owner',
      subjectType: 'user',
      subjectId: 'user-shared-id',
      effect: 'allow',
    });

    // Cross-tenant getTuple and listTuples return nothing
    assert.equal(await repo.getTuple('tenant-beta', tuple.id), null);
    assert.equal((await repo.listTuples('tenant-beta')).length, 0);

    // Cross-tenant checkPermission fails closed and records incident
    const crossCheck = await repo.checkPermission('tenant-beta', {
      objectType: 'vault',
      objectId: 'vault-99',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'user-shared-id',
    });
    assert.equal(crossCheck.allowed, false);
    assert.equal(crossCheck.effect, 'none');

    assert.equal(mock.tables.incidents.length, 1);
    assert.equal(mock.tables.incidents[0].tenant_id, 'tenant-beta');
    assert.equal(
      mock.tables.incidents[0].incident_type,
      'CROSS_TENANT_ACCESS_ATTEMPT',
    );
    assert.equal(mock.tables.incidents[0].severity, 'critical');
  });

  it('replays idempotent tuple creation per tenant without duplicating rows', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    const first = await repo.createTuple(
      'tenant-idem',
      'actor-1',
      {
        objectType: 'mailbox',
        objectId: 'mbx-1',
        relation: 'editor',
        subjectType: 'service_account',
        subjectId: 'svc-mailer',
        effect: 'allow',
      },
      'idem-key-001',
    );
    const replay = await repo.createTuple(
      'tenant-idem',
      'actor-1',
      {
        objectType: 'mailbox',
        objectId: 'mbx-1',
        relation: 'editor',
        subjectType: 'service_account',
        subjectId: 'svc-mailer',
        effect: 'allow',
      },
      'idem-key-001',
    );

    assert.equal(first.replayed, false);
    assert.equal(replay.replayed, true);
    assert.equal(replay.tuple.id, first.tuple.id);
    assert.equal(mock.tables.tuples.length, 1);

    // Same idempotency key in a different tenant creates a distinct tuple
    const otherTenant = await repo.createTuple(
      'tenant-idem-2',
      'actor-2',
      {
        objectType: 'mailbox',
        objectId: 'mbx-1',
        relation: 'editor',
        subjectType: 'service_account',
        subjectId: 'svc-mailer',
        effect: 'allow',
      },
      'idem-key-001',
    );
    assert.equal(otherTenant.replayed, false);
    assert.notEqual(otherTenant.tuple.id, first.tuple.id);
    assert.equal(mock.tables.tuples.length, 2);
  });

  it('enforces optimistic locking (409 RebacConflictError) and 404 RebacNotFoundError', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    const { tuple } = await repo.createTuple('tenant-opt', 'actor-1', {
      objectType: 'domain',
      objectId: 'example.com',
      relation: 'viewer',
      subjectType: 'user',
      subjectId: 'user-1',
      effect: 'allow',
    });

    const updated = await repo.updateTuple('tenant-opt', 'actor-2', tuple.id, {
      expectedVersion: 1,
      relation: 'editor',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.relation, 'editor');
    assert.notEqual(updated.auditChecksum, tuple.auditChecksum);
    assert.notEqual(updated.tupleHmac, tuple.tupleHmac);

    await assert.rejects(
      () =>
        repo.updateTuple('tenant-opt', 'actor-2', tuple.id, {
          expectedVersion: 1,
          relation: 'owner',
        }),
      (err) => {
        assert.ok(err instanceof RebacConflictError);
        assert.equal(err.status, 409);
        assert.equal(err.expectedVersion, 1);
        assert.equal(err.actualVersion, 2);
        return true;
      },
    );

    await assert.rejects(
      () =>
        repo.updateTuple('tenant-opt', 'actor-2', 'tup_missing', {
          expectedVersion: 1,
          status: 'revoked',
        }),
      (err) => {
        assert.ok(err instanceof RebacNotFoundError);
        assert.equal(err.status, 404);
        return true;
      },
    );
  });

  it('soft-deletes tuples while preserving the immutable usage ledger', async () => {
    const mock = createMockD1();
    const repo = new RebacTenantIsolationRepository(mock.db, SIGNING_SECRET);

    const { tuple } = await repo.createTuple('tenant-del', 'actor-1', {
      objectType: 'mailbox',
      objectId: 'mbx-del',
      relation: 'owner',
      subjectType: 'user',
      subjectId: 'user-del',
      effect: 'allow',
    });

    const beforeCheck = await repo.checkPermission('tenant-del', {
      objectType: 'mailbox',
      objectId: 'mbx-del',
      permission: 'admin',
      subjectType: 'user',
      subjectId: 'user-del',
    });
    assert.equal(beforeCheck.allowed, true);

    const deleted = await repo.deleteTuple('tenant-del', 'actor-admin', tuple.id);
    assert.equal(deleted.status, 'revoked');
    assert.ok(deleted.deletedAt !== null);
    assert.equal(deleted.version, 2);

    // Hidden from active reads and permission evaluation
    assert.equal(await repo.getTuple('tenant-del', tuple.id), null);
    assert.equal((await repo.listTuples('tenant-del')).length, 0);

    const afterCheck = await repo.checkPermission('tenant-del', {
      objectType: 'mailbox',
      objectId: 'mbx-del',
      permission: 'admin',
      subjectType: 'user',
      subjectId: 'user-del',
    });
    assert.equal(afterCheck.allowed, false);

    // Immutable usage ledger retains create, check(allow), delete, and check(deny)
    const actions = mock.tables.usageLedger.map((r) => r.action);
    assert.deepEqual(actions, [
      'create_tuple',
      'check_permission_allow',
      'delete_tuple',
      'check_permission_deny',
    ]);
  });
});
