import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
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
// Run the repository SQL against SQLite, with D1-style ordered transactional batches.
function createTestD1(context) {
  const db = new DatabaseSync(':memory:');
  context.after(() => db.close());
  db.exec(readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8'));
  return {
    fetchAll: (table) => db.prepare(`SELECT * FROM ${table}`).all(),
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



describe('R25-F09 R22 Authzed ReBAC & Tenant Isolation (Layer 2)', () => {
  it('records concurrent same-key writes once and rolls back policy if auditing fails', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);
    const input = { objectType: 'mailbox', objectId: 'fixture', subjectType: 'user', subjectId: 'person', relation: 'viewer' };
    const results = await Promise.all(Array.from({ length: 8 }, () => repo.createTuple('a', 'admin', input, 'fixture')));
    assert.equal(new Set(results.map((result) => result.tuple.id)).size, 1);
    assert.equal(db.count('f09_rebac_usage_ledger'), 1);
    db.exec(`CREATE TRIGGER fail_policy_usage BEFORE INSERT ON f09_rebac_usage_ledger
      BEGIN SELECT RAISE(ABORT, 'fixture audit write failed'); END;`);
    const id = results[0].tuple.id;
    await assert.rejects(repo.updateTuple('a', 'admin', id, { expectedVersion: 1, effect: 'deny' }), /fixture audit write failed/);
    await assert.rejects(repo.deleteTuple('a', 'admin', id), /fixture audit write failed/);
    assert.equal((await repo.getTuple('a', id)).version, 1);
    assert.equal((await repo.checkPermission('a', { ...input, permission: 'read' })).allowed, true);
    assert.equal(db.count('f09_rebac_usage_ledger'), 1);
  });

  it('denies rather than evaluating a truncated or unsupported policy', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);
    const input = { objectType: 'mailbox', objectId: 'fixture', subjectType: 'user', subjectId: 'person', relation: 'viewer' };
    const { tuple } = await repo.createTuple('a', 'admin', input, 'fixture');
    await repo.createTuple('a', 'admin', { ...input, relation: 'parent' }, 'unmapped');
    const check = () => repo.checkPermission('a', { ...input, permission: 'read' });
    assert.equal((await check()).reason, 'UNSUPPORTED_POLICY');
    db.exec(`DELETE FROM f09_rebac_tuples WHERE relation = 'parent';
      WITH RECURSIVE counter(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM counter WHERE n < 1000)
      INSERT INTO f09_rebac_tuples
      SELECT 'extra-' || n, tenant_id, NULL, object_type, object_id, relation, subject_type,
        subject_id, effect, status, audit_checksum, tuple_hmac, version, created_at, updated_at, deleted_at
      FROM f09_rebac_tuples, counter WHERE id = '${tuple.id}';`);
    const oversized = await check();
    assert.equal(oversized.allowed, false);
    assert.equal(oversized.reason, 'POLICY_LIMIT');
  });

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

  it('grants direct permissions and computes real WebCrypto SHA-256 & HMAC-SHA256', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

  it('enforces role hierarchy (owner > editor > viewer)', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

  it('resolves transitive group membership with cycle guard and bounded max depth 5', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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
    assert.equal(depth5.allowed, false);
    assert.equal(depth5.reason, 'TRAVERSAL_LIMIT');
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

  it('enforces explicit deny override without writing a decision or incident', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

    assert.equal(db.count('f09_reliability_incidents'), 0);
  });

  it('enforces strict cross-tenant isolation without querying or recording foreign matches', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

    // Cross-tenant checkPermission fails closed.
    const crossCheck = await repo.checkPermission('tenant-beta', {
      objectType: 'vault',
      objectId: 'vault-99',
      permission: 'read',
      subjectType: 'user',
      subjectId: 'user-shared-id',
    });
    assert.equal(crossCheck.allowed, false);
    assert.equal(crossCheck.effect, 'none');

    assert.equal(db.count('f09_reliability_incidents'), 0);
  });

  it('replays idempotent tuple creation per tenant without duplicating rows', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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
    assert.equal(db.count('f09_rebac_tuples'), 1);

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
    assert.equal(db.count('f09_rebac_tuples'), 2);
  });

  it('enforces optimistic locking (409 RebacConflictError) and 404 RebacNotFoundError', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

  it('soft-deletes tuples while preserving the immutable usage ledger', async (t) => {
    const db = createTestD1(t);
    const repo = new RebacTenantIsolationRepository(db, SIGNING_SECRET);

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

    // Only committed writes affect usage.
    const actions = db.fetchAll('f09_rebac_usage_ledger').map((r) => r.action).sort();
    assert.deepEqual(actions, ['create_tuple', 'delete_tuple']);
  });
});
