import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
  evaluateZanzibarVaultAccess,
  validateCreateVaultEntryInput,
  validateUpdateVaultEntryInput,
} from './r08_zero_knowledge_e2ee_sensitive_vault_mode_schema.ts';
import {
  SensitiveVaultAccessDeniedError,
  SensitiveVaultConflictError,
  SensitiveVaultNotFoundError,
  SensitiveVaultRepository,
} from './r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter.ts';

const SCHEMA_SQL = readFileSync(
  new URL('../../../../db/migrations/r25-f18_r08_zero_knowledge_e2ee_sensitive_vault_mode.sql', import.meta.url),
  'utf8',
);

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const createStatement = (sql, boundParams = []) => ({
    bind(...params) {
      return createStatement(sql, params);
    },
    async first(colName) {
      const stmt = sqlite.prepare(sql);
      const row = stmt.get(...boundParams);
      if (row === undefined) {
        return null;
      }
      if (colName !== undefined) {
        return row[colName] ?? null;
      }
      return { ...row };
    },
    async all() {
      const stmt = sqlite.prepare(sql);
      const rows = stmt.all(...boundParams).map((row) => ({ ...row }));
      return {
        success: true,
        results: rows,
        meta: { changes: 0 },
      };
    },
    async run() {
      const stmt = sqlite.prepare(sql);
      const info = stmt.run(...boundParams);
      return {
        success: true,
        results: [],
        meta: {
          changes: Number(info.changes),
          last_row_id: Number(info.lastInsertRowid),
        },
      };
    },
  });

  const db = {
    prepare(sql) {
      return createStatement(sql);
    },
    async exec(sql) {
      sqlite.exec(sql);
      return { count: 1, duration: 0 };
    },
  };

  return { db, sqlite };
}

function flipFirstBase64Byte(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  bytes[0] = bytes[0] ^ 0xff;
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += String.fromCharCode(bytes[i]);
  }
  return btoa(out);
}

describe('R25-F18 Zero-Knowledge E2EE Sensitive Vault Mode', () => {
  const MASTER_SECRET = 'vault-master-key-material-2026-e2ee-test';

  it('validates create and update inputs and evaluates Zanzibar ReBAC roles', () => {
    const createOk = validateCreateVaultEntryInput({
      vaultLabel: 'prod-root-signing-key',
      plaintextSecret: 'sk_live_super_secret_987654321',
      sensitivityTier: 'top_secret',
      custodians: [
        { actorId: 'user-custodian', role: 'custodian' },
        { actorId: 'user-auditor', role: 'auditor' },
      ],
    });
    assert.equal(createOk.ok, true);

    const createBad = validateCreateVaultEntryInput({
      vaultLabel: '',
      plaintextSecret: '',
      sensitivityTier: 'invalid_tier',
    });
    assert.equal(createBad.ok, false);

    const updateBad = validateUpdateVaultEntryInput({
      expectedVersion: 0,
    });
    assert.equal(updateBad.ok, false);

    const acl = [
      { actorId: 'alice', role: 'owner' },
      { actorId: 'bob', role: 'custodian' },
      { actorId: 'carol', role: 'auditor' },
    ];
    assert.equal(evaluateZanzibarVaultAccess(acl, 'alice', 'read'), true);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'alice', 'decrypt'), true);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'alice', 'admin'), true);

    assert.equal(evaluateZanzibarVaultAccess(acl, 'bob', 'read'), true);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'bob', 'decrypt'), true);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'bob', 'admin'), false);

    assert.equal(evaluateZanzibarVaultAccess(acl, 'carol', 'read'), true);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'carol', 'decrypt'), false);
    assert.equal(evaluateZanzibarVaultAccess(acl, 'carol', 'admin'), false);

    assert.equal(evaluateZanzibarVaultAccess(acl, 'outsider', 'read'), false);
  });

  it('performs real AES-256-GCM round-trip encrypt/decrypt and never stores plaintext in D1', async () => {
    const { db, sqlite } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);
    const secretText = 'TOP_SECRET_RECOVERY_SEED_ALPHA_994422';

    const sealed = await repo.sealEntry('tenant-alpha', 'owner-1', {
      vaultLabel: 'treasury-seed',
      plaintextSecret: secretText,
      sensitivityTier: 'top_secret',
      custodians: [{ actorId: 'custodian-1', role: 'custodian' }],
    });

    assert.equal(sealed.tenantId, 'tenant-alpha');
    assert.equal(sealed.vaultLabel, 'treasury-seed');
    assert.equal(sealed.sensitivityTier, 'top_secret');
    assert.equal(sealed.vaultState, 'sealed');
    assert.equal(sealed.version, 1);
    assert.ok(sealed.ciphertextB64.length > 0);
    assert.ok(sealed.ivB64.length > 0);
    assert.equal(sealed.aadSha256.length, 64);
    assert.equal(sealed.auditChecksum.length, 64);
    assert.equal(sealed.entryHmac.length, 64);

    // Verify raw D1 row does not contain plaintext anywhere
    const rawRow = sqlite
      .prepare('SELECT * FROM f18_security_audit_ledger WHERE id = ?')
      .get(sealed.id);
    const serializedRow = JSON.stringify(rawRow);
    assert.equal(serializedRow.includes(secretText), false);
    assert.equal(sealed.ciphertextB64.includes(secretText), false);

    // Owner and custodian can unseal
    const ownerUnsealed = await repo.unsealEntry(
      'tenant-alpha',
      'owner-1',
      sealed.id,
    );
    assert.equal(ownerUnsealed.plaintextSecret, secretText);

    const custodianUnsealed = await repo.unsealEntry(
      'tenant-alpha',
      'custodian-1',
      sealed.id,
    );
    assert.equal(custodianUnsealed.plaintextSecret, secretText);
  });

  it('enforces Zanzibar ReBAC: blocks auditor from decrypting while allowing owner and custodian', async () => {
    const { db } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const sealed = await repo.sealEntry('tenant-rebac', 'owner-1', {
      vaultLabel: 'compliance-vault',
      plaintextSecret: 'sensitive-pii-payload-1234',
      custodians: [
        { actorId: 'custodian-1', role: 'custodian' },
        { actorId: 'auditor-1', role: 'auditor' },
      ],
    });

    await assert.rejects(
      () => repo.unsealEntry('tenant-rebac', 'auditor-1', sealed.id),
      SensitiveVaultAccessDeniedError,
    );

    await assert.rejects(
      () => repo.unsealEntry('tenant-rebac', 'random-actor', sealed.id),
      SensitiveVaultAccessDeniedError,
    );

    const custodianResult = await repo.unsealEntry(
      'tenant-rebac',
      'custodian-1',
      sealed.id,
    );
    assert.equal(custodianResult.plaintextSecret, 'sensitive-pii-payload-1234');
  });

  it('fails decryption when ciphertext or AAD binding is tampered', async () => {
    const { db, sqlite } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const sealed1 = await repo.sealEntry('tenant-tamper', 'owner-1', {
      vaultLabel: 'tamper-ct-test',
      plaintextSecret: 'integrity-protected-value-1',
    });

    const tamperedCiphertext = flipFirstBase64Byte(sealed1.ciphertextB64);
    sqlite
      .prepare(
        'UPDATE f18_security_audit_ledger SET ciphertext_b64 = ? WHERE id = ?',
      )
      .run(tamperedCiphertext, sealed1.id);

    await assert.rejects(() =>
      repo.unsealEntry('tenant-tamper', 'owner-1', sealed1.id),
    );

    const sealed2 = await repo.sealEntry('tenant-tamper', 'owner-1', {
      vaultLabel: 'tamper-aad-test',
      plaintextSecret: 'integrity-protected-value-2',
    });

    // Mutate vault_label (part of tenant-bound AAD) so AAD check fails
    sqlite
      .prepare(
        'UPDATE f18_security_audit_ledger SET vault_label = ? WHERE id = ?',
      )
      .run('forged-label', sealed2.id);

    await assert.rejects(
      () => repo.unsealEntry('tenant-tamper', 'owner-1', sealed2.id),
      /integrity verification failed/,
    );
  });

  it('supports idempotency replay without duplicating records', async () => {
    const { db } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const first = await repo.sealEntry(
      'tenant-idem',
      'owner-1',
      {
        vaultLabel: 'api-signing-key',
        plaintextSecret: 'secret-value-once',
      },
      'idem-key-001',
    );

    const replay = await repo.sealEntry(
      'tenant-idem',
      'owner-1',
      {
        vaultLabel: 'api-signing-key',
        plaintextSecret: 'secret-value-once',
      },
      'idem-key-001',
    );

    assert.equal(replay.id, first.id);
    assert.equal(replay.ciphertextB64, first.ciphertextB64);

    const entries = await repo.listEntries('tenant-idem');
    assert.equal(entries.length, 1);
  });

  it('enforces optimistic locking (409) and returns 404 on missing entries', async () => {
    const { db } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const sealed = await repo.sealEntry('tenant-lock', 'owner-1', {
      vaultLabel: 'lockable-vault',
      plaintextSecret: 'lock-secret',
    });

    const updated = await repo.updateEntry(
      'tenant-lock',
      'owner-1',
      sealed.id,
      {
        expectedVersion: 1,
        vaultState: 'quarantined',
      },
    );
    assert.equal(updated.version, 2);
    assert.equal(updated.vaultState, 'quarantined');

    // Stale version 1 must fail with SensitiveVaultConflictError (409)
    await assert.rejects(
      () =>
        repo.updateEntry('tenant-lock', 'owner-1', sealed.id, {
          expectedVersion: 1,
          vaultState: 'sealed',
        }),
      (err) =>
        err instanceof SensitiveVaultConflictError && err.statusCode === 409,
    );

    // Non-existent entry must fail with SensitiveVaultNotFoundError (404)
    await assert.rejects(
      () =>
        repo.updateEntry('tenant-lock', 'owner-1', 'non-existent-id', {
          expectedVersion: 1,
          vaultState: 'sealed',
        }),
      (err) =>
        err instanceof SensitiveVaultNotFoundError && err.statusCode === 404,
    );
  });

  it('performs soft delete while preserving audit row and immutable usage ledger', async () => {
    const { db, sqlite } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const sealed = await repo.sealEntry('tenant-delete', 'owner-1', {
      vaultLabel: 'ephemeral-vault',
      plaintextSecret: 'delete-me-secret',
    });

    const deleted = await repo.deleteEntry(
      'tenant-delete',
      'owner-1',
      sealed.id,
    );
    assert.equal(deleted.vaultState, 'shredded');
    assert.ok(deleted.deletedAt !== null);

    // Active queries exclude soft-deleted row
    const fetched = await repo.getEntry('tenant-delete', sealed.id);
    assert.equal(fetched, null);

    const listed = await repo.listEntries('tenant-delete');
    assert.equal(listed.length, 0);

    // Raw audit row and immutable usage ledger remain preserved in D1
    const rawAuditRow = sqlite
      .prepare('SELECT deleted_at, vault_state FROM f18_security_audit_ledger WHERE id = ?')
      .get(sealed.id);
    assert.equal(rawAuditRow.vault_state, 'shredded');
    assert.ok(typeof rawAuditRow.deleted_at === 'string');

    const usageRows = sqlite
      .prepare(
        'SELECT action FROM f18_vault_usage_ledger WHERE tenant_id = ? AND vault_id = ? ORDER BY rowid ASC',
      )
      .all('tenant-delete', sealed.id);
    const actions = usageRows.map((row) => row.action);
    assert.deepEqual(actions, ['seal', 'delete']);
  });

  it('enforces strict tenant isolation across read, list, unseal, update, and delete', async () => {
    const { db } = createTestD1();
    const repo = new SensitiveVaultRepository(db, MASTER_SECRET);

    const sealedA = await repo.sealEntry('tenant-a', 'owner-shared', {
      vaultLabel: 'tenant-a-secret',
      plaintextSecret: 'alpha-only-value',
    });

    assert.equal(await repo.getEntry('tenant-b', sealedA.id), null);
    assert.deepEqual(await repo.listEntries('tenant-b'), []);

    await assert.rejects(
      () => repo.unsealEntry('tenant-b', 'owner-shared', sealedA.id),
      SensitiveVaultNotFoundError,
    );

    await assert.rejects(
      () =>
        repo.updateEntry('tenant-b', 'owner-shared', sealedA.id, {
          expectedVersion: 1,
          vaultState: 'quarantined',
        }),
      SensitiveVaultNotFoundError,
    );

    await assert.rejects(
      () => repo.deleteEntry('tenant-b', 'owner-shared', sealedA.id),
      SensitiveVaultNotFoundError,
    );
  });
});

it('does not unseal quarantined records or report a retired record as a successful seal retry', async () => {
  const { db } = createTestD1();
  const repo = new SensitiveVaultRepository(db, 'synthetic-vault-signing-secret-minimum');
  const input = { vaultLabel: 'fixture-vault', plaintextSecret: 'synthetic note' };
  const entry = await repo.sealEntry('tenant-a', 'fixture-owner', input, 'fixture-key');
  await repo.updateEntry('tenant-a', 'fixture-owner', entry.id, { expectedVersion: 1, vaultState: 'quarantined' });
  await assert.rejects(() => repo.unsealEntry('tenant-a', 'fixture-owner', entry.id), SensitiveVaultAccessDeniedError);
  await assert.rejects(
    () => repo.sealEntry('tenant-a', 'fixture-owner', input, 'fixture-key'),
    SensitiveVaultAccessDeniedError,
  );
  const released = await repo.updateEntry('tenant-a', 'fixture-owner', entry.id, {
    expectedVersion: 2, vaultState: 'sealed',
  });
  assert.equal(released.vaultState, 'sealed');
  await repo.deleteEntry('tenant-a', 'fixture-owner', entry.id);
  await assert.rejects(
    () => repo.sealEntry('tenant-a', 'fixture-owner', input, 'fixture-key'),
    SensitiveVaultAccessDeniedError,
  );
});
